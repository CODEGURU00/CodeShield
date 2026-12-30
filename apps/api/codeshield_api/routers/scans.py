"""Scan creation (async via Celery) and scan result retrieval."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..audit import record_audit
from ..db import get_db, utcnow
from ..deps import OrgContext, get_org_context, parse_uuid
from ..errors import ApiError
from ..models import Finding, Package, Repository, Sbom, Scan, ScanLog
from ..queue import QueueUnavailableError, enqueue_scan, queue_error
from ..ratelimit import enforce_rate_limit
from ..schemas import ScanCreate
from ..serializers import (
    finding_summary,
    package_public,
    sbom_public,
    scan_detail,
    scan_log_public,
    scan_summary,
)

router = APIRouter(tags=["scans"])


def _get_scan(db: Session, ctx: OrgContext, scan_id: str) -> Scan:
    sid = parse_uuid(scan_id, "scan_id")
    scan = db.execute(
        select(Scan).where(Scan.id == sid, Scan.organization_id == ctx.organization_id)
    ).scalar_one_or_none()
    if scan is None:
        raise ApiError(404, "not_found", "Scan not found.")
    return scan


@router.post("/scans", status_code=202)
def create_scan(
    payload: ScanCreate,
    request: Request,
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(get_db),
) -> dict:
    enforce_rate_limit("scan_create", str(ctx.organization_id), limit=30, window_seconds=3600)
    repo = db.execute(
        select(Repository).where(
            Repository.id == payload.repository_id, Repository.organization_id == ctx.organization_id
        )
    ).scalar_one_or_none()
    if repo is None:
        raise ApiError(404, "not_found", "Repository not found.")
    if not repo.archive_path:
        raise ApiError(400, "repository_not_imported", "Repository has no stored archive to scan.")
    from pathlib import Path

    archive = Path(repo.archive_path)
    if not archive.is_file():
        raise ApiError(409, "archive_missing", "Stored repository archive is missing. Re-import the repository.")
    now = utcnow()
    scan = Scan(
        organization_id=ctx.organization_id,
        repository_id=repo.id,
        project_id=repo.project_id,
        status="queued",
        trigger="manual",
        requested_by_user_id=ctx.user_id,
        stats={},
        scanner_versions={},
        warnings=[],
        manifest_summary={},
        license_summary={},
        severity_counts={},
        queued_at=now,
        created_at=now,
        updated_at=now,
    )
    db.add(scan)
    db.flush()
    try:
        task_id = enqueue_scan(scan.id)
    except QueueUnavailableError:
        scan.status = "failed"
        scan.error_code = "QUEUE_UNAVAILABLE"
        scan.error_message = "The scan queue was unavailable when this scan was requested."
        scan.completed_at = utcnow()
        db.commit()
        raise queue_error()
    scan.task_id = task_id
    record_audit(
        db,
        action="scan.queued",
        target_type="scan",
        target_id=scan.id,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.user.email,
        details={"repository_id": str(repo.id), "task_id": task_id},
        request=request,
    )
    db.commit()
    return {"data": scan_detail(scan, repository_name=repo.name)}


@router.get("/scans")
def list_scans(
    repository_id: str | None = Query(default=None),
    project_id: str | None = Query(default=None),
    status: str | None = Query(default=None, max_length=20),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(get_db),
) -> dict:
    base = select(Scan, Repository.name).join(Repository, Repository.id == Scan.repository_id).where(
        Scan.organization_id == ctx.organization_id
    )
    if repository_id:
        base = base.where(Scan.repository_id == parse_uuid(repository_id, "repository_id"))
    if project_id:
        base = base.where(Scan.project_id == parse_uuid(project_id, "project_id"))
    if status:
        base = base.where(Scan.status == status)
    total = int(db.execute(select(func.count()).select_from(base.subquery())).scalar_one())
    rows = db.execute(base.order_by(Scan.created_at.desc()).limit(limit).offset(offset)).all()
    data = []
    for scan, repo_name in rows:
        item = scan_detail(scan, repository_name=repo_name)
        data.append(item)
    return {"data": data, "meta": {"total": total, "limit": limit, "offset": offset}}


@router.get("/scans/{scan_id}")
def get_scan(scan_id: str, ctx: OrgContext = Depends(get_org_context), db: Session = Depends(get_db)) -> dict:
    scan = _get_scan(db, ctx, scan_id)
    repo = db.get(Repository, scan.repository_id)
    return {"data": scan_detail(scan, repository_name=repo.name if repo else None)}


@router.get("/scans/{scan_id}/logs")
def get_scan_logs(scan_id: str, ctx: OrgContext = Depends(get_org_context), db: Session = Depends(get_db)) -> dict:
    scan = _get_scan(db, ctx, scan_id)
    rows = db.execute(
        select(ScanLog)
        .where(ScanLog.scan_id == scan.id, ScanLog.organization_id == ctx.organization_id)
        .order_by(ScanLog.created_at.asc(), ScanLog.id.asc())
        .limit(500)
    ).scalars()
    return {"data": [scan_log_public(row) for row in rows]}


@router.get("/scans/{scan_id}/findings")
def get_scan_findings(
    scan_id: str,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(get_db),
) -> dict:
    scan = _get_scan(db, ctx, scan_id)
    base = select(Finding).where(
        Finding.scan_id == scan.id,
        Finding.organization_id == ctx.organization_id,
    )
    total = int(db.execute(select(func.count()).select_from(base.subquery())).scalar_one())
    rows = db.execute(
        base.order_by(Finding.risk_score.desc(), Finding.title.asc()).limit(limit).offset(offset)
    ).scalars()
    repo = db.get(Repository, scan.repository_id)
    return {
        "data": [finding_summary(row, repository_name=repo.name if repo else None) for row in rows],
        "meta": {"total": total, "limit": limit, "offset": offset},
    }


@router.get("/scans/{scan_id}/sbom")
def get_scan_sbom(
    scan_id: str,
    include_document: bool = Query(default=False),
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(get_db),
) -> dict:
    scan = _get_scan(db, ctx, scan_id)
    sbom = db.execute(
        select(Sbom).where(Sbom.scan_id == scan.id, Sbom.organization_id == ctx.organization_id)
    ).scalar_one_or_none()
    if sbom is None:
        raise ApiError(404, "sbom_not_found", "No SBOM is available for this scan.")
    return {"data": sbom_public(sbom, include_document=include_document)}


@router.get("/scans/{scan_id}/packages")
def get_scan_packages(
    scan_id: str,
    limit: int = Query(default=200, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(get_db),
) -> dict:
    scan = _get_scan(db, ctx, scan_id)
    base = select(Package).where(Package.scan_id == scan.id, Package.organization_id == ctx.organization_id)
    total = int(db.execute(select(func.count()).select_from(base.subquery())).scalar_one())
    rows = db.execute(base.order_by(Package.ecosystem.asc(), Package.name.asc()).limit(limit).offset(offset)).scalars()
    return {"data": [package_public(row) for row in rows], "meta": {"total": total, "limit": limit, "offset": offset}}

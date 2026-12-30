"""Report generation (JSON/PDF), listing and download."""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import FileResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..audit import record_audit
from ..config import get_settings
from ..db import get_db
from ..deps import OrgContext, get_org_context, parse_uuid
from ..errors import ApiError
from ..models import Report
from ..ratelimit import enforce_rate_limit
from ..reporting import generate_report
from ..schemas import ReportCreate
from ..serializers import report_public

router = APIRouter(tags=["reports"])

_MEDIA_TYPES = {"json": "application/json", "pdf": "application/pdf"}


def _get_report(db: Session, ctx: OrgContext, report_id: str) -> Report:
    rid = parse_uuid(report_id, "report_id")
    report = db.execute(
        select(Report).where(Report.id == rid, Report.organization_id == ctx.organization_id)
    ).scalar_one_or_none()
    if report is None:
        raise ApiError(404, "not_found", "Report not found.")
    return report


@router.post("/reports", status_code=201)
def create_report(
    payload: ReportCreate,
    request: Request,
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(get_db),
) -> dict:
    enforce_rate_limit("report_create", str(ctx.organization_id), limit=60, window_seconds=3600)
    report = generate_report(
        db,
        ctx.organization,
        ctx.user,
        report_type=payload.type,
        report_format=payload.format,
        project_id=payload.project_id,
        scan_id=payload.scan_id,
        finding_id=payload.finding_id,
    )
    record_audit(
        db,
        action="report.generated",
        target_type="report",
        target_id=report.id,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.user.email,
        details={
            "type": report.type,
            "format": report.format,
            "size_bytes": report.size_bytes,
            "sha256": report.sha256,
        },
        request=request,
    )
    db.commit()
    return {"data": report_public(report)}


@router.get("/reports")
def list_reports(
    type: str | None = Query(default=None, max_length=30),
    format: str | None = Query(default=None, max_length=10),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(get_db),
) -> dict:
    base = select(Report).where(Report.organization_id == ctx.organization_id)
    if type:
        base = base.where(Report.type == type)
    if format:
        base = base.where(Report.format == format)
    total = int(db.execute(select(func.count()).select_from(base.subquery())).scalar_one())
    rows = db.execute(base.order_by(Report.created_at.desc()).limit(limit).offset(offset)).scalars()
    return {
        "data": [report_public(row) for row in rows],
        "meta": {"total": total, "limit": limit, "offset": offset},
    }


@router.get("/reports/{report_id}")
def get_report(report_id: str, ctx: OrgContext = Depends(get_org_context), db: Session = Depends(get_db)) -> dict:
    report = _get_report(db, ctx, report_id)
    return {"data": report_public(report)}


@router.get("/reports/{report_id}/download")
def download_report(report_id: str, ctx: OrgContext = Depends(get_org_context), db: Session = Depends(get_db)):
    report = _get_report(db, ctx, report_id)
    settings = get_settings()
    path = Path(report.file_path).resolve()
    base = settings.report_dir.resolve()
    if base not in path.parents or not path.is_file():
        raise ApiError(404, "report_file_missing", "The generated report file is no longer available.")
    return FileResponse(
        path,
        media_type=_MEDIA_TYPES.get(report.format, "application/octet-stream"),
        filename=report.filename,
        headers={
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
            "X-Report-SHA256": report.sha256,
        },
    )

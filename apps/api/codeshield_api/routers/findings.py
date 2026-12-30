"""Findings listing, detail, triage status and evidence-grounded AI analysis."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import Text, cast, func, select
from sqlalchemy.orm import Session

from ..analyst import analyze_finding
from ..audit import record_audit
from ..db import get_db, utcnow
from ..deps import OrgContext, get_org_context, parse_uuid
from ..errors import ApiError
from ..models import AiAnalysis, Finding, Project, Remediation, Repository, Scan
from ..ratelimit import enforce_rate_limit
from ..schemas import FindingStatusUpdate
from ..serializers import ai_analysis_public, finding_detail, finding_summary

router = APIRouter(tags=["findings"])

_SEVERITIES = ("critical", "high", "medium", "low")
_FINDING_TYPES = ("vulnerability", "secret")
_SORTS = {
    "risk_desc": (Finding.risk_score.desc(), Finding.title.asc()),
    "risk_asc": (Finding.risk_score.asc(), Finding.title.asc()),
    "newest": (Finding.first_seen_at.desc(), Finding.risk_score.desc()),
    "oldest": (Finding.first_seen_at.asc(), Finding.risk_score.desc()),
    "cvss_desc": (Finding.cvss_score.desc().nullslast(), Finding.risk_score.desc()),
}


def _get_finding(db: Session, ctx: OrgContext, finding_id: str) -> Finding:
    fid = parse_uuid(finding_id, "finding_id")
    finding = db.execute(
        select(Finding).where(Finding.id == fid, Finding.organization_id == ctx.organization_id)
    ).scalar_one_or_none()
    if finding is None:
        raise ApiError(404, "not_found", "Finding not found.")
    return finding


@router.get("/findings")
def list_findings(
    severity: str | None = Query(default=None, max_length=20),
    status: str | None = Query(default=None, max_length=20),
    finding_type: str | None = Query(default=None, max_length=20),
    repository_id: str | None = Query(default=None),
    project_id: str | None = Query(default=None),
    scan_id: str | None = Query(default=None),
    include_history: bool = Query(default=False),
    q: str | None = Query(default=None, max_length=120),
    sort: str = Query(default="risk_desc", max_length=20),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(get_db),
) -> dict:
    if severity is not None and severity not in _SEVERITIES:
        raise ApiError(400, "invalid_severity", "severity must be one of critical, high, medium, low.")
    if finding_type is not None and finding_type not in _FINDING_TYPES:
        raise ApiError(400, "invalid_finding_type", "finding_type must be vulnerability or secret.")
    if sort not in _SORTS:
        raise ApiError(400, "invalid_sort", "Unsupported sort order.")

    conditions = [Finding.organization_id == ctx.organization_id]
    if not include_history:
        conditions.append(Finding.is_current.is_(True))
    if severity:
        conditions.append(Finding.risk_severity == severity)
    if status:
        conditions.append(Finding.status == status)
    if finding_type:
        conditions.append(Finding.finding_type == finding_type)
    if repository_id:
        conditions.append(Finding.repository_id == parse_uuid(repository_id, "repository_id"))
    if project_id:
        conditions.append(Finding.project_id == parse_uuid(project_id, "project_id"))
    if scan_id:
        conditions.append(Finding.scan_id == parse_uuid(scan_id, "scan_id"))
    if q and q.strip():
        needle = q.strip()[:120]
        conditions.append(
            Finding.title.icontains(needle, autoescape=True)
            | Finding.package_name.icontains(needle, autoescape=True)
            | Finding.advisory_id.icontains(needle, autoescape=True)
            | Finding.purl.icontains(needle, autoescape=True)
            | cast(Finding.aliases, Text).icontains(needle, autoescape=True)
        )

    base = (
        select(Finding, Repository.name.label("repository_name"), Project.name.label("project_name"))
        .join(Repository, Repository.id == Finding.repository_id)
        .join(Project, Project.id == Finding.project_id)
        .where(*conditions)
    )
    total = int(db.execute(select(func.count()).select_from(base.subquery())).scalar_one())
    rows = db.execute(base.order_by(*_SORTS[sort]).limit(limit).offset(offset)).all()
    data = [
        finding_summary(finding, repository_name=repo_name, project_name=project_name)
        for finding, repo_name, project_name in rows
    ]
    return {"data": data, "meta": {"total": total, "limit": limit, "offset": offset}}


@router.get("/findings/{finding_id}")
def get_finding(finding_id: str, ctx: OrgContext = Depends(get_org_context), db: Session = Depends(get_db)) -> dict:
    finding = _get_finding(db, ctx, finding_id)
    repo = db.get(Repository, finding.repository_id)
    project = db.get(Project, finding.project_id)
    scan = db.get(Scan, finding.scan_id)
    analysis = db.execute(
        select(AiAnalysis)
        .where(
            AiAnalysis.finding_id == finding.id,
            AiAnalysis.organization_id == ctx.organization_id,
            AiAnalysis.scope == "finding",
        )
        .order_by(AiAnalysis.created_at.desc())
        .limit(1)
    ).scalar_one_or_none()
    remediation = db.execute(
        select(Remediation)
        .where(Remediation.finding_id == finding.id, Remediation.organization_id == ctx.organization_id)
        .order_by(Remediation.created_at.desc())
        .limit(1)
    ).scalar_one_or_none()
    payload = finding_detail(
        finding,
        repository=repo,
        project=project,
        analysis=analysis,
        remediation=remediation,
        scan=scan,
    )
    return {"data": payload}


@router.patch("/findings/{finding_id}")
def update_finding_status(
    finding_id: str,
    payload: FindingStatusUpdate,
    request: Request,
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(get_db),
) -> dict:
    finding = _get_finding(db, ctx, finding_id)
    now = utcnow()
    previous = finding.status
    if previous != payload.status:
        finding.status = payload.status
        finding.status_changed_by_user_id = ctx.user_id
        finding.updated_at = now
        if payload.status == "resolved":
            finding.resolved_at = finding.resolved_at or now
        else:
            finding.resolved_at = None
        record_audit(
            db,
            action="finding.status_changed",
            target_type="finding",
            target_id=finding.id,
            organization_id=ctx.organization_id,
            actor_user_id=ctx.user_id,
            actor_email=ctx.user.email,
            details={"from": previous, "to": payload.status, "finding_key": finding.finding_key},
            request=request,
        )
        db.commit()
    repo = db.get(Repository, finding.repository_id)
    project = db.get(Project, finding.project_id)
    return {"data": finding_summary(finding, repository_name=repo.name if repo else None, project_name=project.name if project else None)}


@router.post("/findings/{finding_id}/analyze", status_code=201)
def analyze_finding_endpoint(
    finding_id: str,
    request: Request,
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(get_db),
) -> dict:
    enforce_rate_limit("finding_analyze", str(ctx.organization_id), limit=60, window_seconds=3600)
    finding = _get_finding(db, ctx, finding_id)
    repo = db.get(Repository, finding.repository_id)
    record = analyze_finding(
        db,
        finding,
        repository_name=repo.name if repo else None,
        actor_user_id=ctx.user_id,
    )
    record_audit(
        db,
        action="finding.analyzed",
        target_type="finding",
        target_id=finding.id,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.user.email,
        details={
            "analysis_id": str(record.id),
            "provider": record.provider,
            "mode": record.mode,
            "status": record.status,
            "error_code": record.error_code,
        },
        request=request,
    )
    db.commit()
    return {"data": ai_analysis_public(record)}


@router.get("/findings/{finding_id}/analyses")
def list_finding_analyses(
    finding_id: str,
    limit: int = Query(default=20, ge=1, le=100),
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(get_db),
) -> dict:
    finding = _get_finding(db, ctx, finding_id)
    rows = db.execute(
        select(AiAnalysis)
        .where(
            AiAnalysis.finding_id == finding.id,
            AiAnalysis.organization_id == ctx.organization_id,
            AiAnalysis.scope == "finding",
        )
        .order_by(AiAnalysis.created_at.desc())
        .limit(limit)
    ).scalars()
    return {"data": [ai_analysis_public(row) for row in rows]}

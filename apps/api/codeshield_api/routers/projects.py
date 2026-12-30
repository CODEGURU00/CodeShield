"""Projects and their SBOM access."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..audit import record_audit
from ..db import get_db, utcnow
from ..deps import ADMIN_ROLES, OrgContext, get_org_context, parse_uuid, require_roles
from ..errors import ApiError
from ..models import Finding, Project, Repository, Sbom, Scan
from ..schemas import ProjectCreate, ProjectUpdate
from ..serializers import project_public, sbom_public

router = APIRouter(tags=["projects"])


def _counts_by_project(db: Session, organization_id, project_ids: list) -> dict:
    counts: dict = {pid: {"repositories": 0, "open_findings": 0, "critical_findings": 0, "high_findings": 0} for pid in project_ids}
    if not project_ids:
        return counts
    repo_rows = db.execute(
        select(Repository.project_id, func.count(Repository.id))
        .where(Repository.organization_id == organization_id, Repository.project_id.in_(project_ids))
        .group_by(Repository.project_id)
    ).all()
    for pid, total in repo_rows:
        counts[pid]["repositories"] = int(total)
    finding_rows = db.execute(
        select(Finding.project_id, Finding.risk_severity, func.count(Finding.id))
        .where(
            Finding.organization_id == organization_id,
            Finding.project_id.in_(project_ids),
            Finding.is_current.is_(True),
            Finding.status.in_(("open", "in_review")),
        )
        .group_by(Finding.project_id, Finding.risk_severity)
    ).all()
    for pid, severity, total in finding_rows:
        counts[pid]["open_findings"] += int(total)
        if severity == "critical":
            counts[pid]["critical_findings"] += int(total)
        elif severity == "high":
            counts[pid]["high_findings"] += int(total)
    return counts


@router.get("/projects")
def list_projects(ctx: OrgContext = Depends(get_org_context), db: Session = Depends(get_db)) -> dict:
    rows = db.execute(
        select(Project).where(Project.organization_id == ctx.organization_id).order_by(Project.created_at.desc())
    ).scalars().all()
    counts = _counts_by_project(db, ctx.organization_id, [row.id for row in rows])
    return {"data": [project_public(row, counts=counts[row.id]) for row in rows]}


@router.post("/projects", status_code=201)
def create_project(
    payload: ProjectCreate,
    request: Request,
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(get_db),
) -> dict:
    duplicate = db.execute(
        select(Project.id).where(Project.organization_id == ctx.organization_id, Project.name == payload.name)
    ).first()
    if duplicate is not None:
        raise ApiError(409, "project_exists", "A project with this name already exists in the organization.")
    now = utcnow()
    project = Project(
        organization_id=ctx.organization_id,
        name=payload.name,
        description=payload.description.strip(),
        created_by_user_id=ctx.user_id,
        created_at=now,
        updated_at=now,
    )
    db.add(project)
    db.flush()
    record_audit(
        db,
        action="project.created",
        target_type="project",
        target_id=project.id,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.user.email,
        details={"name": project.name},
        request=request,
    )
    db.commit()
    counts = _counts_by_project(db, ctx.organization_id, [project.id])
    return {"data": project_public(project, counts=counts[project.id])}


def _get_project(db: Session, ctx: OrgContext, project_id: str) -> Project:
    pid = parse_uuid(project_id, "project_id")
    project = db.execute(
        select(Project).where(Project.id == pid, Project.organization_id == ctx.organization_id)
    ).scalar_one_or_none()
    if project is None:
        raise ApiError(404, "not_found", "Project not found.")
    return project


@router.get("/projects/{project_id}")
def get_project(project_id: str, ctx: OrgContext = Depends(get_org_context), db: Session = Depends(get_db)) -> dict:
    project = _get_project(db, ctx, project_id)
    counts = _counts_by_project(db, ctx.organization_id, [project.id])
    return {"data": project_public(project, counts=counts[project.id])}


@router.patch("/projects/{project_id}")
def update_project(
    project_id: str,
    payload: ProjectUpdate,
    request: Request,
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(get_db),
) -> dict:
    project = _get_project(db, ctx, project_id)
    if payload.name is not None and payload.name != project.name:
        duplicate = db.execute(
            select(Project.id).where(
                Project.organization_id == ctx.organization_id,
                Project.name == payload.name,
                Project.id != project.id,
            )
        ).first()
        if duplicate is not None:
            raise ApiError(409, "project_exists", "A project with this name already exists in the organization.")
        project.name = payload.name
    if payload.description is not None:
        project.description = payload.description.strip()
    record_audit(
        db,
        action="project.updated",
        target_type="project",
        target_id=project.id,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.user.email,
        details={"name": project.name},
        request=request,
    )
    db.commit()
    counts = _counts_by_project(db, ctx.organization_id, [project.id])
    return {"data": project_public(project, counts=counts[project.id])}


@router.delete("/projects/{project_id}", status_code=204)
def delete_project(
    project_id: str,
    request: Request,
    ctx: OrgContext = Depends(require_roles(*ADMIN_ROLES)),
    db: Session = Depends(get_db),
) -> Response:
    project = _get_project(db, ctx, project_id)
    active_scans = int(
        db.execute(
            select(func.count(Scan.id)).where(
                Scan.project_id == project.id, Scan.status.in_(("queued", "running"))
            )
        ).scalar_one()
    )
    if active_scans:
        raise ApiError(409, "project_busy", "Project has queued or running scans. Try again once they finish.")
    record_audit(
        db,
        action="project.deleted",
        target_type="project",
        target_id=project.id,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.user.email,
        details={"name": project.name},
        request=request,
    )
    db.delete(project)
    db.commit()
    return Response(status_code=204)


@router.get("/projects/{project_id}/sbom")
def get_project_sbom(
    project_id: str,
    scan_id: str | None = None,
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(get_db),
) -> dict:
    project = _get_project(db, ctx, project_id)
    query = (
        select(Sbom, Scan)
        .join(Scan, Scan.id == Sbom.scan_id)
        .where(Sbom.organization_id == ctx.organization_id, Scan.project_id == project.id)
    )
    if scan_id:
        sid = parse_uuid(scan_id, "scan_id")
        query = query.where(Sbom.scan_id == sid)
    else:
        query = query.where(Scan.status == "completed")
    row = db.execute(query.order_by(Scan.completed_at.desc().nullslast(), Scan.created_at.desc())).first()
    if row is None:
        raise ApiError(404, "sbom_not_found", "No SBOM is available for this project yet. Run a completed scan first.")
    sbom, scan = row
    payload = sbom_public(sbom, include_document=True)
    payload["project_id"] = str(project.id)
    payload["scan_status"] = scan.status
    payload["scanner_versions"] = scan.scanner_versions or {}
    return {"data": payload}

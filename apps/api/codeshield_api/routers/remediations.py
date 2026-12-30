"""Remediation proposals: create, validate, human approval, PR creation, patch download."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..audit import record_audit
from ..config import get_settings
from ..db import get_db, utcnow
from ..deps import ADMIN_ROLES, OrgContext, get_org_context, parse_uuid, require_roles
from ..errors import ApiError
from ..models import Finding, IntegrationInstallation, Remediation, Repository
from ..queue import QueueUnavailableError, enqueue_remediation_validation, queue_error
from ..ratelimit import enforce_rate_limit
from ..remediation_service import create_github_pull_request, create_remediation
from ..schemas import PullRequestRequest, RemediationDecision
from ..security import decrypt_secret
from ..serializers import remediation_public

router = APIRouter(tags=["remediations"])

_REVALIDATABLE = {"needs_review", "failed"}
_IN_PROGRESS = {"queued", "validating"}


def _get_remediation(db: Session, ctx: OrgContext, remediation_id: str) -> Remediation:
    rid = parse_uuid(remediation_id, "remediation_id")
    item = db.execute(
        select(Remediation).where(Remediation.id == rid, Remediation.organization_id == ctx.organization_id)
    ).scalar_one_or_none()
    if item is None:
        raise ApiError(404, "not_found", "Remediation proposal not found.")
    return item


@router.post("/findings/{finding_id}/remediate", status_code=202)
def request_remediation(
    finding_id: str,
    request: Request,
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(get_db),
) -> dict:
    enforce_rate_limit("remediation_request", str(ctx.organization_id), limit=30, window_seconds=3600)
    fid = parse_uuid(finding_id, "finding_id")
    finding = db.execute(
        select(Finding).where(Finding.id == fid, Finding.organization_id == ctx.organization_id)
    ).scalar_one_or_none()
    if finding is None:
        raise ApiError(404, "not_found", "Finding not found.")
    remediation = create_remediation(
        db,
        finding=finding,
        requested_by_user_id=ctx.user_id,
        actor_email=ctx.user.email,
        request=request,
    )
    return {"data": remediation_public(remediation)}


@router.get("/remediations")
def list_remediations(
    status: str | None = Query(default=None, max_length=20),
    finding_id: str | None = Query(default=None),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(get_db),
) -> dict:
    base = select(Remediation).where(Remediation.organization_id == ctx.organization_id)
    if status:
        base = base.where(Remediation.status == status)
    if finding_id:
        base = base.where(Remediation.finding_id == parse_uuid(finding_id, "finding_id"))
    total = int(db.execute(select(func.count()).select_from(base.subquery())).scalar_one())
    rows = db.execute(base.order_by(Remediation.created_at.desc()).limit(limit).offset(offset)).scalars()
    return {
        "data": [remediation_public(row) for row in rows],
        "meta": {"total": total, "limit": limit, "offset": offset},
    }


@router.get("/remediations/{remediation_id}")
def get_remediation(
    remediation_id: str,
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(get_db),
) -> dict:
    item = _get_remediation(db, ctx, remediation_id)
    return {"data": remediation_public(item)}


@router.post("/remediations/{remediation_id}/validate", status_code=202)
def revalidate_remediation(
    remediation_id: str,
    request: Request,
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(get_db),
) -> dict:
    enforce_rate_limit("remediation_validate", str(ctx.organization_id), limit=60, window_seconds=3600)
    item = _get_remediation(db, ctx, remediation_id)
    if item.status in _IN_PROGRESS:
        raise ApiError(409, "validation_in_progress", "Validation is already queued or running for this proposal.")
    if item.status not in _REVALIDATABLE:
        raise ApiError(
            409,
            "remediation_decided",
            f"Proposals in status '{item.status}' cannot be re-validated.",
        )
    item.status = "queued"
    item.validation_error = None
    item.compatibility = {}
    item.security_rescan = {}
    item.patch = None
    item.manifest_path = None
    item.updated_at = utcnow()
    db.flush()
    try:
        task_id = enqueue_remediation_validation(item.id)
    except QueueUnavailableError:
        item.status = "failed"
        item.validation_error = "The validation queue was unavailable when re-validation was requested."
        item.updated_at = utcnow()
        db.commit()
        raise queue_error()
    record_audit(
        db,
        action="remediation.revalidation_queued",
        target_type="remediation",
        target_id=item.id,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.user.email,
        details={"task_id": task_id},
        request=request,
    )
    db.commit()
    return {"data": remediation_public(item)}


@router.post("/remediations/{remediation_id}/approve")
def approve_remediation(
    remediation_id: str,
    payload: RemediationDecision,
    request: Request,
    ctx: OrgContext = Depends(require_roles(*ADMIN_ROLES)),
    db: Session = Depends(get_db),
) -> dict:
    item = _get_remediation(db, ctx, remediation_id)
    if item.status != "ready_for_review":
        raise ApiError(
            409,
            "remediation_not_ready",
            f"Only proposals in status 'ready_for_review' can be approved (current status: '{item.status}').",
        )
    now = utcnow()
    item.status = "approved"
    item.approved_by_user_id = ctx.user_id
    item.approved_at = now
    item.decision_note = payload.note.strip()[:500] or None
    item.updated_at = now
    record_audit(
        db,
        action="remediation.approved",
        target_type="remediation",
        target_id=item.id,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.user.email,
        details={
            "finding_id": str(item.finding_id),
            "package_name": item.package_name,
            "target_version": item.target_version,
            "note": item.decision_note,
        },
        request=request,
    )
    db.commit()
    return {"data": remediation_public(item)}


@router.post("/remediations/{remediation_id}/reject")
def reject_remediation(
    remediation_id: str,
    payload: RemediationDecision,
    request: Request,
    ctx: OrgContext = Depends(require_roles(*ADMIN_ROLES)),
    db: Session = Depends(get_db),
) -> dict:
    item = _get_remediation(db, ctx, remediation_id)
    if item.status not in {"ready_for_review", "needs_review"}:
        raise ApiError(
            409,
            "remediation_decided",
            f"Proposals in status '{item.status}' cannot be rejected.",
        )
    now = utcnow()
    item.status = "rejected"
    item.rejected_by_user_id = ctx.user_id
    item.rejected_at = now
    item.decision_note = payload.note.strip()[:500] or None
    item.updated_at = now
    record_audit(
        db,
        action="remediation.rejected",
        target_type="remediation",
        target_id=item.id,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.user.email,
        details={"finding_id": str(item.finding_id), "note": item.decision_note},
        request=request,
    )
    db.commit()
    return {"data": remediation_public(item)}


@router.post("/remediations/{remediation_id}/pull-request")
def open_pull_request(
    remediation_id: str,
    payload: PullRequestRequest,
    request: Request,
    ctx: OrgContext = Depends(require_roles(*ADMIN_ROLES)),
    db: Session = Depends(get_db),
) -> dict:
    enforce_rate_limit("remediation_pr", str(ctx.organization_id), limit=20, window_seconds=3600)
    item = _get_remediation(db, ctx, remediation_id)
    if item.pull_request:
        raise ApiError(409, "pull_request_exists", "A pull request has already been recorded for this proposal.")
    if item.status != "approved":
        raise ApiError(
            409,
            "remediation_not_approved",
            "A pull request can only be opened for an approved remediation proposal.",
        )
    settings = get_settings()
    if not settings.github_app_configured:
        raise ApiError(
            409,
            "integration_not_configured",
            "The GitHub App integration is not configured on this server.",
        )
    finding = db.execute(
        select(Finding).where(Finding.id == item.finding_id, Finding.organization_id == ctx.organization_id)
    ).scalar_one_or_none()
    if finding is None:
        raise ApiError(404, "not_found", "Finding not found.")
    repo = db.execute(
        select(Repository).where(
            Repository.id == finding.repository_id,
            Repository.organization_id == ctx.organization_id,
        )
    ).scalar_one_or_none()
    if repo is None:
        raise ApiError(404, "not_found", "Repository not found.")
    if repo.source_type != "github" or not repo.installation_id or not repo.provider_full_name:
        raise ApiError(
            409,
            "pull_request_not_supported",
            "Pull requests are only supported for repositories imported from GitHub with a connected installation. "
            "ZIP-uploaded repositories can export the approved patch file instead.",
        )
    installation = db.execute(
        select(IntegrationInstallation).where(
            IntegrationInstallation.id == repo.installation_id,
            IntegrationInstallation.organization_id == ctx.organization_id,
            IntegrationInstallation.provider == "github",
        )
    ).scalar_one_or_none()
    if installation is None or not installation.encrypted_token:
        raise ApiError(409, "github_not_connected", "No GitHub installation is connected for this repository.")
    token = decrypt_secret(installation.encrypted_token)
    if not token:
        raise ApiError(409, "github_token_unreadable", "The stored GitHub token could not be decrypted.")
    if installation.token_expires_at is not None and installation.token_expires_at <= utcnow():
        raise ApiError(409, "github_token_expired", "The stored GitHub installation token has expired.")

    pr_info = create_github_pull_request(
        item,
        repo,
        token=token,
        title=payload.title,
        body=payload.body,
        branch_name=payload.branch_name,
    )
    now = utcnow()
    item.pull_request = pr_info
    item.status = "pull_request_opened"
    item.updated_at = now
    record_audit(
        db,
        action="remediation.pull_request_opened",
        target_type="remediation",
        target_id=item.id,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.user.email,
        details={
            "repository": pr_info.get("repository"),
            "number": pr_info.get("number"),
            "url": pr_info.get("url"),
            "head": pr_info.get("head"),
        },
        request=request,
    )
    db.commit()
    return {"data": remediation_public(item)}


@router.get("/remediations/{remediation_id}/patch")
def download_patch(
    remediation_id: str,
    request: Request,
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(get_db),
) -> Response:
    item = _get_remediation(db, ctx, remediation_id)
    if item.status not in {"approved", "pull_request_opened"}:
        raise ApiError(
            409,
            "remediation_not_approved",
            "The patch can only be downloaded after an Owner or Admin has approved the proposal.",
        )
    unified_diff = str((item.patch or {}).get("unified_diff") or "")
    if not unified_diff.strip():
        raise ApiError(404, "patch_not_available", "No patch content is stored for this proposal.")
    record_audit(
        db,
        action="remediation.patch_downloaded",
        target_type="remediation",
        target_id=item.id,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.user.email,
        details={"finding_id": str(item.finding_id)},
        request=request,
    )
    db.commit()
    filename = f"codeshield-remediation-{str(item.id)[:8]}.patch"
    return Response(
        content=unified_diff.encode("utf-8"),
        media_type="text/x-diff; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )

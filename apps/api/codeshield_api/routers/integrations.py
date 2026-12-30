"""Integration configuration status and encrypted GitHub installation management."""

from __future__ import annotations

from typing import Any

from codeshield_engine.pipeline import ToolPaths, probe_tools
from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..audit import record_audit
from ..config import get_settings
from ..db import get_db, utcnow
from ..deps import ADMIN_ROLES, OrgContext, get_org_context, parse_uuid, require_roles
from ..errors import ApiError
from ..models import IntegrationInstallation
from ..schemas import GitHubInstallationUpsert
from ..security import encrypt_secret
from ..serializers import iso

router = APIRouter(tags=["integrations"])


def installation_public(item: IntegrationInstallation) -> dict[str, Any]:
    """Serialize an installation without ever exposing the encrypted token."""
    return {
        "id": str(item.id),
        "provider": item.provider,
        "installation_id": item.external_id,
        "account_login": item.account_login,
        "status": item.status,
        "has_token": bool(item.encrypted_token),
        "token_expires_at": iso(item.token_expires_at),
        "details": item.details or {},
        "created_at": iso(item.created_at),
        "updated_at": iso(item.updated_at),
    }


def _github_missing(settings) -> list[str]:
    missing: list[str] = []
    if not settings.github_app_id:
        missing.append("GITHUB_APP_ID")
    if not settings.github_app_private_key:
        missing.append("GITHUB_APP_PRIVATE_KEY")
    if not settings.github_webhook_secret:
        missing.append("GITHUB_WEBHOOK_SECRET")
    return missing


@router.get("/integrations")
def integration_status(
    probe: bool = Query(default=False, description="Execute scanner binaries to probe availability."),
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(get_db),
) -> dict:
    settings = get_settings()
    installations = list(
        db.execute(
            select(IntegrationInstallation)
            .where(
                IntegrationInstallation.organization_id == ctx.organization_id,
                IntegrationInstallation.provider == "github",
            )
            .order_by(IntegrationInstallation.created_at.desc())
        ).scalars()
    )
    missing = _github_missing(settings)
    llm_configured = settings.llm_configured
    scanner_status: dict[str, Any] = {
        "checked": False,
        "binaries": {
            "syft": {"path": settings.syft_path, "configured": bool(settings.syft_path)},
            "osv_scanner": {"path": settings.osv_scanner_path, "configured": bool(settings.osv_scanner_path)},
            "gitleaks": {"path": settings.gitleaks_path, "configured": bool(settings.gitleaks_path)},
        },
        "native_fallback_allowed": settings.allow_native_fallback,
        "note": (
            "SBOM and vulnerability stages use built-in/OSV.dev fallbacks when OSV-Scanner/Syft cannot execute, "
            "and the mode used is always recorded on each scan. Gitleaks is mandatory; scans fail when it cannot run."
        ),
    }
    if probe:
        tools = ToolPaths(
            syft=settings.syft_path,
            osv_scanner=settings.osv_scanner_path,
            gitleaks=settings.gitleaks_path,
            gitleaks_config=settings.gitleaks_config_path,
            osv_api_base=settings.osv_api_base,
            epss_api_url=settings.epss_api_url,
        )
        probes = probe_tools(tools)
        scanner_status = {
            **scanner_status,
            "checked": True,
            "binaries": probes,
        }
    data = {
        "github": {
            "app_configured": settings.github_app_configured,
            "missing_configuration": missing,
            "api_base_url": settings.github_api_base_url,
            "installations": [installation_public(item) for item in installations],
            "capabilities": {
                "import_private_repository": settings.github_app_configured and bool(installations),
                "open_pull_request": settings.github_app_configured and bool(installations),
                "webhook_events": bool(settings.github_webhook_secret),
            },
            "notice": (
                "GitHub App is configured."
                if settings.github_app_configured
                else "GitHub App is not configured. Set GITHUB_APP_ID, GITHUB_APP_PRIVATE_KEY and GITHUB_WEBHOOK_SECRET to enable GitHub import, webhooks and pull requests."
            ),
        },
        "llm": {
            "configured": llm_configured,
            "provider": settings.llm_provider,
            "model": settings.llm_model if llm_configured else None,
            "mode": "llm" if llm_configured else "deterministic",
            "base_url_configured": bool(settings.llm_base_url),
            "notice": (
                f"LLM provider '{settings.llm_provider}' is configured. Output is schema-validated, citation-checked and requires human review."
                if llm_configured
                else "LLM provider is not configured. The deterministic risk engine and deterministic evidence summaries remain fully operational."
            ),
        },
        "scanners": scanner_status,
        "email": {
            "smtp_configured": False,
            "notice": "SMTP delivery is not configured. Invitation and password-reset tokens are returned once to the requesting flow instead of being emailed.",
            "password_reset_token_exposed": settings.expose_password_reset_token,
        },
        "checked_at": iso(utcnow()),
    }
    return {"data": data}


@router.post("/integrations/github/installations", status_code=201)
def upsert_github_installation(
    payload: GitHubInstallationUpsert,
    request: Request,
    ctx: OrgContext = Depends(require_roles(*ADMIN_ROLES)),
    db: Session = Depends(get_db),
) -> dict:
    installation_id = payload.installation_id.strip()
    if not installation_id or not installation_id.replace("-", "").replace("_", "").isalnum():
        raise ApiError(400, "invalid_installation_id", "installation_id must be alphanumeric.")
    existing = db.execute(
        select(IntegrationInstallation).where(
            IntegrationInstallation.organization_id == ctx.organization_id,
            IntegrationInstallation.provider == "github",
            IntegrationInstallation.external_id == installation_id,
        )
    ).scalar_one_or_none()
    encrypted = encrypt_secret(payload.access_token)
    now = utcnow()
    if existing is None:
        item = IntegrationInstallation(
            organization_id=ctx.organization_id,
            provider="github",
            external_id=installation_id,
            account_login=payload.account_login.strip(),
            encrypted_token=encrypted,
            token_expires_at=payload.token_expires_at,
            status="configured",
            details={},
            created_at=now,
            updated_at=now,
        )
        db.add(item)
        action = "integration.github_installation_created"
    else:
        existing.account_login = payload.account_login.strip()
        existing.encrypted_token = encrypted
        existing.token_expires_at = payload.token_expires_at
        existing.status = "configured"
        existing.updated_at = now
        item = existing
        action = "integration.github_installation_updated"
    db.flush()
    record_audit(
        db,
        action=action,
        target_type="integration_installation",
        target_id=item.id,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.user.email,
        details={"provider": "github", "installation_id": installation_id, "account_login": item.account_login},
        request=request,
    )
    db.commit()
    return {"data": installation_public(item)}


@router.delete("/integrations/github/installations/{installation_pk}", status_code=204)
def delete_github_installation(
    installation_pk: str,
    request: Request,
    ctx: OrgContext = Depends(require_roles(*ADMIN_ROLES)),
    db: Session = Depends(get_db),
) -> Response:
    pk = parse_uuid(installation_pk, "installation_id")
    item = db.execute(
        select(IntegrationInstallation).where(
            IntegrationInstallation.id == pk,
            IntegrationInstallation.organization_id == ctx.organization_id,
            IntegrationInstallation.provider == "github",
        )
    ).scalar_one_or_none()
    if item is None:
        raise ApiError(404, "not_found", "GitHub installation not found.")
    external_id = item.external_id
    db.delete(item)
    record_audit(
        db,
        action="integration.github_installation_deleted",
        target_type="integration_installation",
        target_id=pk,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.user.email,
        details={"provider": "github", "installation_id": external_id},
        request=request,
    )
    db.commit()
    return Response(status_code=204)

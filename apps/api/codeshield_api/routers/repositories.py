"""Repository import (secure ZIP upload, verified GitHub source) and listing."""

from __future__ import annotations

import hashlib
import os
import uuid

import httpx
from codeshield_engine.errors import ArchiveError
from codeshield_engine.sandbox import safe_tar_gz_to_zip
from fastapi import APIRouter, Depends, File, Form, Query, Request, Response, UploadFile
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..audit import record_audit
from ..config import get_settings
from ..db import get_db, utcnow
from ..deps import ADMIN_ROLES, OrgContext, get_org_context, parse_uuid, require_roles
from ..errors import ApiError
from ..models import IntegrationInstallation, Project, Repository, Scan
from ..ratelimit import enforce_rate_limit
from ..schemas import GitHubRepoImport
from ..security import decrypt_secret
from ..serializers import repository_public
from ..storage import (
    delete_repository_archive,
    repository_archive_path,
    sanitize_filename,
    save_zip_upload,
    _validate_uploaded_zip,
)

router = APIRouter(tags=["repositories"])


def _latest_scans(db: Session, organization_id: uuid.UUID, repo_ids: list[uuid.UUID]) -> dict:
    latest: dict = {}
    if not repo_ids:
        return latest
    rows = db.execute(
        select(Scan)
        .where(Scan.organization_id == organization_id, Scan.repository_id.in_(repo_ids))
        .order_by(Scan.repository_id, Scan.created_at.desc())
    ).scalars()
    for scan in rows:
        latest.setdefault(scan.repository_id, scan)
    return latest


def _validate_repo_name(raw: str) -> str:
    name = " ".join((raw or "").replace("\x00", "").split())
    if not name or len(name) > 140 or any(ord(ch) < 32 for ch in raw):
        raise ApiError(400, "invalid_name", "Repository name must be 1-140 printable characters.")
    return name


def _project_for_org(db: Session, ctx: OrgContext, raw_id: uuid.UUID) -> Project:
    project = db.execute(
        select(Project).where(Project.id == raw_id, Project.organization_id == ctx.organization_id)
    ).scalar_one_or_none()
    if project is None:
        raise ApiError(404, "not_found", "Project not found.")
    return project


def _ensure_unique_name(db: Session, ctx: OrgContext, project_id: uuid.UUID, name: str) -> None:
    existing = db.execute(
        select(Repository.id).where(
            Repository.project_id == project_id,
            Repository.name == name,
            Repository.organization_id == ctx.organization_id,
        )
    ).first()
    if existing is not None:
        raise ApiError(409, "repository_exists", "A repository with this name already exists in the project.")


@router.get("/repositories")
def list_repositories(
    project_id: str | None = Query(default=None),
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(get_db),
) -> dict:
    query = select(Repository).where(Repository.organization_id == ctx.organization_id)
    if project_id:
        query = query.where(Repository.project_id == parse_uuid(project_id, "project_id"))
    repos = db.execute(query.order_by(Repository.created_at.desc())).scalars().all()
    latest = _latest_scans(db, ctx.organization_id, [repo.id for repo in repos])
    return {"data": [repository_public(repo, latest_scan=latest.get(repo.id)) for repo in repos]}


@router.post("/repositories/import", status_code=201)
def import_repository_zip(
    request: Request,
    project_id: str = Form(...),
    name: str = Form(..., max_length=140),
    file: UploadFile = File(...),
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(get_db),
) -> dict:
    settings = get_settings()
    enforce_rate_limit("repo_import", str(ctx.organization_id), limit=60, window_seconds=3600)
    pid = parse_uuid(project_id, "project_id")
    project = _project_for_org(db, ctx, pid)
    clean_name = _validate_repo_name(name)
    _ensure_unique_name(db, ctx, project.id, clean_name)
    filename = sanitize_filename(file.filename or "repository.zip", fallback="repository.zip")
    if not filename.lower().endswith(".zip"):
        raise ApiError(400, "invalid_archive", "Upload a .zip archive of the repository.")
    repo_id = uuid.uuid4()
    dest = repository_archive_path(ctx.organization_id, repo_id)
    try:
        digest, size = save_zip_upload(file.file, dest, max_bytes=settings.max_upload_bytes)
    except ApiError:
        raise
    except OSError as exc:
        raise ApiError(500, "storage_error", "Could not store the uploaded archive.") from exc
    finally:
        file.file.close()
    now = utcnow()
    repo = Repository(
        id=repo_id,
        organization_id=ctx.organization_id,
        project_id=project.id,
        name=clean_name,
        source_type="zip_upload",
        source_url=None,
        archive_path=str(dest),
        archive_sha256=digest,
        archive_size_bytes=size,
        imported_by_user_id=ctx.user_id,
        created_at=now,
        updated_at=now,
    )
    db.add(repo)
    try:
        record_audit(
            db,
            action="repository.imported",
            target_type="repository",
            target_id=repo.id,
            organization_id=ctx.organization_id,
            actor_user_id=ctx.user_id,
            actor_email=ctx.user.email,
            details={"name": clean_name, "project_id": str(project.id), "source_type": "zip_upload", "size_bytes": size, "sha256": digest, "upload_filename": filename},
            request=request,
        )
        db.commit()
    except Exception:
        db.rollback()
        delete_repository_archive(str(dest))
        raise
    return {"data": repository_public(repo)}


@router.post("/repositories/import-github", status_code=201)
def import_repository_github(
    payload: GitHubRepoImport,
    request: Request,
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(get_db),
) -> dict:
    settings = get_settings()
    if not settings.github_app_configured:
        raise ApiError(409, "integration_not_configured", "GitHub App credentials are not configured on this server.")
    project = _project_for_org(db, ctx, payload.project_id)
    clean_name = _validate_repo_name(payload.name)
    _ensure_unique_name(db, ctx, project.id, clean_name)
    installation = db.execute(
        select(IntegrationInstallation).where(
            IntegrationInstallation.organization_id == ctx.organization_id,
            IntegrationInstallation.provider == "github",
            IntegrationInstallation.status == "configured",
        )
    ).scalars().first()
    if installation is None or not installation.encrypted_token:
        raise ApiError(409, "github_not_connected", "Connect a GitHub installation in Settings → Integrations first.")
    token = decrypt_secret(installation.encrypted_token)
    if not token:
        raise ApiError(409, "github_token_unreadable", "Stored GitHub token could not be decrypted. Reconnect the integration.")
    # Note: GitHub tarballs are gzip-compressed, not ZIP; the engine's hardened extractor
    # accepts both ZIP and tar.gz archives, so store with .tar.gz suffix and validate type.
    repo_id = uuid.uuid4()
    zip_dest = repository_archive_path(ctx.organization_id, repo_id)
    tar_dest = zip_dest.parent / f"{repo_id}.tar.gz"
    tar_tmp = zip_dest.parent / f"{repo_id}.tar.gz.part"
    total = 0
    url = f"{settings.github_api_base_url.rstrip('/')}/repos/{payload.full_name}/tarball"
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "CodeShield/0.1",
    }
    try:
        with httpx.Client(follow_redirects=True, timeout=60.0, headers=headers) as client:
            with client.stream("GET", url) as response:
                if response.status_code in (401, 403):
                    raise ApiError(502, "github_auth_failed", "GitHub rejected the stored installation token. Reconnect the integration.")
                if response.status_code == 404:
                    raise ApiError(404, "github_repository_not_found", "GitHub repository was not found or is not accessible to the installation.")
                if response.status_code >= 400:
                    raise ApiError(502, "github_download_failed", "GitHub could not provide the repository archive.")
                with open(tar_tmp, "wb") as handle:
                    for chunk in response.iter_bytes():
                        total += len(chunk)
                        if total > settings.max_upload_bytes:
                            raise ApiError(413, "file_too_large", "Repository archive exceeds the configured size limit.")
                        handle.write(chunk)
        if total == 0:
            raise ApiError(502, "github_download_failed", "GitHub returned an empty repository archive.")
        os.replace(tar_tmp, tar_dest)
        try:
            safe_tar_gz_to_zip(tar_dest, zip_dest)
        except ArchiveError as exc:
            raise ApiError(400, "invalid_archive", "The GitHub archive failed safety validation.") from exc
    finally:
        for leftover in (tar_tmp, tar_dest):
            try:
                leftover.unlink(missing_ok=True)
            except OSError:
                pass
    zip_bytes = zip_dest.read_bytes()
    digest = hashlib.sha256(zip_bytes).hexdigest()
    try:
        os.chmod(zip_dest, 0o600)
    except OSError:
        pass
    now = utcnow()
    repo = Repository(
        id=repo_id,
        organization_id=ctx.organization_id,
        project_id=project.id,
        name=clean_name,
        source_type="github",
        source_url=f"https://github.com/{payload.full_name}",
        provider_full_name=payload.full_name,
        installation_id=installation.id,
        archive_path=str(zip_dest),
        archive_sha256=digest,
        archive_size_bytes=len(zip_bytes),
        imported_by_user_id=ctx.user_id,
        created_at=now,
        updated_at=now,
    )
    db.add(repo)
    try:
        record_audit(
            db,
            action="repository.imported",
            target_type="repository",
            target_id=repo.id,
            organization_id=ctx.organization_id,
            actor_user_id=ctx.user_id,
            actor_email=ctx.user.email,
            details={"name": clean_name, "project_id": str(project.id), "source_type": "github", "provider_full_name": payload.full_name},
            request=request,
        )
        db.commit()
    except Exception:
        db.rollback()
        delete_repository_archive(str(zip_dest))
        raise
    return {"data": repository_public(repo)}


@router.get("/repositories/{repository_id}")
def get_repository(repository_id: str, ctx: OrgContext = Depends(get_org_context), db: Session = Depends(get_db)) -> dict:
    rid = parse_uuid(repository_id, "repository_id")
    repo = db.execute(
        select(Repository).where(Repository.id == rid, Repository.organization_id == ctx.organization_id)
    ).scalar_one_or_none()
    if repo is None:
        raise ApiError(404, "not_found", "Repository not found.")
    latest = _latest_scans(db, ctx.organization_id, [repo.id])
    return {"data": repository_public(repo, latest_scan=latest.get(repo.id))}


@router.delete("/repositories/{repository_id}", status_code=204)
def delete_repository(
    repository_id: str,
    request: Request,
    ctx: OrgContext = Depends(require_roles(*ADMIN_ROLES)),
    db: Session = Depends(get_db),
) -> Response:
    rid = parse_uuid(repository_id, "repository_id")
    repo = db.execute(
        select(Repository).where(Repository.id == rid, Repository.organization_id == ctx.organization_id)
    ).scalar_one_or_none()
    if repo is None:
        raise ApiError(404, "not_found", "Repository not found.")
    scan_count = int(
        db.execute(select(func.count(Scan.id)).where(Scan.repository_id == repo.id, Scan.organization_id == ctx.organization_id)).scalar_one()
    )
    if scan_count:
        raise ApiError(409, "repository_has_scans", "Repositories with scan history cannot be deleted (audit records are retained).")
    archive_path = repo.archive_path
    record_audit(
        db,
        action="repository.deleted",
        target_type="repository",
        target_id=repo.id,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.user.email,
        details={"name": repo.name},
        request=request,
    )
    db.delete(repo)
    db.commit()
    delete_repository_archive(archive_path)
    return Response(status_code=204)

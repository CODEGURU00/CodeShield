"""Remediation proposal orchestration and the post-approval GitHub PR client.

Heavy validation work (isolated workspace, patch planning, compatibility check,
security rescan) runs in the Celery worker. This module only creates the
proposal row, enqueues validation, and opens a pull request *after* an
Owner/Admin has explicitly approved a validated proposal.
"""

from __future__ import annotations

import re
import tempfile
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx
from codeshield_engine.remediation import apply_patch_writes, plan_upgrade_patch, select_fixed_candidate
from codeshield_engine.sandbox import rmtree_writable, safe_extract_zip, single_root_dir
from fastapi import Request
from sqlalchemy.orm import Session

from .audit import record_audit
from .config import get_settings
from .db import utcnow
from .errors import ApiError
from .models import Finding, Remediation, Repository
from .queue import QueueUnavailableError, enqueue_remediation_validation, queue_error
from .security import decrypt_secret

_BRANCH_UNSAFE = re.compile(r"[^A-Za-z0-9._/-]+")


def create_remediation(
    db: Session,
    *,
    finding: Finding,
    requested_by_user_id: uuid.UUID,
    actor_email: str | None,
    request: Request | None = None,
) -> Remediation:
    """Create a remediation proposal and enqueue isolated validation.

    The finding itself is never modified here. The original repository archive
    is never written to; validation happens on an extracted copy in the worker.
    """
    if finding.finding_type != "vulnerability":
        raise ApiError(
            409,
            "remediation_not_applicable",
            "Secret findings require credential rotation and removal; automatic package upgrade proposals do not apply.",
        )
    selection = select_fixed_candidate(
        finding.package_ecosystem or "",
        finding.package_version,
        finding.fixed_versions or [],
    )
    now = utcnow()
    remediation = Remediation(
        organization_id=finding.organization_id,
        finding_id=finding.id,
        requested_by_user_id=requested_by_user_id,
        status="queued",
        strategy="upgrade_package",
        ecosystem=finding.package_ecosystem,
        package_name=finding.package_name,
        current_version=finding.package_version,
        target_version=selection.get("target_version"),
        manifest_path=None,
        fixed_versions=list(finding.fixed_versions or []),
        candidate_selection=selection,
        patch=None,
        compatibility={},
        security_rescan={},
        created_at=now,
        updated_at=now,
    )
    db.add(remediation)
    db.flush()
    try:
        task_id = enqueue_remediation_validation(remediation.id)
    except QueueUnavailableError:
        remediation.status = "failed"
        remediation.validation_error = "The validation queue was unavailable when this proposal was requested."
        remediation.updated_at = utcnow()
        db.commit()
        raise queue_error()
    record_audit(
        db,
        action="remediation.requested",
        target_type="remediation",
        target_id=remediation.id,
        organization_id=finding.organization_id,
        actor_user_id=requested_by_user_id,
        actor_email=actor_email,
        details={
            "finding_id": str(finding.id),
            "target_version": remediation.target_version,
            "candidate_count": len(selection.get("candidates") or []),
            "task_id": task_id,
        },
        request=request,
    )
    db.commit()
    return remediation


# ---- GitHub pull request (post-approval only) -------------------------------


def _github_headers(token: str) -> dict[str, str]:
    return {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "CodeShield/0.1 (remediation pull request)",
    }


def _github_request(
    client: httpx.Client,
    method: str,
    url: str,
    *,
    token: str,
    json_body: dict[str, Any] | None = None,
) -> dict[str, Any]:
    try:
        response = client.request(method, url, headers=_github_headers(token), json=json_body)
    except httpx.HTTPError as exc:
        raise ApiError(502, "github_request_failed", f"GitHub API request failed ({type(exc).__name__}).") from exc
    if response.status_code >= 400:
        message = ""
        try:
            payload = response.json()
            if isinstance(payload, dict):
                message = str(payload.get("message") or "")
        except ValueError:
            message = ""
        raise ApiError(
            502,
            "github_pr_failed",
            f"GitHub API returned HTTP {response.status_code}" + (f": {message[:160]}" if message else "."),
        )
    try:
        data = response.json()
    except ValueError as exc:
        raise ApiError(502, "github_pr_failed", "GitHub API returned a non-JSON response.") from exc
    return data if isinstance(data, dict) else {}


def _default_branch_name(remediation: Remediation) -> str:
    pkg = _BRANCH_UNSAFE.sub("-", remediation.package_name or "package").strip("-.") or "package"
    version = _BRANCH_UNSAFE.sub("-", remediation.target_version or "fix").strip("-.") or "fix"
    return f"codeshield/fix-{pkg[:30]}-{version[:24]}-{str(remediation.id)[:8]}"


def _build_updated_files(remediation: Remediation, repository: Repository) -> dict[str, str]:
    """Recompute the planned manifest writes from the stored archive copy."""
    if not repository.archive_path:
        raise ApiError(409, "archive_missing", "The repository archive is not available to build the pull request.")
    archive = Path(repository.archive_path)
    if not archive.is_file():
        raise ApiError(409, "archive_missing", "The stored repository archive is missing.")
    workspace = Path(tempfile.mkdtemp(prefix="codeshield-pr-"))
    try:
        extract_dir = workspace / "repo"
        safe_extract_zip(archive, extract_dir)
        source_root = single_root_dir(extract_dir)
        stored = remediation.patch or {}
        plan = plan_upgrade_patch(
            source_root,
            ecosystem=remediation.ecosystem,
            package_name=remediation.package_name,
            locations=list(stored.get("source_locations") or stored.get("inspected_files") or []),
            target_version=remediation.target_version,
        )
        if not plan.supported or not plan.writes:
            raise ApiError(409, "patch_unavailable", "The stored archive no longer produces the validated patch.")
        apply_patch_writes(source_root, plan.writes)
        return dict(plan.writes)
    finally:
        rmtree_writable(workspace)


def create_github_pull_request(
    remediation: Remediation,
    repository: Repository,
    *,
    token: str,
    title: str | None,
    body: str | None,
    branch_name: str | None,
) -> dict[str, Any]:
    """Open a pull request on GitHub for an approved remediation.

    Never merges. Never pushes to the default branch. Uses the Git Data API to
    create a new branch with the changed manifest files and starts a PR.
    """
    settings = get_settings()
    full_name = repository.provider_full_name or ""
    if "/" not in full_name:
        raise ApiError(409, "pull_request_not_supported", "Repository is not linked to a GitHub full name.")
    owner, repo_name = full_name.split("/", 1)
    base_url = settings.github_api_base_url.rstrip("/")
    repo_url = f"{base_url}/repos/{quote(owner, safe='')}/{quote(repo_name, safe='')}"
    updated_files = _build_updated_files(remediation, repository)
    branch = branch_name or _default_branch_name(remediation)
    if branch.startswith(("/", "-")) or ".." in branch:
        raise ApiError(400, "invalid_branch_name", "Invalid branch name.")

    pr_title = title or f"security: upgrade {remediation.package_name} to {remediation.target_version}"
    pr_body = body or (
        f"CodeShield remediation proposal `{remediation.id}`.\n\n"
        f"- Package: `{remediation.package_name}`\n"
        f"- From: `{remediation.current_version}`\n"
        f"- To: `{remediation.target_version}`\n"
        f"- Finding: `{remediation.finding_id}`\n\n"
        "Validated in an isolated workspace with a separate security rescan and approved by an organization admin. "
        "CodeShield never auto-merges this pull request.\n"
    )

    with httpx.Client(timeout=20.0, follow_redirects=False) as client:
        repo_info = _github_request(client, "GET", repo_url, token=token)
        default_branch = str(repo_info.get("default_branch") or "main")
        ref_info = _github_request(
            client, "GET", f"{repo_url}/git/ref/heads/{quote(default_branch, safe='')}", token=token
        )
        head_sha = str((ref_info.get("object") or {}).get("sha") or "")
        if not head_sha:
            raise ApiError(502, "github_pr_failed", "GitHub did not return the default branch head commit.")
        commit_info = _github_request(client, "GET", f"{repo_url}/git/commits/{head_sha}", token=token)
        base_tree = str((commit_info.get("tree") or {}).get("sha") or "")
        tree_entries = [
            {"path": path, "mode": "100644", "type": "blob", "content": content}
            for path, content in sorted(updated_files.items())
        ]
        tree_payload: dict[str, Any] = {"tree": tree_entries}
        if base_tree:
            tree_payload["base_tree"] = base_tree
        tree_info = _github_request(client, "POST", f"{repo_url}/git/trees", token=token, json_body=tree_payload)
        tree_sha = str(tree_info.get("sha") or "")
        if not tree_sha:
            raise ApiError(502, "github_pr_failed", "GitHub did not return a tree for the proposed change.")
        commit_payload = {
            "message": pr_title,
            "tree": tree_sha,
            "parents": [head_sha],
        }
        new_commit = _github_request(client, "POST", f"{repo_url}/git/commits", token=token, json_body=commit_payload)
        new_commit_sha = str(new_commit.get("sha") or "")
        if not new_commit_sha:
            raise ApiError(502, "github_pr_failed", "GitHub did not return a commit for the proposed change.")
        _github_request(
            client,
            "POST",
            f"{repo_url}/git/refs",
            token=token,
            json_body={"ref": f"refs/heads/{branch}", "sha": new_commit_sha},
        )
        pr_info = _github_request(
            client,
            "POST",
            f"{repo_url}/pulls",
            token=token,
            json_body={"title": pr_title[:160], "head": branch, "base": default_branch, "body": pr_body[:4000]},
        )

    return {
        "provider": "github",
        "repository": full_name,
        "number": pr_info.get("number"),
        "url": pr_info.get("html_url"),
        "state": pr_info.get("state") or "open",
        "title": pr_info.get("title") or pr_title,
        "head": branch,
        "base": default_branch,
        "commit_sha": new_commit_sha,
        "files": sorted(updated_files.keys()),
        "auto_merge": False,
        "created_at": utcnow().isoformat().replace("+00:00", "Z"),
    }

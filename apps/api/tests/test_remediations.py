"""Remediation workflow: proposals, validation queue, human approval, patches and PR gates."""

from __future__ import annotations

import uuid
from datetime import timedelta

from codeshield_api.config import get_settings
from codeshield_api.db import SessionLocal, utcnow
from codeshield_api.models import Remediation, Repository
from codeshield_api.queue import QueueUnavailableError

from conftest import make_remediation_row, new_workspace, setup_scan, vulnerability_record


def _use_vuln(context) -> str:
    return context["finding_ids"]["vulnerability"]


def _invite_user(owner, make_client, email: str, role: str):
    invitation = owner.client.post(
        "/api/v1/organizations/current/invitations",
        json={"email": email, "role": role},
        headers=owner.headers,
    )
    assert invitation.status_code == 201, invitation.text
    member = new_workspace(make_client, email, org_name=None)
    accepted = member.client.post(
        "/api/v1/invitations/accept", json={"token": invitation.json()["data"]["token"]}, headers=member.auth
    )
    assert accepted.status_code == 200, accepted.text
    member.org_id = owner.org_id
    return member


def test_request_remediation_creates_queued_proposal(workspace):
    context = setup_scan(workspace)
    finding_id = _use_vuln(context)

    response = workspace.client.post(f"/api/v1/findings/{finding_id}/remediate", headers=workspace.headers)
    assert response.status_code == 202, response.text
    data = response.json()["data"]
    assert data["status"] == "queued"
    assert data["strategy"] == "upgrade_package"
    assert data["ecosystem"] == "npm"
    assert data["package_name"] == "lodash"
    assert data["current_version"] == "4.17.15"
    assert data["target_version"] == "4.17.21"
    assert data["fixed_versions"] == ["4.17.21"]
    assert data["candidate_selection"]["target_version"] == "4.17.21"
    assert data["candidate_selection"]["candidates"] == ["4.17.21"]
    assert data["finding_id"] == finding_id
    assert data["requested_by_user_id"] == workspace.user["id"]
    assert data["manifest_path"] is None
    assert data["patch"] is None
    assert data["compatibility"] == {}
    assert data["security_rescan"] == {}
    assert data["validation_error"] is None
    assert data["approved_by_user_id"] is None
    assert data["pull_request"] is None

    # The finding itself is untouched and exposes the latest proposal.
    detail = workspace.client.get(f"/api/v1/findings/{finding_id}", headers=workspace.headers).json()["data"]
    assert detail["status"] == "open"
    assert detail["latest_remediation"]["id"] == data["id"]

    audit = workspace.client.get(
        "/api/v1/organizations/current/audit-logs?action=remediation.requested", headers=workspace.headers
    )
    entries = audit.json()["data"]
    assert len(entries) == 1
    assert entries[0]["target_id"] == data["id"]
    assert entries[0]["details"]["finding_id"] == finding_id
    assert entries[0]["details"]["target_version"] == "4.17.21"
    assert entries[0]["details"]["task_id"] == "test-remediation-task-id"

    listed = workspace.client.get("/api/v1/remediations", headers=workspace.headers)
    assert listed.status_code == 200
    assert listed.json()["meta"] == {"total": 1, "limit": 25, "offset": 0}
    assert listed.json()["data"][0]["id"] == data["id"]


def test_request_remediation_rejects_secrets_and_unknown_findings(workspace):
    context = setup_scan(workspace)
    secret_id = context["finding_ids"]["secret"]

    secret = workspace.client.post(f"/api/v1/findings/{secret_id}/remediate", headers=workspace.headers)
    assert secret.status_code == 409
    assert secret.json()["error"]["code"] == "remediation_not_applicable"
    assert workspace.client.get("/api/v1/remediations", headers=workspace.headers).json()["data"] == []

    missing = workspace.client.post(
        "/api/v1/findings/00000000-0000-4000-8000-000000000000/remediate", headers=workspace.headers
    )
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "not_found"
    assert workspace.client.post("/api/v1/findings/not-a-uuid/remediate", headers=workspace.headers).status_code == 400


def test_candidate_selection_picks_lowest_newer_version(workspace):
    findings = [
        vulnerability_record(
            fixed_versions=["4.17.15", "4.17.21", "4.17.20", "not-a-version"],
        ),
        vulnerability_record(
            key="vuln:npm:minimist:1.2.5:GHSA-test-nofix",
            package_name="minimist",
            package_version="1.2.5",
            advisory_id="GHSA-test-nofix",
            fixed_versions=[],
        ),
    ]
    context = setup_scan(workspace, findings=findings)
    lodash_id = context["finding_ids"]["vulnerability"]
    nofix_key = "vuln:npm:minimist:1.2.5:GHSA-test-nofix"
    nofix_id = context["finding_ids"][nofix_key]

    first = workspace.client.post(f"/api/v1/findings/{lodash_id}/remediate", headers=workspace.headers)
    assert first.status_code == 202, first.text
    selection = first.json()["data"]["candidate_selection"]
    assert first.json()["data"]["target_version"] == "4.17.20"
    assert selection["target_version"] == "4.17.20"
    assert selection["candidates"] == ["4.17.20", "4.17.21"]
    rejected = {row["version"]: row["reason"] for row in selection["rejected_versions"]}
    assert rejected["4.17.15"] == "same_or_older_than_installed"
    assert rejected["not-a-version"] == "invalid_version"
    assert first.json()["data"]["fixed_versions"] == ["4.17.15", "4.17.21", "4.17.20", "not-a-version"]

    second = workspace.client.post(f"/api/v1/findings/{nofix_id}/remediate", headers=workspace.headers)
    assert second.status_code == 202, second.text
    nofix = second.json()["data"]
    assert nofix["target_version"] is None
    assert nofix["candidate_selection"]["candidates"] == []
    assert nofix["status"] == "queued"


def test_queue_failure_marks_remediation_failed(workspace, monkeypatch):
    context = setup_scan(workspace)
    finding_id = _use_vuln(context)

    def _fail(remediation_id):
        raise QueueUnavailableError("broker down")

    monkeypatch.setattr("codeshield_api.remediation_service.enqueue_remediation_validation", _fail)
    response = workspace.client.post(f"/api/v1/findings/{finding_id}/remediate", headers=workspace.headers)
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "queue_unavailable"

    listed = workspace.client.get("/api/v1/remediations", headers=workspace.headers).json()["data"]
    assert len(listed) == 1
    assert listed[0]["status"] == "failed"
    assert "queue was unavailable" in listed[0]["validation_error"]
    assert listed[0]["target_version"] == "4.17.21"

    audit = workspace.client.get(
        "/api/v1/organizations/current/audit-logs?action=remediation.requested", headers=workspace.headers
    )
    assert audit.json()["data"] == []


def test_remediation_list_filters_and_org_isolation(workspace, make_client):
    context = setup_scan(workspace)
    finding_id = _use_vuln(context)
    created = workspace.client.post(f"/api/v1/findings/{finding_id}/remediate", headers=workspace.headers).json()["data"]
    other_row = make_remediation_row(workspace, finding_id, status="approved")

    listed = workspace.client.get("/api/v1/remediations", headers=workspace.headers).json()
    assert listed["meta"]["total"] == 2
    by_status = workspace.client.get("/api/v1/remediations?status=approved", headers=workspace.headers).json()
    assert [row["id"] for row in by_status["data"]] == [other_row]
    by_finding = workspace.client.get(
        f"/api/v1/remediations?finding_id={finding_id}", headers=workspace.headers
    ).json()
    assert by_finding["meta"]["total"] == 2
    assert workspace.client.get(
        "/api/v1/remediations?finding_id=not-a-uuid", headers=workspace.headers
    ).status_code == 400
    paged = workspace.client.get("/api/v1/remediations?limit=1&offset=0", headers=workspace.headers).json()
    assert len(paged["data"]) == 1
    assert paged["meta"] == {"total": 2, "limit": 1, "offset": 0}

    detail = workspace.client.get(f"/api/v1/remediations/{created['id']}", headers=workspace.headers)
    assert detail.status_code == 200
    assert detail.json()["data"]["id"] == created["id"]
    assert workspace.client.get(
        "/api/v1/remediations/00000000-0000-4000-8000-000000000000", headers=workspace.headers
    ).status_code == 404

    other = new_workspace(make_client, "remediation-other@example.com", org_name="Other Org")
    assert other.client.get("/api/v1/remediations", headers=other.headers).json()["data"] == []
    assert other.client.get(f"/api/v1/remediations/{created['id']}", headers=other.headers).status_code == 404
    assert other.client.post(
        f"/api/v1/remediations/{created['id']}/validate", headers=other.headers
    ).status_code == 404
    assert other.client.post(
        f"/api/v1/remediations/{created['id']}/approve", json={}, headers=other.headers
    ).status_code == 404
    assert other.client.get(f"/api/v1/remediations/{created['id']}/patch", headers=other.headers).status_code == 404


def test_validate_remediation_resets_state_and_checks_status(workspace, monkeypatch):
    context = setup_scan(workspace)
    finding_id = _use_vuln(context)

    queued_id = workspace.client.post(f"/api/v1/findings/{finding_id}/remediate", headers=workspace.headers).json()["data"]["id"]
    in_progress = workspace.client.post(f"/api/v1/remediations/{queued_id}/validate", headers=workspace.headers)
    assert in_progress.status_code == 409
    assert in_progress.json()["error"]["code"] == "validation_in_progress"

    validating_id = make_remediation_row(workspace, finding_id, status="validating")
    assert workspace.client.post(
        f"/api/v1/remediations/{validating_id}/validate", headers=workspace.headers
    ).json()["error"]["code"] == "validation_in_progress"

    for decided in ("ready_for_review", "approved", "rejected", "pull_request_opened"):
        row_id = make_remediation_row(workspace, finding_id, status=decided)
        refused = workspace.client.post(f"/api/v1/remediations/{row_id}/validate", headers=workspace.headers)
        assert refused.status_code == 409, (decided, refused.text)
        assert refused.json()["error"]["code"] == "remediation_decided"

    needs_review_id = make_remediation_row(
        workspace,
        finding_id,
        status="needs_review",
        validation_error="Compatibility could not be verified.",
    )
    reset = workspace.client.post(f"/api/v1/remediations/{needs_review_id}/validate", headers=workspace.headers)
    assert reset.status_code == 202, reset.text
    data = reset.json()["data"]
    assert data["status"] == "queued"
    assert data["validation_error"] is None
    assert data["compatibility"] == {}
    assert data["security_rescan"] == {}
    assert data["patch"] is None
    assert data["manifest_path"] is None
    assert data["target_version"] == "4.17.21"

    session = SessionLocal()
    try:
        row = session.get(Remediation, uuid.UUID(needs_review_id))
        assert row.status == "queued"
        assert row.validation_error is None
        assert row.patch is None
        assert row.compatibility == {}
        assert row.security_rescan == {}
    finally:
        session.close()

    failed_id = make_remediation_row(workspace, finding_id, status="failed", validation_error="source_unavailable")
    failed_reset = workspace.client.post(f"/api/v1/remediations/{failed_id}/validate", headers=workspace.headers)
    assert failed_reset.status_code == 202
    assert failed_reset.json()["data"]["status"] == "queued"

    audits = workspace.client.get(
        "/api/v1/organizations/current/audit-logs?action=remediation.revalidation_queued", headers=workspace.headers
    ).json()["data"]
    assert {entry["target_id"] for entry in audits} == {needs_review_id, failed_id}
    assert all(entry["details"]["task_id"] == "test-remediation-task-id" for entry in audits)

    # Queue failure during re-validation leaves an honest failed state.
    retry_id = make_remediation_row(workspace, finding_id, status="needs_review")

    def _fail(remediation_id):
        raise QueueUnavailableError("broker down")

    monkeypatch.setattr("codeshield_api.routers.remediations.enqueue_remediation_validation", _fail)
    unavailable = workspace.client.post(f"/api/v1/remediations/{retry_id}/validate", headers=workspace.headers)
    assert unavailable.status_code == 503
    assert unavailable.json()["error"]["code"] == "queue_unavailable"
    listed = workspace.client.get("/api/v1/remediations?status=failed", headers=workspace.headers).json()["data"]
    assert [row["id"] for row in listed] == [retry_id]
    assert "queue was unavailable" in listed[0]["validation_error"]


def test_approve_and_reject_rules_and_roles(workspace, make_client):
    context = setup_scan(workspace)
    finding_id = _use_vuln(context)
    developer = _invite_user(workspace, make_client, "dev-approver@example.com", "developer")
    admin = _invite_user(workspace, make_client, "admin-approver@example.com", "admin")

    ready_id = make_remediation_row(workspace, finding_id, status="ready_for_review")
    not_ready_id = make_remediation_row(workspace, finding_id, status="queued")

    # Developers cannot approve or reject.
    assert developer.client.post(
        f"/api/v1/remediations/{ready_id}/approve", json={}, headers=developer.headers
    ).status_code == 403
    assert developer.client.post(
        f"/api/v1/remediations/{ready_id}/reject", json={}, headers=developer.headers
    ).json()["error"]["code"] == "insufficient_role"

    # Only ready_for_review proposals can be approved.
    refused = workspace.client.post(
        f"/api/v1/remediations/{not_ready_id}/approve", json={}, headers=workspace.headers
    )
    assert refused.status_code == 409
    assert refused.json()["error"]["code"] == "remediation_not_ready"

    assert workspace.client.post(
        f"/api/v1/remediations/{ready_id}/approve", json={"note": "x" * 501}, headers=workspace.headers
    ).status_code == 422
    assert workspace.client.post(
        f"/api/v1/remediations/{ready_id}/approve", json={"note": "ok", "extra": True}, headers=workspace.headers
    ).status_code == 422

    approved = workspace.client.post(
        f"/api/v1/remediations/{ready_id}/approve",
        json={"note": "  Reviewed and approved  "},
        headers=workspace.headers,
    )
    assert approved.status_code == 200, approved.text
    data = approved.json()["data"]
    assert data["status"] == "approved"
    assert data["approved_by_user_id"] == workspace.user["id"]
    assert data["approved_at"] is not None
    assert data["decision_note"] == "Reviewed and approved"
    assert data["rejected_by_user_id"] is None

    again = workspace.client.post(f"/api/v1/remediations/{ready_id}/approve", json={}, headers=workspace.headers)
    assert again.status_code == 409
    assert again.json()["error"]["code"] == "remediation_not_ready"
    reject_after_approve = workspace.client.post(
        f"/api/v1/remediations/{ready_id}/reject", json={}, headers=workspace.headers
    )
    assert reject_after_approve.status_code == 409
    assert reject_after_approve.json()["error"]["code"] == "remediation_decided"

    # An Admin (not only the Owner) may approve.
    admin_ready_id = make_remediation_row(workspace, finding_id, status="ready_for_review")
    admin_approved = admin.client.post(
        f"/api/v1/remediations/{admin_ready_id}/approve", json={}, headers=admin.headers
    )
    assert admin_approved.status_code == 200, admin_approved.text
    assert admin_approved.json()["data"]["status"] == "approved"
    assert admin_approved.json()["data"]["approved_by_user_id"] == admin.user["id"]
    assert admin_approved.json()["data"]["decision_note"] is None

    # needs_review proposals cannot be approved but can be rejected.
    needs_review_id = make_remediation_row(workspace, finding_id, status="needs_review")
    assert workspace.client.post(
        f"/api/v1/remediations/{needs_review_id}/approve", json={}, headers=workspace.headers
    ).json()["error"]["code"] == "remediation_not_ready"
    rejected = workspace.client.post(
        f"/api/v1/remediations/{needs_review_id}/reject",
        json={"note": "Upgrade breaks API"},
        headers=workspace.headers,
    )
    assert rejected.status_code == 200, rejected.text
    rejected_data = rejected.json()["data"]
    assert rejected_data["status"] == "rejected"
    assert rejected_data["rejected_by_user_id"] == workspace.user["id"]
    assert rejected_data["rejected_at"] is not None
    assert rejected_data["decision_note"] == "Upgrade breaks API"
    assert workspace.client.post(
        f"/api/v1/remediations/{needs_review_id}/reject", json={}, headers=workspace.headers
    ).json()["error"]["code"] == "remediation_decided"

    # A decided (approved/rejected) proposal cannot be re-validated or rejected.
    assert workspace.client.post(
        f"/api/v1/remediations/{needs_review_id}/validate", headers=workspace.headers
    ).status_code == 409

    approvals = workspace.client.get(
        "/api/v1/organizations/current/audit-logs?action=remediation.approved", headers=workspace.headers
    ).json()["data"]
    assert len(approvals) == 2
    assert {entry["target_id"] for entry in approvals} == {ready_id, admin_ready_id}
    rejections = workspace.client.get(
        "/api/v1/organizations/current/audit-logs?action=remediation.rejected", headers=workspace.headers
    ).json()["data"]
    assert [entry["target_id"] for entry in rejections] == [needs_review_id]
    assert rejections[0]["details"]["note"] == "Upgrade breaks API"


def test_patch_download_requires_approval_and_audits(workspace):
    context = setup_scan(workspace)
    finding_id = _use_vuln(context)

    ready_id = make_remediation_row(workspace, finding_id, status="ready_for_review")
    blocked = workspace.client.get(f"/api/v1/remediations/{ready_id}/patch", headers=workspace.headers)
    assert blocked.status_code == 409
    assert blocked.json()["error"]["code"] == "remediation_not_approved"

    now = utcnow()
    approved_id = make_remediation_row(
        workspace,
        finding_id,
        status="approved",
        approved_by_user_id=uuid.UUID(workspace.user["id"]),
        approved_at=now,
    )
    downloaded = workspace.client.get(f"/api/v1/remediations/{approved_id}/patch", headers=workspace.headers)
    assert downloaded.status_code == 200, downloaded.text
    assert downloaded.headers["content-type"].startswith("text/x-diff")
    assert (
        downloaded.headers["content-disposition"]
        == f'attachment; filename="codeshield-remediation-{approved_id[:8]}.patch"'
    )
    assert downloaded.headers["x-content-type-options"] == "nosniff"
    assert downloaded.headers["cache-control"] == "no-store"
    text = downloaded.text
    assert "--- a/package.json" in text
    assert '-{"lodash": "4.17.15"}' in text
    assert '+{"lodash": "4.17.21"}' in text

    audit = workspace.client.get(
        "/api/v1/organizations/current/audit-logs?action=remediation.patch_downloaded", headers=workspace.headers
    ).json()["data"]
    assert len(audit) == 1
    assert audit[0]["target_id"] == approved_id
    assert audit[0]["details"]["finding_id"] == finding_id

    opened_id = make_remediation_row(workspace, finding_id, status="pull_request_opened", pull_request={"number": 7})
    assert workspace.client.get(f"/api/v1/remediations/{opened_id}/patch", headers=workspace.headers).status_code == 200

    empty_patch_id = make_remediation_row(workspace, finding_id, status="approved", patch={})
    missing = workspace.client.get(f"/api/v1/remediations/{empty_patch_id}/patch", headers=workspace.headers)
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "patch_not_available"

    rejected_id = make_remediation_row(workspace, finding_id, status="rejected")
    assert workspace.client.get(f"/api/v1/remediations/{rejected_id}/patch", headers=workspace.headers).status_code == 409


def test_pull_request_gates(workspace, monkeypatch):
    context = setup_scan(workspace)
    finding_id = _use_vuln(context)

    ready_id = make_remediation_row(workspace, finding_id, status="ready_for_review")
    not_approved = workspace.client.post(
        f"/api/v1/remediations/{ready_id}/pull-request", json={}, headers=workspace.headers
    )
    assert not_approved.status_code == 409
    assert not_approved.json()["error"]["code"] == "remediation_not_approved"

    approved_id = make_remediation_row(workspace, finding_id, status="approved")
    unconfigured = workspace.client.post(
        f"/api/v1/remediations/{approved_id}/pull-request", json={}, headers=workspace.headers
    )
    assert unconfigured.status_code == 409
    assert unconfigured.json()["error"]["code"] == "integration_not_configured"

    existing_id = make_remediation_row(
        workspace, finding_id, status="approved", pull_request={"number": 1, "url": "https://example.com/pr/1"}
    )
    exists = workspace.client.post(
        f"/api/v1/remediations/{existing_id}/pull-request", json={}, headers=workspace.headers
    )
    assert exists.status_code == 409
    assert exists.json()["error"]["code"] == "pull_request_exists"

    # Invalid branch names and extra fields are rejected by schema validation.
    assert workspace.client.post(
        f"/api/v1/remediations/{approved_id}/pull-request", json={"branch_name": "../evil"}, headers=workspace.headers
    ).status_code == 422
    assert workspace.client.post(
        f"/api/v1/remediations/{approved_id}/pull-request", json={"branch_name": "-bad"}, headers=workspace.headers
    ).status_code == 422
    assert workspace.client.post(
        f"/api/v1/remediations/{approved_id}/pull-request", json={"extra": 1}, headers=workspace.headers
    ).status_code == 422

    # With GitHub App configured, ZIP-only repositories still cannot open PRs.
    monkeypatch.setattr(type(get_settings()), "github_app_configured", property(lambda self: True))
    zip_repo = workspace.client.post(
        f"/api/v1/remediations/{approved_id}/pull-request", json={}, headers=workspace.headers
    )
    assert zip_repo.status_code == 409
    assert zip_repo.json()["error"]["code"] == "pull_request_not_supported"

    # Developer role is refused before any of the above checks.
    invitation = workspace.client.post(
        "/api/v1/organizations/current/invitations",
        json={"email": "dev-pr@example.com", "role": "developer"},
        headers=workspace.headers,
    )
    from conftest import new_workspace

    developer = new_workspace(
        lambda: _new_client_like(workspace), "dev-pr@example.com", org_name=None
    )
    developer.client.post(
        "/api/v1/invitations/accept", json={"token": invitation.json()["data"]["token"]}, headers=developer.auth
    )
    developer.org_id = workspace.org_id
    forbidden = developer.client.post(
        f"/api/v1/remediations/{approved_id}/pull-request", json={}, headers=developer.headers
    )
    assert forbidden.status_code == 403
    assert forbidden.json()["error"]["code"] == "insufficient_role"


def _new_client_like(ws):
    from fastapi.testclient import TestClient

    from codeshield_api.main import app

    return TestClient(app)


def test_pull_request_success_with_connected_installation(workspace, monkeypatch):
    context = setup_scan(workspace)
    finding_id = _use_vuln(context)
    repository_id = context["repository_id"]

    installation = workspace.client.post(
        "/api/v1/integrations/github/installations",
        json={
            "installation_id": "98765",
            "account_login": "acme",
            "access_token": "ghs_valid_installation_token_123",
            "token_expires_at": (utcnow() + timedelta(days=1)).isoformat().replace("+00:00", "Z"),
        },
        headers=workspace.headers,
    )
    assert installation.status_code == 201, installation.text
    installation_pk = installation.json()["data"]["id"]

    session = SessionLocal()
    try:
        repo = session.get(Repository, uuid.UUID(repository_id))
        repo.source_type = "github"
        repo.provider_full_name = "acme/widgets"
        repo.installation_id = uuid.UUID(installation_pk)
        session.commit()
    finally:
        session.close()

    monkeypatch.setattr(type(get_settings()), "github_app_configured", property(lambda self: True))
    captured: dict = {}

    def _fake_pr(item, repo_arg, *, token, title, body, branch_name):
        captured.update(
            {
                "remediation_id": str(item.id),
                "repository": repo_arg.provider_full_name,
                "token": token,
                "title": title,
                "body": body,
                "branch_name": branch_name,
            }
        )
        return {
            "provider": "github",
            "repository": repo_arg.provider_full_name,
            "number": 42,
            "url": "https://github.com/acme/widgets/pull/42",
            "state": "open",
            "title": title or "security: upgrade lodash to 4.17.21",
            "head": branch_name or f"codeshield/fix-lodash-4.17.21-abcdef12",
            "base": "main",
            "commit_sha": "c" * 40,
            "files": ["package.json"],
            "auto_merge": False,
        }

    monkeypatch.setattr("codeshield_api.routers.remediations.create_github_pull_request", _fake_pr)
    approved_id = make_remediation_row(workspace, finding_id, status="approved")
    opened = workspace.client.post(
        f"/api/v1/remediations/{approved_id}/pull-request",
        json={"title": "Bump lodash", "body": "Fixes advisory", "branch_name": "codeshield/fix-lodash"},
        headers=workspace.headers,
    )
    assert opened.status_code == 200, opened.text
    data = opened.json()["data"]
    assert data["status"] == "pull_request_opened"
    assert data["pull_request"]["number"] == 42
    assert data["pull_request"]["url"] == "https://github.com/acme/widgets/pull/42"
    assert data["pull_request"]["auto_merge"] is False
    assert captured["remediation_id"] == approved_id
    assert captured["repository"] == "acme/widgets"
    assert captured["token"] == "ghs_valid_installation_token_123"
    assert captured["title"] == "Bump lodash"
    assert captured["body"] == "Fixes advisory"
    assert captured["branch_name"] == "codeshield/fix-lodash"

    again = workspace.client.post(
        f"/api/v1/remediations/{approved_id}/pull-request", json={}, headers=workspace.headers
    )
    assert again.status_code == 409
    assert again.json()["error"]["code"] == "pull_request_exists"

    audit = workspace.client.get(
        "/api/v1/organizations/current/audit-logs?action=remediation.pull_request_opened", headers=workspace.headers
    ).json()["data"]
    assert len(audit) == 1
    assert audit[0]["details"]["number"] == 42
    assert audit[0]["details"]["repository"] == "acme/widgets"

    # The approved patch stays downloadable after a PR is opened.
    assert workspace.client.get(f"/api/v1/remediations/{approved_id}/patch", headers=workspace.headers).status_code == 200

    # Expired installation tokens are refused.
    expired_installation = workspace.client.post(
        "/api/v1/integrations/github/installations",
        json={
            "installation_id": "11111",
            "account_login": "acme",
            "access_token": "ghs_expired_installation_token_1",
            "token_expires_at": (utcnow() - timedelta(days=1)).isoformat().replace("+00:00", "Z"),
        },
        headers=workspace.headers,
    )
    assert expired_installation.status_code == 201
    session = SessionLocal()
    try:
        repo = session.get(Repository, uuid.UUID(repository_id))
        repo.installation_id = uuid.UUID(expired_installation.json()["data"]["id"])
        session.commit()
    finally:
        session.close()
    expired_row = make_remediation_row(workspace, finding_id, status="approved")
    expired = workspace.client.post(
        f"/api/v1/remediations/{expired_row}/pull-request", json={}, headers=workspace.headers
    )
    assert expired.status_code == 409
    assert expired.json()["error"]["code"] == "github_token_expired"

"""Scan queueing, retrieval, logs, SBOM, packages and async failure handling."""

from __future__ import annotations

import uuid
from pathlib import Path

from codeshield_api.db import SessionLocal
from codeshield_api.models import Repository, Scan
from codeshield_api.queue import QueueUnavailableError

from conftest import complete_scan, import_zip, setup_scan


def _project(ws, name="Demo Project"):
    response = ws.client.post("/api/v1/projects", json={"name": name}, headers=ws.headers)
    assert response.status_code == 201, response.text
    return response.json()["data"]


def test_scan_creation_returns_202_and_records_task(workspace):
    project = _project(workspace)
    imported = import_zip(workspace, project["id"])
    assert imported.status_code == 201
    repo_id = imported.json()["data"]["id"]

    response = workspace.client.post("/api/v1/scans", json={"repository_id": repo_id}, headers=workspace.headers)
    assert response.status_code == 202, response.text
    data = response.json()["data"]
    assert data["status"] == "queued"
    assert data["repository_id"] == repo_id
    assert data["repository_name"] == "demo-repo"
    assert data["trigger"] == "manual"
    assert data["package_count"] == 0
    assert data["finding_count"] == 0

    session = SessionLocal()
    try:
        scan = session.get(Scan, uuid.UUID(data["id"]))
        assert scan.task_id == "test-scan-task-id"
        assert scan.status == "queued"
    finally:
        session.close()

    logs = workspace.client.get("/api/v1/organizations/current/audit-logs?action=scan.queued", headers=workspace.headers)
    assert logs.status_code == 200
    assert len(logs.json()["data"]) == 1
    assert logs.json()["data"][0]["target_id"] == data["id"]


def test_scan_creation_rejects_missing_or_unimported_repository(workspace):
    project = _project(workspace)
    imported = import_zip(workspace, project["id"])
    repo_id = imported.json()["data"]["id"]

    unknown = workspace.client.post(
        "/api/v1/scans", json={"repository_id": "00000000-0000-4000-8000-000000000000"}, headers=workspace.headers
    )
    assert unknown.status_code == 404
    assert unknown.json()["error"]["code"] == "not_found"

    bad_uuid = workspace.client.post("/api/v1/scans", json={"repository_id": "not-a-uuid"}, headers=workspace.headers)
    assert bad_uuid.status_code == 422

    # Archive file disappeared from storage.
    session = SessionLocal()
    try:
        repo = session.get(Repository, uuid.UUID(repo_id))
        path = Path(repo.archive_path)
    finally:
        session.close()
    path.unlink()
    missing = workspace.client.post("/api/v1/scans", json={"repository_id": repo_id}, headers=workspace.headers)
    assert missing.status_code == 409
    assert missing.json()["error"]["code"] == "archive_missing"

    # Repository row with no archive_path at all.
    from datetime import datetime, timezone

    session = SessionLocal()
    try:
        now = datetime.now(timezone.utc)
        repo = Repository(
            organization_id=uuid.UUID(workspace.org_id),
            project_id=uuid.UUID(project["id"]),
            name="no-archive",
            source_type="github",
            archive_path=None,
            created_at=now,
            updated_at=now,
        )
        session.add(repo)
        session.commit()
        unimported_id = str(repo.id)
    finally:
        session.close()

    unimported = workspace.client.post("/api/v1/scans", json={"repository_id": unimported_id}, headers=workspace.headers)
    assert unimported.status_code == 400
    assert unimported.json()["error"]["code"] == "repository_not_imported"


def test_queue_failure_marks_scan_failed_and_returns_503(workspace, monkeypatch):
    project = _project(workspace)
    imported = import_zip(workspace, project["id"])
    repo_id = imported.json()["data"]["id"]

    def _fail(scan_id):
        raise QueueUnavailableError("broker down")

    monkeypatch.setattr("codeshield_api.routers.scans.enqueue_scan", _fail)
    response = workspace.client.post("/api/v1/scans", json={"repository_id": repo_id}, headers=workspace.headers)
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "queue_unavailable"

    session = SessionLocal()
    try:
        scan = session.query(Scan).filter(Scan.repository_id == uuid.UUID(repo_id)).one()
        assert scan.status == "failed"
        assert scan.error_code == "QUEUE_UNAVAILABLE"
        assert scan.completed_at is not None
    finally:
        session.close()

    # The failed attempt is visible in scan history for honest reporting.
    listed = workspace.client.get("/api/v1/scans", headers=workspace.headers)
    assert listed.status_code == 200
    assert listed.json()["meta"]["total"] == 1
    assert listed.json()["data"][0]["status"] == "failed"
    assert listed.json()["data"][0]["error_code"] == "QUEUE_UNAVAILABLE"


def test_completed_scan_detail_findings_logs_packages_sbom(workspace):
    context = setup_scan(workspace)
    scan_id = context["scan_id"]

    detail = workspace.client.get(f"/api/v1/scans/{scan_id}", headers=workspace.headers)
    assert detail.status_code == 200
    data = detail.json()["data"]
    assert data["status"] == "completed"
    assert data["repository_name"] == "demo-repo"
    assert data["package_count"] == 1
    assert data["finding_count"] == 2
    assert data["severity_counts"]["critical"] == 2
    assert data["started_at"] is not None
    assert data["completed_at"] is not None
    assert data["scanner_versions"]["secrets"]["producer"] == "Gitleaks"
    assert data["warnings"] == ["SBOM generated by the built-in cataloger fallback."]
    assert data["duration_ms"] == 1500

    logs = workspace.client.get(f"/api/v1/scans/{scan_id}/logs", headers=workspace.headers)
    assert logs.status_code == 200
    messages = [entry["message"] for entry in logs.json()["data"]]
    assert any("Scan completed" in message for message in messages)

    findings = workspace.client.get(f"/api/v1/scans/{scan_id}/findings", headers=workspace.headers)
    assert findings.status_code == 200
    rows = findings.json()["data"]
    assert findings.json()["meta"]["total"] == 2
    assert len(rows) == 2
    assert rows[0]["risk_score"] >= rows[1]["risk_score"]
    assert {row["finding_type"] for row in rows} == {"vulnerability", "secret"}
    assert all(row["repository_name"] == "demo-repo" for row in rows)

    paged = workspace.client.get(f"/api/v1/scans/{scan_id}/findings?limit=1&offset=0", headers=workspace.headers)
    assert len(paged.json()["data"]) == 1
    assert paged.json()["meta"]["total"] == 2

    packages = workspace.client.get(f"/api/v1/scans/{scan_id}/packages", headers=workspace.headers)
    assert packages.status_code == 200
    assert packages.json()["meta"]["total"] == 1
    package = packages.json()["data"][0]
    assert package["name"] == "lodash"
    assert package["license_category"] == "permissive"
    assert package["direct"] is True

    sbom_meta = workspace.client.get(f"/api/v1/scans/{scan_id}/sbom", headers=workspace.headers)
    assert sbom_meta.status_code == 200
    sbom = sbom_meta.json()["data"]
    assert sbom["scan_id"] == scan_id
    assert sbom["sha256"] == "a" * 64
    assert sbom["package_count"] == 1
    assert "document" not in sbom

    sbom_full = workspace.client.get(f"/api/v1/scans/{scan_id}/sbom?include_document=true", headers=workspace.headers)
    assert sbom_full.status_code == 200
    assert sbom_full.json()["data"]["document"]["bomFormat"] == "CycloneDX"


def test_scan_listing_filters_and_pagination(workspace):
    project = _project(workspace)
    first_repo = import_zip(workspace, project["id"], name="alpha").json()["data"]["id"]
    second_repo = import_zip(workspace, project["id"], name="beta").json()["data"]["id"]

    first_scan = workspace.client.post("/api/v1/scans", json={"repository_id": first_repo}, headers=workspace.headers).json()["data"]["id"]
    second_scan = workspace.client.post("/api/v1/scans", json={"repository_id": second_repo}, headers=workspace.headers).json()["data"]["id"]
    complete_scan(first_scan)

    listed = workspace.client.get("/api/v1/scans", headers=workspace.headers)
    assert listed.status_code == 200
    body = listed.json()
    assert body["meta"] == {"total": 2, "limit": 25, "offset": 0}
    by_id = {row["id"]: row for row in body["data"]}
    assert by_id[first_scan]["status"] == "completed"
    assert by_id[second_scan]["status"] == "queued"

    completed = workspace.client.get("/api/v1/scans?status=completed", headers=workspace.headers)
    assert [row["id"] for row in completed.json()["data"]] == [first_scan]
    assert completed.json()["meta"]["total"] == 1

    by_repo = workspace.client.get(f"/api/v1/scans?repository_id={second_repo}", headers=workspace.headers)
    assert [row["id"] for row in by_repo.json()["data"]] == [second_scan]

    by_project = workspace.client.get(f"/api/v1/scans?project_id={project['id']}", headers=workspace.headers)
    assert by_project.json()["meta"]["total"] == 2

    paged = workspace.client.get("/api/v1/scans?limit=1&offset=0", headers=workspace.headers)
    assert len(paged.json()["data"]) == 1
    assert paged.json()["meta"]["limit"] == 1

    invalid = workspace.client.get("/api/v1/scans?repository_id=not-a-uuid", headers=workspace.headers)
    assert invalid.status_code == 400
    assert invalid.json()["error"]["code"] == "invalid_identifier"


def test_scan_history_is_isolated_between_organizations(workspace, make_client):
    from conftest import new_workspace

    context = setup_scan(workspace)
    other = new_workspace(make_client, "scan-isolation@example.com", org_name="Isolated Org")

    assert other.client.get(f"/api/v1/scans/{context['scan_id']}", headers=other.headers).status_code == 404
    assert other.client.get(f"/api/v1/scans/{context['scan_id']}/findings", headers=other.headers).status_code == 404
    assert other.client.get(f"/api/v1/scans/{context['scan_id']}/logs", headers=other.headers).status_code == 404
    assert other.client.get(f"/api/v1/scans/{context['scan_id']}/sbom", headers=other.headers).status_code == 404
    assert other.client.get(f"/api/v1/scans/{context['scan_id']}/packages", headers=other.headers).status_code == 404
    assert other.client.get("/api/v1/scans", headers=other.headers).json()["data"] == []
    assert other.client.get(f"/api/v1/projects/{context['project_id']}/sbom", headers=other.headers).status_code == 404


def test_unknown_scan_identifiers(workspace):
    assert workspace.client.get("/api/v1/scans/not-a-uuid", headers=workspace.headers).status_code == 400
    missing = workspace.client.get(
        "/api/v1/scans/00000000-0000-4000-8000-000000000000", headers=workspace.headers
    )
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "not_found"

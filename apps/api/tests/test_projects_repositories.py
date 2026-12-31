"""Projects, secure ZIP repository import, SBOM access and tenant isolation."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

from codeshield_api.config import get_settings

from conftest import DEFAULT_REPO_FILES, create_org, import_zip, new_workspace, setup_scan, zip_bytes


def _zip_with_entry(name: str, content: str = "data") -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        info = zipfile.ZipInfo(name)
        archive.writestr(info, content)
    raw = buffer.getvalue()
    # On Windows zipfile normalizes "\" to "/" while writing; restore the raw bytes
    # so the server-side validator is exercised against a hostile archive.
    if "\\" in name:
        normalized = name.replace("\\", "/").encode("utf-8")
        hostile = name.encode("utf-8")
        assert len(normalized) == len(hostile)
        raw = raw.replace(normalized, hostile)
    return raw


def _mark_encrypted(data: bytes) -> bytes:
    mutable = bytearray(data)
    central = mutable.find(b"PK\x01\x02")
    assert central >= 0
    flags = int.from_bytes(mutable[central + 8 : central + 10], "little") | 0x1
    mutable[central + 8 : central + 10] = flags.to_bytes(2, "little")
    return bytes(mutable)


def _create_project(ws, name: str = "Demo Project", description: str = "Primary app"):
    response = ws.client.post("/api/v1/projects", json={"name": name, "description": description}, headers=ws.headers)
    assert response.status_code == 201, response.text
    return response.json()["data"]


def test_project_crud_counts_and_duplicate_name(workspace, make_client):
    created = _create_project(workspace, "Payments API")
    project_id = created["id"]
    assert created["name"] == "Payments API"
    assert created["description"] == "Primary app"
    assert created["counts"] == {
        "repositories": 0,
        "open_findings": 0,
        "critical_findings": 0,
        "high_findings": 0,
    }

    duplicate = workspace.client.post("/api/v1/projects", json={"name": "Payments API"}, headers=workspace.headers)
    assert duplicate.status_code == 409
    assert duplicate.json()["error"]["code"] == "project_exists"

    listed = workspace.client.get("/api/v1/projects", headers=workspace.headers)
    assert listed.status_code == 200
    assert [row["id"] for row in listed.json()["data"]] == [project_id]

    updated = workspace.client.patch(
        f"/api/v1/projects/{project_id}",
        json={"name": "Payments Core", "description": "Updated"},
        headers=workspace.headers,
    )
    assert updated.status_code == 200
    assert updated.json()["data"]["name"] == "Payments Core"
    assert updated.json()["data"]["description"] == "Updated"

    fetched = workspace.client.get(f"/api/v1/projects/{project_id}", headers=workspace.headers)
    assert fetched.status_code == 200
    assert fetched.json()["data"]["name"] == "Payments Core"

    deleted = workspace.client.delete(f"/api/v1/projects/{project_id}", headers=workspace.headers)
    assert deleted.status_code == 204
    assert workspace.client.get(f"/api/v1/projects/{project_id}", headers=workspace.headers).status_code == 404

    # A different organization cannot see or touch the project.
    other = new_workspace(make_client, "other@example.com", org_name="Other Org")
    assert other.client.get(f"/api/v1/projects/{project_id}", headers=other.headers).status_code == 404
    assert other.client.delete(f"/api/v1/projects/{project_id}", headers=other.headers).status_code == 404


def test_project_counts_reflect_repositories_and_open_findings(workspace):
    context = setup_scan(workspace)
    project = workspace.client.get(f"/api/v1/projects/{context['project_id']}", headers=workspace.headers)
    assert project.status_code == 200
    counts = project.json()["data"]["counts"]
    assert counts["repositories"] == 1
    assert counts["open_findings"] == 2
    assert counts["critical_findings"] == 2
    assert counts["high_findings"] == 0

    # Marking one finding resolved reduces the open counter but keeps repository count.
    vuln_id = context["finding_ids"]["vulnerability"]
    patched = workspace.client.patch(f"/api/v1/findings/{vuln_id}", json={"status": "resolved"}, headers=workspace.headers)
    assert patched.status_code == 200
    counts = workspace.client.get(f"/api/v1/projects/{context['project_id']}", headers=workspace.headers).json()["data"]["counts"]
    assert counts["open_findings"] == 1


def test_project_delete_blocked_while_scans_active(workspace):
    project = _create_project(workspace)
    imported = import_zip(workspace, project["id"])
    assert imported.status_code == 201, imported.text
    repo_id = imported.json()["data"]["id"]
    scan = workspace.client.post("/api/v1/scans", json={"repository_id": repo_id}, headers=workspace.headers)
    assert scan.status_code == 202

    blocked = workspace.client.delete(f"/api/v1/projects/{project['id']}", headers=workspace.headers)
    assert blocked.status_code == 409
    assert blocked.json()["error"]["code"] == "project_busy"

    # Once the scan is no longer queued/running the delete succeeds (cascade).
    from codeshield_api.db import SessionLocal
    from codeshield_api.models import Scan

    session = SessionLocal()
    try:
        row = session.get(Scan, __import__("uuid").UUID(scan.json()["data"]["id"]))
        row.status = "completed"
        session.commit()
    finally:
        session.close()

    allowed = workspace.client.delete(f"/api/v1/projects/{project['id']}", headers=workspace.headers)
    assert allowed.status_code == 204
    assert workspace.client.get("/api/v1/repositories", headers=workspace.headers).json()["data"] == []


def test_zip_import_success_listing_and_detail(workspace):
    project = _create_project(workspace)
    imported = import_zip(workspace, project["id"], name="  Demo   Repo  ")
    assert imported.status_code == 201, imported.text
    data = imported.json()["data"]
    assert data["name"] == "Demo Repo"
    assert data["source_type"] == "zip_upload"
    assert data["project_id"] == project["id"]
    assert data["has_archive"] is True
    assert data["archive_size_bytes"] > 0
    assert len(data["archive_sha256"]) == 64
    assert data["latest_scan"] is None

    archive_path = Path(get_settings().upload_dir) / workspace.org_id / f"{data['id']}.zip"
    assert archive_path.is_file()

    duplicate = import_zip(workspace, project["id"], name="Demo Repo")
    assert duplicate.status_code == 409
    assert duplicate.json()["error"]["code"] == "repository_exists"

    listed = workspace.client.get("/api/v1/repositories", headers=workspace.headers)
    assert listed.status_code == 200
    assert [row["id"] for row in listed.json()["data"]] == [data["id"]]
    filtered = workspace.client.get(
        f"/api/v1/repositories?project_id={project['id']}", headers=workspace.headers
    )
    assert len(filtered.json()["data"]) == 1

    other_project = _create_project(workspace, "Second Project")
    assert workspace.client.get(f"/api/v1/repositories?project_id={other_project['id']}", headers=workspace.headers).json()["data"] == []

    detail = workspace.client.get(f"/api/v1/repositories/{data['id']}", headers=workspace.headers)
    assert detail.status_code == 200
    assert detail.json()["data"]["id"] == data["id"]

    # Projects cannot receive repositories from a foreign organization id or unknown project.
    missing = import_zip(workspace, "00000000-0000-4000-8000-000000000000")
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "not_found"


def test_zip_import_rejects_unsafe_or_invalid_archives(workspace):
    project = _create_project(workspace)

    not_zip = import_zip(workspace, project["id"], filename="repo.zip", content=b"this is not a zip")
    assert not_zip.status_code == 400
    assert not_zip.json()["error"]["code"] == "invalid_archive"

    wrong_ext = import_zip(workspace, project["id"], filename="repo.tar.gz", content=zip_bytes(DEFAULT_REPO_FILES))
    assert wrong_ext.status_code == 400
    assert wrong_ext.json()["error"]["code"] == "invalid_archive"

    empty = import_zip(workspace, project["id"], content=b"")
    assert empty.status_code == 400
    assert empty.json()["error"]["code"] == "empty_upload"

    empty_zip = import_zip(workspace, project["id"], content=_empty_zip())
    assert empty_zip.status_code == 400
    assert empty_zip.json()["error"]["code"] == "invalid_archive"

    encrypted = import_zip(workspace, project["id"], content=_mark_encrypted(zip_bytes(DEFAULT_REPO_FILES)))
    assert encrypted.status_code == 400
    assert encrypted.json()["error"]["code"] == "encrypted_archive"

    for bad_name in ("../evil.txt", "/etc/passwd", "C:/windows/win.ini", "demo\\evil.txt", "a/../../b.txt"):
        traversal = import_zip(workspace, project["id"], content=_zip_with_entry(bad_name))
        assert traversal.status_code == 400, (bad_name, traversal.text)
        assert traversal.json()["error"]["code"] == "invalid_archive"

    bad_name = import_zip(workspace, project["id"], name="bad\x07name")
    assert bad_name.status_code == 400
    assert bad_name.json()["error"]["code"] == "invalid_name"

    # None of the rejected uploads created a repository row or left temp files.
    assert workspace.client.get("/api/v1/repositories", headers=workspace.headers).json()["data"] == []
    org_upload_dir = Path(get_settings().upload_dir) / workspace.org_id
    assert not list(org_upload_dir.glob("*.part"))
    assert not list(org_upload_dir.glob("*.zip"))


def _empty_zip() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w"):
        pass
    return buffer.getvalue()


def test_zip_import_enforces_size_limit(workspace, monkeypatch):
    project = _create_project(workspace)
    settings = get_settings()
    monkeypatch.setattr(settings, "max_upload_bytes", 128)
    big = import_zip(workspace, project["id"], content=zip_bytes({"package.json": "{" + "a" * 500 + "}"}))
    assert big.status_code == 413
    assert big.json()["error"]["code"] == "file_too_large"
    org_upload_dir = Path(settings.upload_dir) / workspace.org_id
    assert not list(org_upload_dir.glob("*.part"))


def test_github_import_requires_configured_integration(workspace):
    project = _create_project(workspace)
    response = workspace.client.post(
        "/api/v1/repositories/import-github",
        json={"project_id": project["id"], "name": "gh-repo", "full_name": "acme/widgets"},
        headers=workspace.headers,
    )
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "integration_not_configured"


def test_delete_repository_rules_and_rbac(workspace, make_client):
    project = _create_project(workspace)
    clean = import_zip(workspace, project["id"], name="clean-repo")
    assert clean.status_code == 201
    clean_id = clean.json()["data"]["id"]

    # Developer cannot delete repositories.
    invitation = workspace.client.post(
        "/api/v1/organizations/current/invitations",
        json={"email": "dev-delete@example.com", "role": "developer"},
        headers=workspace.headers,
    )
    dev_token = invitation.json()["data"]["token"]
    dev = new_workspace(make_client, "dev-delete@example.com", org_name=None)
    accepted = dev.client.post("/api/v1/invitations/accept", json={"token": dev_token}, headers=dev.auth)
    assert accepted.status_code == 200
    dev.org_id = workspace.org_id
    assert dev.client.delete(f"/api/v1/repositories/{clean_id}", headers=dev.headers).status_code == 403

    deleted = workspace.client.delete(f"/api/v1/repositories/{clean_id}", headers=workspace.headers)
    assert deleted.status_code == 204
    archive = Path(get_settings().upload_dir) / workspace.org_id / f"{clean_id}.zip"
    assert not archive.exists()
    assert workspace.client.get(f"/api/v1/repositories/{clean_id}", headers=workspace.headers).status_code == 404

    # Repositories with scan history cannot be deleted.
    context = setup_scan(workspace, project_name="History Project", repo_name="scanned-repo")
    with_history = workspace.client.delete(
        f"/api/v1/repositories/{context['repository_id']}", headers=workspace.headers
    )
    assert with_history.status_code == 409
    assert with_history.json()["error"]["code"] == "repository_has_scans"


def test_scan_creation_and_sbom_project_endpoint(workspace):
    context = setup_scan(workspace)
    scan_id = context["scan_id"]
    project_id = context["project_id"]

    before = workspace.client.get(f"/api/v1/projects/{project_id}/sbom", headers=workspace.headers)
    assert before.status_code == 200
    sbom = before.json()["data"]
    assert sbom["format"].startswith("CycloneDX")
    assert sbom["project_id"] == project_id
    assert sbom["scan_status"] == "completed"
    assert sbom["package_count"] == 1
    assert sbom["document"]["bomFormat"] == "CycloneDX"
    assert "codeshield-native-cataloger" in str(sbom["scanner_versions"])

    by_scan = workspace.client.get(f"/api/v1/projects/{project_id}/sbom?scan_id={scan_id}", headers=workspace.headers)
    assert by_scan.status_code == 200
    assert by_scan.json()["data"]["scan_id"] == scan_id

    empty_project = _create_project(workspace, "Empty Project")
    missing = workspace.client.get(f"/api/v1/projects/{empty_project['id']}/sbom", headers=workspace.headers)
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "sbom_not_found"


def test_repository_import_assigns_org_and_rejects_cross_org_project(workspace, make_client):
    other = new_workspace(make_client, "foreign-project@example.com", org_name="Foreign Org")
    project = _create_project(other, "Foreign Project")
    response = import_zip(workspace, project["id"], name="stolen")
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"

def test_foreign_org_cannot_read_repository_scan_or_findings(workspace, make_client):
    context = setup_scan(workspace)
    other = new_workspace(make_client, "foreign-reader@example.com", org_name="Foreign Reader Org")

    # Resource identifiers are not capabilities: another tenant must not be
    # able to read these records by guessing or learning their UUIDs.
    assert other.client.get(
        f"/api/v1/repositories/{context['repository_id']}", headers=other.headers
    ).status_code == 404
    assert other.client.get(
        f"/api/v1/scans/{context['scan_id']}", headers=other.headers
    ).status_code == 404
    assert other.client.get(
        f"/api/v1/scans/{context['scan_id']}/findings", headers=other.headers
    ).status_code == 404
    assert other.client.get(
        f"/api/v1/findings/{context['finding_ids']['vulnerability']}", headers=other.headers
    ).status_code == 404
    assert other.client.get(
        f"/api/v1/scans/{context['scan_id']}/sbom", headers=other.headers
    ).status_code == 404

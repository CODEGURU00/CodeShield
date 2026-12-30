"""Shared fixtures for API integration tests.

Tests run against the real PostgreSQL ``codeshield_test`` database. The Celery
broker is pointed at the in-memory transport so queueing never reaches Redis or
a live worker, and the LLM provider is disabled so the analyst runs in its
deterministic mode. Each test starts and ends with an empty database.
"""

from __future__ import annotations

import contextlib
import io
import os
import tempfile
import uuid
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from cryptography.fernet import Fernet

TEST_DATABASE_URL = "postgresql+psycopg://codeshield:codeshield_dev_password@127.0.0.1:5432/codeshield_test"

# Configure the application before any codeshield_api module builds its engine/settings.
os.environ["CODESHIELD_APP_ENV"] = "test"
os.environ["DATABASE_URL"] = TEST_DATABASE_URL
os.environ["RATE_LIMIT_ENABLED"] = "false"
os.environ["CELERY_BROKER_URL"] = "memory://"
os.environ["CELERY_RESULT_BACKEND"] = ""
os.environ["LLM_PROVIDER"] = "none"
os.environ["LLM_API_KEY"] = ""
os.environ["LLM_MODEL"] = ""
os.environ["LLM_BASE_URL"] = ""
os.environ["GITHUB_APP_ID"] = ""
os.environ["GITHUB_APP_PRIVATE_KEY"] = ""
os.environ["GITHUB_WEBHOOK_SECRET"] = ""
os.environ["GITHUB_TOKEN_ENCRYPTION_KEY"] = ""
os.environ["EXPOSE_PASSWORD_RESET_TOKEN"] = "true"
os.environ["EPSS_ENABLED"] = "false"
os.environ["DATA_DIR"] = tempfile.mkdtemp(prefix="codeshield-api-tests-")
os.environ["JWT_SECRET"] = "api-test-jwt-secret-that-is-long-enough-for-hs256-0001"
os.environ["ENCRYPTION_KEY"] = Fernet.generate_key().decode("ascii")

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import select, text  # noqa: E402

from codeshield_api.db import SessionLocal, engine  # noqa: E402
from codeshield_api.main import app  # noqa: E402
from codeshield_api.models import Base, Finding, Repository, Scan  # noqa: E402
from codeshield_engine.pipeline import FindingRecord, PipelineResult  # noqa: E402

STRONG_PASSWORD = "Correct-Horse-Battery-9!"
DEFAULT_REPO_FILES: dict[str, str] = {
    "package.json": '{"name": "demo", "dependencies": {"lodash": "4.17.15"}}\n',
    "requirements.txt": "requests==2.31.0\nFlask>=2.0\n",
}


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _assert_test_database() -> None:
    if "codeshield_test" not in str(engine.url):
        raise RuntimeError("Refusing destructive test helpers on a non-test database.")


def _truncate_all() -> None:
    _assert_test_database()
    tables = ", ".join(table.name for table in Base.metadata.sorted_tables)
    with engine.begin() as connection:
        connection.execute(text(f"TRUNCATE TABLE {tables} RESTART IDENTITY CASCADE"))


@pytest.fixture(autouse=True)
def clean_database():
    _truncate_all()
    yield
    _truncate_all()


@pytest.fixture(autouse=True)
def stub_queue(monkeypatch):
    """Keep task enqueueing in-process; tests override these to simulate broker failures."""
    monkeypatch.setattr("codeshield_api.routers.scans.enqueue_scan", lambda scan_id: "test-scan-task-id")
    monkeypatch.setattr(
        "codeshield_api.routers.remediations.enqueue_remediation_validation",
        lambda remediation_id: "test-remediation-task-id",
    )
    monkeypatch.setattr(
        "codeshield_api.remediation_service.enqueue_remediation_validation",
        lambda remediation_id: "test-remediation-task-id",
    )


@pytest.fixture()
def make_client():
    """Factory for isolated ``TestClient`` instances (each has its own cookie jar)."""
    with contextlib.ExitStack() as stack:
        def _make() -> TestClient:
            return stack.enter_context(TestClient(app))

        yield _make


@dataclass
class Workspace:
    client: TestClient
    token: str
    user: dict[str, Any]
    email: str
    org_id: str | None = None
    org_name: str | None = None
    org_slug: str | None = None

    @property
    def auth(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"}

    @property
    def headers(self) -> dict[str, str]:
        headers = self.auth
        if self.org_id:
            headers["X-Organization-Id"] = self.org_id
        return headers


def register_account(
    client: TestClient,
    email: str = "owner@example.com",
    *,
    full_name: str = "Owner User",
    password: str = STRONG_PASSWORD,
) -> Workspace:
    response = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": password, "full_name": full_name},
    )
    assert response.status_code == 201, response.text
    body = response.json()
    return Workspace(client=client, token=body["access_token"], user=body["user"], email=email)


def create_org(ws: Workspace, name: str = "Acme Security") -> Workspace:
    response = ws.client.post("/api/v1/organizations", json={"name": name}, headers=ws.auth)
    assert response.status_code == 201, response.text
    data = response.json()["data"]
    ws.org_id = data["id"]
    ws.org_name = data["name"]
    ws.org_slug = data["slug"]
    return ws


def new_workspace(
    make_client,
    email: str = "owner@example.com",
    *,
    full_name: str = "Owner User",
    org_name: str | None = "Acme Security",
) -> Workspace:
    ws = register_account(make_client(), email, full_name=full_name)
    if org_name is not None:
        create_org(ws, org_name)
    return ws


@pytest.fixture()
def workspace(make_client) -> Workspace:
    return new_workspace(make_client)


# ---- Archive helpers --------------------------------------------------------


def zip_bytes(files: dict[str, str], *, root: str = "demo-repo") -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for relative, content in files.items():
            archive.writestr(f"{root}/{relative}" if root else relative, content)
    return buffer.getvalue()


def import_zip(
    ws: Workspace,
    project_id: str,
    *,
    name: str = "demo-repo",
    files: dict[str, str] | None = None,
    root: str = "demo-repo",
    filename: str = "repo.zip",
    content: bytes | None = None,
):
    payload = content if content is not None else zip_bytes(files if files is not None else DEFAULT_REPO_FILES, root=root)
    return ws.client.post(
        "/api/v1/repositories/import",
        headers=ws.headers,
        data={"project_id": project_id, "name": name},
        files={"file": (filename, payload, "application/zip")},
    )


# ---- Pipeline result builders ----------------------------------------------


def vulnerability_record(
    *,
    key: str | None = None,
    package_name: str = "lodash",
    package_version: str = "4.17.15",
    advisory_id: str = "GHSA-test-lodash",
    alias: str | None = "CVE-2021-23337",
    cvss_score: float = 7.2,
    cvss_vector: str = "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
    risk_score: float = 83.5,
    risk_severity: str = "critical",
    fixed_versions: list[str] | None = None,
    locations: list[str] | None = None,
    title: str | None = None,
) -> FindingRecord:
    key = key or f"vuln:npm:{package_name}:{package_version}:{advisory_id}"
    aliases = [alias] if alias else []
    return FindingRecord(
        finding_type="vulnerability",
        finding_key=key,
        title=title or f"{advisory_id} in {package_name}@{package_version}",
        description="Versions of this package are vulnerable to a publicly disclosed issue.",
        package_ecosystem="npm",
        package_name=package_name,
        package_version=package_version,
        purl=f"pkg:npm/{package_name}@{package_version}",
        advisory_id=advisory_id,
        aliases=aliases,
        advisory={
            "id": advisory_id,
            "aliases": aliases,
            "summary": title or f"{advisory_id} advisory",
            "severity": [{"type": "CVSS_V3", "score": cvss_vector}],
        },
        severity_label="HIGH",
        cvss_score=cvss_score,
        cvss_vector=cvss_vector,
        risk_score=risk_score,
        risk_severity=risk_severity,
        risk_factors={
            "model_version": "codeshield-risk-v1",
            "formula": "R = 0.35*S + 0.30*E + 0.20*X + 0.15*C",
            "score": risk_score,
            "severity": risk_severity,
            "factors": {
                "S": {"score": round(cvss_score * 10, 1), "source": "cvss", "unknown": False},
                "E": {"score": 50.0, "source": "unknown", "unknown": True},
                "X": {"score": 70.0, "source": "direct_transitive_prod", "unknown": False},
                "C": {"score": 95.0, "source": "dependency_context", "unknown": False},
            },
            "flags": ["epss_unknown"],
            "unknowns": ["E"],
            "explanation": [
                f"S = {round(cvss_score * 10, 1)} (CVSS base score {cvss_score} x 10).",
                f"Total risk {risk_score} ({risk_severity}).",
            ],
        },
        fixed_versions=list(fixed_versions if fixed_versions is not None else ["4.17.21"]),
        locations=list(locations or ["package.json#dependencies"]),
        secret=None,
    )


def secret_record(
    *,
    key: str = "secret:github-pat:deploy/production.env:2",
    file_path: str = "deploy/production.env",
    line: int = 2,
    rule_id: str = "github-pat",
    risk_score: float = 80.0,
    risk_severity: str = "critical",
) -> FindingRecord:
    return FindingRecord(
        finding_type="secret",
        finding_key=key,
        title="Hardcoded GitHub personal access token",
        description="A GitHub personal access token pattern was detected. Rotate the credential and remove it from source control.",
        package_ecosystem=None,
        package_name=None,
        package_version=None,
        purl=None,
        advisory_id=None,
        aliases=[],
        advisory=None,
        severity_label=None,
        cvss_score=None,
        cvss_vector=None,
        risk_score=risk_score,
        risk_severity=risk_severity,
        risk_factors={
            "model_version": "codeshield-risk-v1",
            "score": risk_score,
            "factors": {"scope": {"value": 100.0}},
            "explanation": [
                "Scope (X) = 100: secret in a production file.",
                f"Total risk {risk_score} ({risk_severity}).",
            ],
        },
        fixed_versions=[],
        locations=[f"{file_path}:{line}"],
        secret={
            "rule_id": rule_id,
            "file": file_path,
            "line": line,
            "masked_preview": "****redacted****",
            "description": "GitHub Personal Access Token",
        },
    )


def package_row(**overrides: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "ecosystem": "npm",
        "name": "lodash",
        "raw_name": "lodash",
        "version": "4.17.15",
        "version_spec": "4.17.15",
        "purl": "pkg:npm/lodash@4.17.15",
        "locations": ["package.json#dependencies"],
        "licenses": ["MIT"],
        "license_category": "permissive",
        "license_review_required": False,
        "direct": True,
        "scope": "production",
    }
    row.update(overrides)
    return row


def pipeline_result(
    *,
    findings: list[FindingRecord] | None = None,
    packages: list[dict[str, Any]] | None = None,
    scanner_versions: dict[str, Any] | None = None,
    warnings: list[str] | None = None,
    duration_ms: int = 1500,
) -> PipelineResult:
    findings = findings if findings is not None else [vulnerability_record(), secret_record()]
    packages = packages if packages is not None else [package_row()]
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for finding in findings:
        severity_counts[finding.risk_severity] = severity_counts.get(finding.risk_severity, 0) + 1
    scanner_versions = scanner_versions if scanner_versions is not None else {
        "sbom": {
            "mode": "fallback",
            "producer": "codeshield-native-cataloger",
            "primary": "syft",
            "fallback_reason": "syft_unavailable",
        },
        "vulnerabilities": {
            "mode": "fallback",
            "producer": "osv.dev-api",
            "primary": "osv-scanner",
            "fallback_reason": "osv_scanner_unavailable",
        },
        "secrets": {"mode": "primary", "producer": "Gitleaks", "version": "8.30.1"},
    }
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:00000000-0000-0000-0000-000000000001",
        "version": 1,
        "components": [
            {"type": "library", "name": row["name"], "version": row["version"]} for row in packages
        ],
    }
    return PipelineResult(
        sbom=document,
        sbom_sha256="a" * 64,
        sbom_format="CycloneDX-1.5",
        scanner_versions=scanner_versions,
        package_count=len(packages),
        unsupported_components=0,
        unknown_version_count=0,
        findings=findings,
        license_records=[],
        license_summary={
            "permissive": sum(1 for row in packages if row.get("license_category") == "permissive"),
            "unknown": sum(1 for row in packages if row.get("license_category") == "unknown"),
        },
        manifest_summary={
            "ecosystems": {"npm": ["package.json"]},
            "declared_dependencies": len(packages),
            "notes": [],
        },
        warnings=list(warnings if warnings is not None else ["SBOM generated by the built-in cataloger fallback."]),
        stats={
            "packages": len(packages),
            "findings_total": len(findings),
            "vulnerabilities": sum(1 for f in findings if f.finding_type == "vulnerability"),
            "secrets": sum(1 for f in findings if f.finding_type == "secret"),
            "severity_counts": severity_counts,
        },
        duration_ms=duration_ms,
        packages=packages,
    )


def complete_scan(scan_id: str, result: PipelineResult | None = None) -> dict[str, str]:
    """Persist a completed pipeline result for a scan using the real worker persistence code.

    Returns a mapping of finding_key -> finding id plus ``vulnerability`` /
    ``secret`` shortcuts for the first finding of each type.
    """
    from codeshield_worker.persistence import persist_scan_result

    result = result or pipeline_result()
    session = SessionLocal()
    try:
        scan = session.get(Scan, uuid.UUID(str(scan_id)))
        assert scan is not None
        repository = session.get(Repository, scan.repository_id)
        assert repository is not None
        now = utcnow()
        scan.started_at = now
        summary = persist_scan_result(session, scan=scan, repository=repository, result=result, now=now)
        from codeshield_api.models import ScanLog

        session.add(
            ScanLog(
                id=uuid.uuid4(),
                scan_id=scan.id,
                organization_id=scan.organization_id,
                level="info",
                message=f"Scan completed: {summary['packages']} package(s), {summary['findings']} finding(s).",
                created_at=now,
            )
        )
        session.commit()
        rows = session.execute(select(Finding).where(Finding.scan_id == scan.id)).scalars().all()
        ids: dict[str, str] = {}
        for row in rows:
            ids[row.finding_key] = str(row.id)
            ids.setdefault(row.finding_type, str(row.id))
        return ids
    finally:
        session.close()


def setup_scan(
    ws: Workspace,
    *,
    project_name: str = "Demo Project",
    repo_name: str = "demo-repo",
    findings: list[FindingRecord] | None = None,
    packages: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Drive project -> ZIP import -> scan (202) -> completed scan via a real persisted result."""
    project = ws.client.post(
        "/api/v1/projects",
        json={"name": project_name, "description": "Test project"},
        headers=ws.headers,
    )
    assert project.status_code == 201, project.text
    project_id = project.json()["data"]["id"]

    imported = import_zip(ws, project_id, name=repo_name)
    assert imported.status_code == 201, imported.text
    repository_id = imported.json()["data"]["id"]

    scan = ws.client.post("/api/v1/scans", json={"repository_id": repository_id}, headers=ws.headers)
    assert scan.status_code == 202, scan.text
    scan_id = scan.json()["data"]["id"]

    finding_ids = complete_scan(scan_id, pipeline_result(findings=findings, packages=packages))
    listed = ws.client.get(f"/api/v1/scans/{scan_id}/findings", headers=ws.headers)
    assert listed.status_code == 200, listed.text
    return {
        "project_id": project_id,
        "repository_id": repository_id,
        "scan_id": scan_id,
        "finding_ids": finding_ids,
        "findings": listed.json()["data"],
    }


def make_remediation_row(
    ws: Workspace,
    finding_id: str,
    *,
    status: str = "ready_for_review",
    target_version: str = "4.17.21",
    patch: dict[str, Any] | None = None,
    **fields: Any,
) -> str:
    """Insert a Remediation row directly (worker validation is covered by worker tests)."""
    from codeshield_api.models import Remediation

    session = SessionLocal()
    try:
        now = utcnow()
        item = Remediation(
            organization_id=uuid.UUID(ws.org_id),
            finding_id=uuid.UUID(finding_id),
            requested_by_user_id=uuid.UUID(ws.user["id"]),
            status=status,
            strategy="upgrade_package",
            ecosystem="npm",
            package_name="lodash",
            current_version="4.17.15",
            target_version=target_version,
            manifest_path="package.json",
            fixed_versions=[target_version],
            candidate_selection={"target_version": target_version, "candidates": [target_version]},
            patch=patch
            if patch is not None
            else {
                "unified_diff": (
                    "--- a/package.json\n"
                    "+++ b/package.json\n"
                    "@@ -1 +1 @@\n"
                    '-{"lodash": "4.17.15"}\n'
                    '+{"lodash": "4.17.21"}\n'
                ),
                "files": ["package.json"],
            },
            compatibility={"status": "compatible", "compatible": True},
            security_rescan={"status": "completed", "target_resolved": True},
            created_at=now,
            updated_at=now,
            **fields,
        )
        session.add(item)
        session.commit()
        return str(item.id)
    finally:
        session.close()

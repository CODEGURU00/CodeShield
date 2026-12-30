"""Shared fixtures for worker tests.

Tests run against the real PostgreSQL ``codeshield_test`` database and Redis-free
unit paths: the Celery broker is never contacted (tasks are invoked as plain
functions) and engine scanning is replaced with deterministic result objects
where a test targets persistence/orchestration only. Filesystem patch planning,
archive extraction and workspace isolation are exercised for real.
"""

from __future__ import annotations

import os
import tempfile
import uuid
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

TEST_DATABASE_URL = "postgresql+psycopg://codeshield:codeshield_dev_password@127.0.0.1:5432/codeshield_test"

# Configure the app before any codeshield_api module builds its engine/settings.
os.environ["CODESHIELD_APP_ENV"] = "test"
os.environ["DATABASE_URL"] = TEST_DATABASE_URL
os.environ["RATE_LIMIT_ENABLED"] = "false"
os.environ["LLM_PROVIDER"] = "none"
os.environ["DATA_DIR"] = tempfile.mkdtemp(prefix="codeshield-worker-tests-")
os.environ.setdefault("JWT_SECRET", "worker-test-jwt-secret-that-is-long-enough-0001")
os.environ.setdefault("ENCRYPTION_KEY", "V0xOR2xLb0N4eW5RVFpEU3JmSmpNVlJ5TjBqR2x1bEk=")

import pytest  # noqa: E402
from codeshield_api.db import SessionLocal, engine  # noqa: E402
from codeshield_api.models import (  # noqa: E402
    Base,
    Organization,
    OrganizationMember,
    Project,
    Repository,
    Scan,
    User,
)
from codeshield_engine.pipeline import FindingRecord, PipelineResult  # noqa: E402
from sqlalchemy import text  # noqa: E402


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _assert_test_database() -> None:
    if "codeshield_test" not in str(engine.url):
        raise RuntimeError(f"Refusing destructive test helpers on non-test database: {engine.url.render_as_string(hide_password=True)}")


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


@dataclass(frozen=True)
class Seeded:
    organization_id: uuid.UUID
    user_id: uuid.UUID
    project_id: uuid.UUID
    repository_id: uuid.UUID
    scan_id: uuid.UUID
    archive_path: Path


def make_repo_zip(directory: Path, files: dict[str, str], *, root: str = "demo-repo", name: str = "repo.zip") -> Path:
    """Create a ZIP with a single root folder, as expected from a repository archive."""
    directory.mkdir(parents=True, exist_ok=True)
    archive = directory / name
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        for relative, content in files.items():
            zf.writestr(f"{root}/{relative}", content)
    return archive


@pytest.fixture()
def seeded(tmp_path: Path):
    archive = make_repo_zip(
        tmp_path / "archive",
        {
            "package.json": '{"name": "demo", "dependencies": {"lodash": "^4.17.15"}}\n',
            "requirements.txt": "requests==2.31.0\nFlask>=2.0\n",
        },
    )
    now = utcnow()
    session = SessionLocal()
    try:
        user = User(
            id=uuid.uuid4(),
            email="owner@example.test",
            password_hash="not-a-real-hash",
            full_name="Owner",
            is_active=True,
            created_at=now,
            updated_at=now,
        )
        session.add(user)
        session.flush()
        organization = Organization(
            id=uuid.uuid4(),
            name="Acme Security",
            slug="acme-security",
            created_by_user_id=user.id,
            created_at=now,
            updated_at=now,
        )
        session.add(organization)
        session.flush()
        session.add(
            OrganizationMember(
                id=uuid.uuid4(),
                organization_id=organization.id,
                user_id=user.id,
                role="owner",
                created_at=now,
                updated_at=now,
            )
        )
        project = Project(
            id=uuid.uuid4(),
            organization_id=organization.id,
            name="Demo Project",
            description="",
            created_by_user_id=user.id,
            created_at=now,
            updated_at=now,
        )
        session.add(project)
        session.flush()
        repository = Repository(
            id=uuid.uuid4(),
            organization_id=organization.id,
            project_id=project.id,
            name="demo-repo",
            source_type="zip_upload",
            archive_path=str(archive),
            imported_by_user_id=user.id,
            created_at=now,
            updated_at=now,
        )
        session.add(repository)
        session.flush()
        scan = Scan(
            id=uuid.uuid4(),
            organization_id=organization.id,
            repository_id=repository.id,
            project_id=project.id,
            status="queued",
            trigger="manual",
            requested_by_user_id=user.id,
            stats={},
            scanner_versions={},
            warnings=[],
            manifest_summary={},
            license_summary={},
            severity_counts={},
            queued_at=now,
            created_at=now,
            updated_at=now,
        )
        session.add(scan)
        session.commit()
        return Seeded(
            organization_id=organization.id,
            user_id=user.id,
            project_id=project.id,
            repository_id=repository.id,
            scan_id=scan.id,
            archive_path=archive,
        )
    finally:
        session.close()


# ---- Pipeline result builders ----------------------------------------------


def make_finding(
    *,
    finding_type: str = "vulnerability",
    key: str = "vuln:npm:lodash:4.17.15:GHSA-test-lodash",
    advisory_id: str | None = "GHSA-test-lodash",
    package_name: str | None = "lodash",
    package_version: str | None = "4.17.15",
    advisory: dict[str, Any] | None = None,
    risk_score: float = 83.5,
    risk_severity: str = "critical",
    fixed_versions: list[str] | None = None,
    locations: list[str] | None = None,
    explanation: list[str] | None = None,
    secret: dict[str, Any] | None = None,
) -> FindingRecord:
    if finding_type == "secret":
        return FindingRecord(
            finding_type="secret",
            finding_key=key,
            title="Hardcoded GitHub personal access token",
            description="A GitHub personal access token pattern was detected.",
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
                "explanation": explanation or ["Scope (X) = 100: secret in a production file."],
            },
            fixed_versions=[],
            locations=locations or ["deploy/production.env:2"],
            secret=secret
            or {
                "rule_id": "github-pat",
                "file": "deploy/production.env",
                "line": 2,
                "masked_preview": "ghp_…redacted",
                "description": "GitHub Personal Access Token",
            },
        )
    payload = advisory if advisory is not None else {
        "id": advisory_id,
        "aliases": ["CVE-2021-23337"],
        "summary": "Command Injection in lodash",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}],
    }
    return FindingRecord(
        finding_type="vulnerability",
        finding_key=key,
        title=f"{advisory_id} in {package_name}@{package_version}",
        description="Versions of lodash prior to 4.17.21 are vulnerable to command injection.",
        package_ecosystem="npm",
        package_name=package_name,
        package_version=package_version,
        purl=f"pkg:npm/{package_name}@{package_version}",
        advisory_id=advisory_id,
        aliases=["CVE-2021-23337"],
        advisory=payload,
        severity_label="HIGH",
        cvss_score=7.2,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
        risk_score=risk_score,
        risk_severity=risk_severity,
        risk_factors={
            "model_version": "codeshield-risk-v1",
            "formula": "R = 0.35*S + 0.25*E + 0.20*X + 0.20*C",
            "score": risk_score,
            "severity": risk_severity,
            "factors": {
                "S": {"score": 72.0, "source": "cvss", "unknown": False},
                "E": {"score": 50.0, "source": "unknown", "unknown": True},
                "X": {"score": 70.0, "source": "direct_transitive_prod", "unknown": False},
                "C": {"score": 95.0, "source": "dependency_context", "unknown": False},
            },
            "flags": ["epss_unknown"],
            "unknowns": ["E"],
            "explanation": explanation or ["S = 72.0 (CVSS v3.1 base score 7.2 × 10).", "Total risk 83.5 (Critical)."],
        },
        fixed_versions=fixed_versions if fixed_versions is not None else ["4.17.21"],
        locations=locations or ["package.json#dependencies"],
        secret=None,
    )


def make_package_row(**overrides: Any) -> dict[str, Any]:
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


def make_pipeline_result(
    *,
    findings: list[FindingRecord] | None = None,
    packages: list[dict[str, Any]] | None = None,
    scanner_versions: dict[str, Any] | None = None,
    warnings: list[str] | None = None,
    sbom: dict[str, Any] | None = None,
    sbom_sha256: str = "a" * 64,
    duration_ms: int = 1500,
) -> PipelineResult:
    findings = findings if findings is not None else [make_finding()]
    packages = packages if packages is not None else [make_package_row()]
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for finding in findings:
        severity_counts[finding.risk_severity] = severity_counts.get(finding.risk_severity, 0) + 1
    scanner_versions = scanner_versions if scanner_versions is not None else {
        "sbom": {"mode": "fallback", "producer": "codeshield-native-cataloger"},
        "vulnerabilities": {"mode": "fallback", "producer": "osv.dev-api"},
        "secrets": {"mode": "primary", "producer": "Gitleaks", "version": "8.30.1"},
    }
    document = sbom if sbom is not None else {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:00000000-0000-0000-0000-000000000000",
        "version": 1,
        "components": [],
    }
    return PipelineResult(
        sbom=document,
        sbom_sha256=sbom_sha256,
        sbom_format="CycloneDX-1.5",
        scanner_versions=scanner_versions,
        package_count=len(packages),
        unsupported_components=0,
        unknown_version_count=sum(1 for row in packages if not row.get("version")),
        findings=findings,
        license_records=[],
        license_summary={"permissive": sum(1 for row in packages if row.get("license_category") == "permissive"), "unknown": sum(1 for row in packages if row.get("license_category") == "unknown")},
        manifest_summary={"ecosystems": {"npm": ["package.json"]}, "declared_dependencies": len(packages), "notes": []},
        warnings=list(warnings or []),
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

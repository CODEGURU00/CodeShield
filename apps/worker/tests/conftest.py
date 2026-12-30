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

from apps.worker.tests.helpers import Seeded, make_repo_zip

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

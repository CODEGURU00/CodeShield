"""Worker remediation task orchestration tests against real PostgreSQL."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

import pytest
from codeshield_api.db import SessionLocal, utcnow
from codeshield_api.models import AuditLog, Finding, Remediation
from sqlalchemy import select

from codeshield_worker import tasks
from apps.worker.tests.helpers import Seeded


def _seed_finding_and_remediation(
    seeded: Seeded,
    *,
    status: str = "queued",
    ecosystem: str | None = "PyPI",
    package_name: str | None = "requests",
    current_version: str | None = "2.31.0",
    target_version: str | None = "2.32.3",
    advisory_id: str | None = "GHSA-test-requests",
    locations: list[str] | None = None,
) -> tuple[uuid.UUID, uuid.UUID]:
    now = utcnow()
    session = SessionLocal()
    try:
        finding = Finding(
            id=uuid.uuid4(),
            organization_id=seeded.organization_id,
            project_id=seeded.project_id,
            repository_id=seeded.repository_id,
            scan_id=seeded.scan_id,
            finding_type="vulnerability",
            finding_key=f"vuln:{ecosystem}:{package_name}:{current_version}:{advisory_id}:{uuid.uuid4().hex[:8]}",
            title=f"{advisory_id} in {package_name}@{current_version}",
            description="",
            package_ecosystem=ecosystem,
            package_name=package_name,
            package_version=current_version,
            purl=f"pkg:pypi/{package_name}@{current_version}" if ecosystem == "PyPI" else None,
            advisory_id=advisory_id,
            aliases=[],
            advisory={"id": advisory_id},
            severity_label="HIGH",
            cvss_score=None,
            cvss_vector=None,
            risk_score=70,
            risk_severity="high",
            risk_factors={},
            risk_explanation="",
            fixed_versions=[target_version] if target_version else [],
            locations=locations if locations is not None else ["requirements.txt"],
            secret=None,
            status="open",
            is_current=True,
            first_seen_at=now,
            last_seen_at=now,
            created_at=now,
            updated_at=now,
        )
        session.add(finding)
        session.flush()
        remediation = Remediation(
            id=uuid.uuid4(),
            organization_id=seeded.organization_id,
            finding_id=finding.id,
            requested_by_user_id=seeded.user_id,
            status=status,
            strategy="upgrade_package",
            ecosystem=ecosystem,
            package_name=package_name,
            current_version=current_version,
            target_version=target_version,
            manifest_path=None,
            fixed_versions=[target_version] if target_version else [],
            candidate_selection={"target_version": target_version, "candidates": [target_version] if target_version else []},
            patch=None,
            compatibility={},
            security_rescan={},
            created_at=now,
            updated_at=now,
        )
        session.add(remediation)
        session.commit()
        return finding.id, remediation.id
    finally:
        session.close()


def _outcome(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "status": "ready_for_review",
        "patch": {
            "supported": True,
            "strategy": "upgrade_package",
            "ecosystem": "PyPI",
            "package_name": "requests",
            "target_version": "2.32.3",
            "source_locations": ["requirements.txt"],
            "inspected_files": ["requirements.txt"],
            "files": [
                {
                    "path": "requirements.txt",
                    "replacements": [{"from": "requests==2.31.0", "to": "requests==2.32.3"}],
                    "diff": "--- a/requirements.txt\n+++ b/requirements.txt\n@@\n-requests==2.31.0\n+requests==2.32.3\n",
                }
            ],
            "unified_diff": "--- a/requirements.txt\n+++ b/requirements.txt\n@@\n-requests==2.31.0\n+requests==2.32.3\n",
        },
        "compatibility": {"tool": "pip", "status": "compatible", "returncode": 0, "details": "ok"},
        "security_rescan": {
            "status": "completed",
            "target_resolved": True,
            "findings_total": 0,
            "vulnerabilities_total": 0,
            "secrets_total": 0,
            "severity_counts": {"critical": 0, "high": 0, "medium": 0, "low": 0},
            "remaining_findings": [],
        },
        "manifest_path": "requirements.txt",
        "validation_error": None,
    }
    base.update(overrides)
    return base


def test_run_remediation_task_persists_ready_for_review(
    seeded: Seeded, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    finding_id, remediation_id = _seed_finding_and_remediation(seeded)
    captured: dict[str, Any] = {}

    def fake_validate(inputs, *, tools, options, work_root):
        captured["inputs"] = inputs
        captured["tools"] = tools
        captured["options"] = options
        captured["work_root"] = work_root
        probe = SessionLocal()
        try:
            row = probe.get(Remediation, remediation_id)
            captured["status_during_validation"] = row.status if row else None
            captured["error_during_validation"] = row.validation_error if row else None
        finally:
            probe.close()
        return _outcome()

    monkeypatch.setattr(tasks, "validate_remediation_workspace", fake_validate)

    result = tasks.run_remediation_task(str(remediation_id))

    assert result == {"status": "ready_for_review", "remediation_id": str(remediation_id)}
    inputs = captured["inputs"]
    assert inputs.ecosystem == "PyPI"
    assert inputs.package_name == "requests"
    assert inputs.current_version == "2.31.0"
    assert inputs.target_version == "2.32.3"
    assert inputs.advisory_id == "GHSA-test-requests"
    assert inputs.finding_locations == ["requirements.txt"]
    assert inputs.archive_path == str(seeded.archive_path)
    assert captured["status_during_validation"] == "validating"
    assert captured["error_during_validation"] is None
    assert Path(captured["work_root"]).name == "work"
    assert captured["tools"] is not None and captured["options"] is not None

    session = SessionLocal()
    try:
        remediation = session.get(Remediation, remediation_id)
        assert remediation is not None
        assert remediation.status == "ready_for_review"
        assert remediation.manifest_path == "requirements.txt"
        assert remediation.patch["source_locations"] == ["requirements.txt"]
        assert "+requests==2.32.3" in remediation.patch["unified_diff"]
        assert remediation.compatibility["status"] == "compatible"
        assert remediation.security_rescan["target_resolved"] is True
        assert remediation.validation_error is None
        assert remediation.finding_id == finding_id
        assert remediation.approved_at is None and remediation.pull_request is None

        audits = list(session.execute(select(AuditLog).where(AuditLog.action == "remediation.validated")).scalars())
        assert len(audits) == 1
        audit = audits[0]
        assert audit.organization_id == seeded.organization_id
        assert audit.target_type == "remediation" and audit.target_id == str(remediation_id)
        assert audit.actor_user_id is None and audit.actor_email is None
        assert audit.user_agent == "codeshield-worker"
        assert audit.details["status"] == "ready_for_review"
        assert audit.details["compatibility_status"] == "compatible"
        assert audit.details["rescan_status"] == "completed"
        assert audit.details["target_resolved"] is True
        assert audit.details["manifest_path"] == "requirements.txt"
        assert audit.details["package_name"] == "requests" and audit.details["target_version"] == "2.32.3"
    finally:
        session.close()


def test_run_remediation_task_persists_needs_review_and_truncates_error(
    seeded: Seeded, monkeypatch: pytest.MonkeyPatch
) -> None:
    _finding_id, remediation_id = _seed_finding_and_remediation(seeded, target_version=None)
    long_error = "Manual review required. " + "x" * 600

    monkeypatch.setattr(
        tasks,
        "validate_remediation_workspace",
        lambda inputs, **kwargs: _outcome(
            status="needs_review",
            patch={"supported": False, "reason": "manifest_declaration_not_found", "strategy": "manual_review", "unified_diff": "", "source_locations": [], "inspected_files": []},
            compatibility={"status": "not_run", "tool": None},
            security_rescan={"status": "not_run", "reason": "patch_not_available"},
            manifest_path=None,
            validation_error=long_error,
        ),
    )

    result = tasks.run_remediation_task(str(remediation_id))
    assert result == {"status": "needs_review", "remediation_id": str(remediation_id)}

    session = SessionLocal()
    try:
        remediation = session.get(Remediation, remediation_id)
        assert remediation is not None
        assert remediation.status == "needs_review"
        assert remediation.patch["reason"] == "manifest_declaration_not_found"
        assert remediation.manifest_path is None
        assert remediation.validation_error is not None and len(remediation.validation_error) == 500
        assert remediation.validation_error.startswith("Manual review required.")
        audit = session.execute(select(AuditLog).where(AuditLog.action == "remediation.validated")).scalar_one()
        assert audit.details["status"] == "needs_review"
        assert audit.details["target_resolved"] is None
        assert audit.details["manifest_path"] is None
    finally:
        session.close()


def test_run_remediation_task_unexpected_exception_marks_failed(seeded: Seeded, monkeypatch: pytest.MonkeyPatch) -> None:
    _finding_id, remediation_id = _seed_finding_and_remediation(seeded)

    def exploding(inputs, **kwargs):
        raise RuntimeError("C:\\internal\\detail that must not reach the database")

    monkeypatch.setattr(tasks, "validate_remediation_workspace", exploding)
    result = tasks.run_remediation_task(str(remediation_id))
    assert result == {"status": "failed", "remediation_id": str(remediation_id)}

    session = SessionLocal()
    try:
        remediation = session.get(Remediation, remediation_id)
        assert remediation is not None
        assert remediation.status == "failed"
        assert remediation.validation_error == "Remediation validation failed due to an internal worker error. Please retry."
        audit = session.execute(select(AuditLog).where(AuditLog.action == "remediation.validation_failed")).scalar_one()
        assert audit.details["error_code"] == "VALIDATION_INTERNAL_ERROR"
        assert "internal\\detail" not in str(audit.details)
    finally:
        session.close()


def test_run_remediation_task_ignores_invalid_unknown_and_decided_rows(
    seeded: Seeded, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unexpected(*args, **kwargs):
        raise AssertionError("validation must not run")

    monkeypatch.setattr(tasks, "validate_remediation_workspace", unexpected)
    assert tasks.run_remediation_task("not-a-uuid") == {"status": "ignored", "reason": "invalid_id"}
    assert tasks.run_remediation_task(str(uuid.uuid4())) == {"status": "ignored", "reason": "not_found"}

    for terminal_status in ("approved", "rejected", "pull_request_opened", "ready_for_review"):
        _finding_id, remediation_id = _seed_finding_and_remediation(seeded, status=terminal_status)
        assert tasks.run_remediation_task(str(remediation_id)) == {
            "status": "ignored",
            "reason": f"status_{terminal_status}",
        }
        session = SessionLocal()
        try:
            row = session.get(Remediation, remediation_id)
            assert row is not None and row.status == terminal_status and row.patch is None
        finally:
            session.close()


def test_run_remediation_task_ignores_proposal_removed_with_its_finding(
    seeded: Seeded, monkeypatch: pytest.MonkeyPatch
) -> None:
    finding_id, remediation_id = _seed_finding_and_remediation(seeded)
    session = SessionLocal()
    try:
        finding = session.get(Finding, finding_id)
        assert finding is not None
        session.delete(finding)  # cascades to the remediation
        session.commit()
    finally:
        session.close()

    monkeypatch.setattr(tasks, "validate_remediation_workspace", lambda *a, **k: (_ for _ in ()).throw(AssertionError("no validation")))
    assert tasks.run_remediation_task(str(remediation_id)) == {"status": "ignored", "reason": "not_found"}


def test_run_remediation_task_does_not_overwrite_decision_made_during_validation(
    seeded: Seeded, monkeypatch: pytest.MonkeyPatch
) -> None:
    _finding_id, remediation_id = _seed_finding_and_remediation(seeded)

    def rejecting_during_validation(inputs, **kwargs):
        probe = SessionLocal()
        try:
            row = probe.get(Remediation, remediation_id)
            assert row is not None and row.status == "validating"
            row.status = "rejected"
            row.decision_note = "Rejected while validation was running."
            probe.commit()
        finally:
            probe.close()
        return _outcome()

    monkeypatch.setattr(tasks, "validate_remediation_workspace", rejecting_during_validation)
    result = tasks.run_remediation_task(str(remediation_id))
    assert result == {"status": "ignored", "reason": "status_rejected"}

    session = SessionLocal()
    try:
        row = session.get(Remediation, remediation_id)
        assert row is not None
        assert row.status == "rejected"
        assert row.decision_note == "Rejected while validation was running."
        assert row.patch is None
        assert session.execute(select(AuditLog).where(AuditLog.action == "remediation.validated")).first() is None
    finally:
        session.close()


def test_run_remediation_task_resets_stale_validation_fields_on_retry(
    seeded: Seeded, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A re-queued proposal (POST /remediations/{id}/validate) is persisted as
    # 'queued'; even if stale fields survived, the worker must clear them.
    _finding_id, remediation_id = _seed_finding_and_remediation(seeded, status="queued")
    session = SessionLocal()
    try:
        row = session.get(Remediation, remediation_id)
        assert row is not None
        row.validation_error = "Previous stale error"
        row.patch = {"supported": False, "reason": "stale"}
        session.commit()
    finally:
        session.close()

    captured: dict[str, Any] = {}

    def fake_validate(inputs, **kwargs):
        probe = SessionLocal()
        try:
            row = probe.get(Remediation, remediation_id)
            captured["status"] = row.status if row else None
            captured["error"] = row.validation_error if row else "missing"
        finally:
            probe.close()
        return _outcome()

    monkeypatch.setattr(tasks, "validate_remediation_workspace", fake_validate)
    result = tasks.run_remediation_task(str(remediation_id))
    assert result == {"status": "ready_for_review", "remediation_id": str(remediation_id)}
    assert captured == {"status": "validating", "error": None}
    session = SessionLocal()
    try:
        row = session.get(Remediation, remediation_id)
        assert row is not None and row.status == "ready_for_review"
        assert row.validation_error is None
        assert row.patch["supported"] is True
        assert row.compatibility["status"] == "compatible"
        assert row.security_rescan["status"] == "completed"
    finally:
        session.close()


def test_finish_failure_never_overwrites_approved_remediation(seeded: Seeded) -> None:
    _finding_id, remediation_id = _seed_finding_and_remediation(seeded, status="approved")
    tasks._finish_remediation_failure(remediation_id, "boom", error_code="TEST")
    session = SessionLocal()
    try:
        row = session.get(Remediation, remediation_id)
        assert row is not None and row.status == "approved" and row.validation_error is None
        assert session.execute(select(AuditLog).where(AuditLog.action == "remediation.validation_failed")).first() is None
    finally:
        session.close()

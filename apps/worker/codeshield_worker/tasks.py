"""Celery tasks: real repository scans and remediation validation.

Task names are part of the API/worker contract: ``codeshield_api.queue``
dispatches by name, so the ``name=`` arguments here must not change without
updating the API.
"""

from __future__ import annotations

import logging
import uuid
from pathlib import Path
from typing import Any

from codeshield_api.config import get_settings
from codeshield_api.db import SessionLocal, utcnow
from codeshield_api.models import Finding, Remediation, Repository, Scan, ScanLog
from codeshield_engine.errors import EngineError, SCAN_INTERNAL_ERROR
from codeshield_engine.pipeline import run_scan_from_archive

from .celery_app import celery_app
from .persistence import mark_scan_failed, persist_scan_result, record_worker_audit, write_scan_log
from .remediation_validation import ValidationInputs, validate_remediation_workspace
from .runtime import build_scan_options, build_tool_paths, configure_logging, ensure_work_dir

logger = logging.getLogger("codeshield.worker.tasks")

MAX_PROGRESS_LOGS = 300

TASK_EXECUTE_SCAN = "codeshield_worker.tasks.execute_scan"
TASK_VALIDATE_REMEDIATION = "codeshield_worker.tasks.validate_remediation"


def _parse_uuid(raw: Any) -> uuid.UUID | None:
    try:
        return uuid.UUID(str(raw))
    except (ValueError, AttributeError, TypeError):
        return None


# ---- Scan execution ---------------------------------------------------------


def run_scan_task(scan_id: str) -> dict[str, Any]:
    """Execute one queued scan end to end. Returns a small summary dict."""
    settings = get_settings()
    configure_logging(settings)
    parsed = _parse_uuid(scan_id)
    if parsed is None:
        return {"status": "ignored", "reason": "invalid_id"}

    db = SessionLocal()
    try:
        scan = db.get(Scan, parsed)
        if scan is None:
            return {"status": "ignored", "reason": "not_found"}
        if scan.status not in {"queued", "running"}:
            return {"status": "ignored", "reason": f"status_{scan.status}"}
        repository = db.get(Repository, scan.repository_id)
        if repository is None:
            db.close()
            mark_scan_failed(parsed, code="REPOSITORY_MISSING", message="The repository for this scan no longer exists.")
            return {"status": "failed", "error_code": "REPOSITORY_MISSING"}
        now = utcnow()
        scan.status = "running"
        scan.started_at = now
        scan.completed_at = None
        scan.updated_at = now
        scan.error_code = None
        scan.error_message = None
        db.add(
            ScanLog(
                id=uuid.uuid4(),
                scan_id=scan.id,
                organization_id=scan.organization_id,
                level="info",
                message="Scan worker picked up the job.",
                created_at=now,
            )
        )
        db.commit()
        scan_uuid = scan.id
        organization_id = scan.organization_id
        archive_path = repository.archive_path
    finally:
        db.close()

    workspace_root = ensure_work_dir(settings)
    if not archive_path or not Path(archive_path).is_file():
        mark_scan_failed(
            scan_uuid,
            code="ARCHIVE_MISSING",
            message="The stored repository archive is missing. Re-import the repository and scan again.",
        )
        return {"status": "failed", "error_code": "ARCHIVE_MISSING"}

    progress_count = {"n": 0}

    def progress(level: str, message: str) -> None:
        if progress_count["n"] >= MAX_PROGRESS_LOGS:
            return
        progress_count["n"] += 1
        write_scan_log(scan_uuid, organization_id, level, message)

    try:
        result = run_scan_from_archive(
            archive_path,
            tools=build_tool_paths(settings),
            options=build_scan_options(settings),
            work_root=workspace_root,
            progress=progress,
        )
    except EngineError as exc:
        write_scan_log(scan_uuid, organization_id, "error", f"Scan failed: {exc.code}.")
        mark_scan_failed(scan_uuid, code=exc.code, message=exc.message)
        return {"status": "failed", "error_code": exc.code}
    except Exception as exc:  # noqa: BLE001 - sanitized failure, details stay in worker logs
        logger.exception("Unexpected failure while running scan %s", scan_uuid)
        write_scan_log(scan_uuid, organization_id, "error", "Scan failed: internal worker error.")
        mark_scan_failed(
            scan_uuid,
            code=SCAN_INTERNAL_ERROR,
            message="The scan failed due to an internal worker error. Please retry.",
        )
        return {"status": "failed", "error_code": SCAN_INTERNAL_ERROR}

    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_uuid)
        if scan is None:
            return {"status": "ignored", "reason": "deleted_during_scan"}
        if scan.status == "completed":
            return {"status": "ignored", "reason": "already_completed"}
        repository = db.get(Repository, scan.repository_id)
        if repository is None:
            db.rollback()
            mark_scan_failed(scan_uuid, code="REPOSITORY_MISSING", message="The repository for this scan no longer exists.")
            return {"status": "failed", "error_code": "REPOSITORY_MISSING"}
        now = utcnow()
        summary = persist_scan_result(db, scan=scan, repository=repository, result=result, now=now)
        db.add(
            ScanLog(
                id=uuid.uuid4(),
                scan_id=scan.id,
                organization_id=scan.organization_id,
                level="info",
                message=f"Scan completed: {summary['packages']} package(s), {summary['findings']} finding(s).",
                created_at=now,
            )
        )
        for warning in list(scan.warnings or [])[:50]:
            db.add(
                ScanLog(
                    id=uuid.uuid4(),
                    scan_id=scan.id,
                    organization_id=scan.organization_id,
                    level="warning",
                    message=str(warning)[:500],
                    created_at=now,
                )
            )
        db.commit()
        return {
            "status": "completed",
            "scan_id": str(scan_uuid),
            "packages": summary["packages"],
            "findings": summary["findings"],
            "resolved_previous": summary["resolved_previous"],
        }
    except Exception:  # noqa: BLE001
        db.rollback()
        logger.exception("Could not persist scan result for %s", scan_uuid)
        mark_scan_failed(
            scan_uuid,
            code="PERSISTENCE_ERROR",
            message="The scan finished but its results could not be stored. Please retry the scan.",
        )
        return {"status": "failed", "error_code": "PERSISTENCE_ERROR"}
    finally:
        db.close()


# ---- Remediation validation -------------------------------------------------


def _finish_remediation_failure(remediation_id: uuid.UUID, message: str, *, error_code: str | None = None) -> None:
    """Mark a remediation failed in its own transaction. Never raises."""
    db = SessionLocal()
    try:
        remediation = db.get(Remediation, remediation_id)
        if remediation is None or remediation.status in {"approved", "rejected", "pull_request_opened"}:
            return
        now = utcnow()
        remediation.status = "failed"
        remediation.validation_error = message[:500]
        remediation.updated_at = now
        record_worker_audit(
            db,
            organization_id=remediation.organization_id,
            action="remediation.validation_failed",
            target_type="remediation",
            target_id=str(remediation.id),
            details={"error_code": error_code, "reason": message[:300]},
            now=now,
        )
        db.commit()
    except Exception:  # noqa: BLE001
        db.rollback()
        logger.exception("Could not mark remediation %s as failed", remediation_id)
    finally:
        db.close()


def run_remediation_task(remediation_id: str) -> dict[str, Any]:
    """Validate one queued remediation proposal in an isolated workspace."""
    settings = get_settings()
    configure_logging(settings)
    parsed = _parse_uuid(remediation_id)
    if parsed is None:
        return {"status": "ignored", "reason": "invalid_id"}

    db = SessionLocal()
    try:
        remediation = db.get(Remediation, parsed)
        if remediation is None:
            return {"status": "ignored", "reason": "not_found"}
        if remediation.status not in {"queued", "validating"}:
            return {"status": "ignored", "reason": f"status_{remediation.status}"}
        finding = db.get(Finding, remediation.finding_id)
        repository = db.get(Repository, finding.repository_id) if finding is not None else None
        if finding is None or repository is None:
            remediation.status = "failed"
            remediation.validation_error = "The finding or repository for this proposal no longer exists."
            remediation.updated_at = utcnow()
            db.commit()
            return {"status": "failed", "error_code": "FINDING_MISSING"}
        entities = {
            "organization_id": remediation.organization_id,
            "ecosystem": remediation.ecosystem,
            "package_name": remediation.package_name,
            "current_version": remediation.current_version,
            "target_version": remediation.target_version,
        }
        inputs = ValidationInputs(
            ecosystem=remediation.ecosystem,
            package_name=remediation.package_name,
            current_version=remediation.current_version,
            target_version=remediation.target_version,
            advisory_id=finding.advisory_id,
            finding_locations=list(finding.locations or []),
            archive_path=repository.archive_path,
        )
        remediation.status = "validating"
        remediation.validation_error = None
        remediation.updated_at = utcnow()
        db.commit()
    finally:
        db.close()

    workspace_root = ensure_work_dir(settings)
    try:
        outcome = validate_remediation_workspace(
            inputs,
            tools=build_tool_paths(settings),
            options=build_scan_options(settings),
            work_root=workspace_root,
        )
    except Exception:  # noqa: BLE001
        logger.exception("Unexpected failure while validating remediation %s", parsed)
        _finish_remediation_failure(
            parsed,
            "Remediation validation failed due to an internal worker error. Please retry.",
            error_code="VALIDATION_INTERNAL_ERROR",
        )
        return {"status": "failed", "remediation_id": str(parsed)}

    db = SessionLocal()
    try:
        remediation = db.get(Remediation, parsed)
        if remediation is None:
            return {"status": "ignored", "reason": "deleted_during_validation"}
        if remediation.status != "validating":
            return {"status": "ignored", "reason": f"status_{remediation.status}"}
        now = utcnow()
        remediation.patch = outcome["patch"]
        remediation.compatibility = outcome["compatibility"] or {}
        remediation.security_rescan = outcome["security_rescan"] or {}
        remediation.manifest_path = outcome["manifest_path"]
        remediation.status = outcome["status"]
        remediation.validation_error = (outcome["validation_error"] or None)
        if remediation.validation_error:
            remediation.validation_error = remediation.validation_error[:500]
        remediation.updated_at = now
        compatibility = outcome["compatibility"] or {}
        rescan = outcome["security_rescan"] or {}
        record_worker_audit(
            db,
            organization_id=entities["organization_id"],
            action="remediation.validated",
            target_type="remediation",
            target_id=str(remediation.id),
            details={
                "status": remediation.status,
                "package_name": remediation.package_name,
                "target_version": remediation.target_version,
                "manifest_path": remediation.manifest_path,
                "compatibility_status": compatibility.get("status"),
                "rescan_status": rescan.get("status"),
                "target_resolved": rescan.get("target_resolved"),
            },
            now=now,
        )
        db.commit()
        return {"status": remediation.status, "remediation_id": str(parsed)}
    except Exception:  # noqa: BLE001
        db.rollback()
        logger.exception("Could not persist remediation validation for %s", parsed)
        _finish_remediation_failure(
            parsed,
            "The validation finished but its results could not be stored. Please retry.",
            error_code="PERSISTENCE_ERROR",
        )
        return {"status": "failed", "remediation_id": str(parsed)}
    finally:
        db.close()


# ---- Celery entry points ----------------------------------------------------


@celery_app.task(bind=True, name=TASK_EXECUTE_SCAN, max_retries=0)
def execute_scan(self, scan_id: str) -> dict[str, Any]:  # noqa: ANN001 - Celery task self
    return run_scan_task(scan_id)


@celery_app.task(bind=True, name=TASK_VALIDATE_REMEDIATION, max_retries=0)
def validate_remediation(self, remediation_id: str) -> dict[str, Any]:  # noqa: ANN001 - Celery task self
    return run_remediation_task(remediation_id)

"""Database persistence for scan results and worker-side scan state.

All functions take an explicit SQLAlchemy session unless they manage their own
short-lived session (log lines and failure markers, which must commit even when
the main task transaction rolls back).
"""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone
from decimal import ROUND_HALF_UP, Decimal
from typing import Any

from codeshield_api.db import SessionLocal
from codeshield_api.models import (
    AuditLog,
    Finding,
    Package,
    Repository,
    Sbom,
    Scan,
    ScanLog,
    VulnerabilityRecord,
)
from codeshield_engine.pipeline import FindingRecord, PipelineResult
from sqlalchemy import select
from sqlalchemy.orm import Session

logger = logging.getLogger("codeshield.worker.persistence")

MAX_LOG_MESSAGE = 500
MAX_WARNINGS = 100
MAX_REMAINING_FINDINGS = 25


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def quantize_score(value: float | int | str | Decimal | None) -> Decimal | None:
    """Round a 0-100 score to one decimal place (half-up), matching the risk engine."""
    if value is None:
        return None
    return Decimal(str(value)).quantize(Decimal("0.1"), rounding=ROUND_HALF_UP)


def _risk_explanation(record: FindingRecord) -> str:
    factors = record.risk_factors if isinstance(record.risk_factors, dict) else {}
    lines = factors.get("explanation")
    if isinstance(lines, list):
        return "\n".join(str(line) for line in lines if str(line).strip())
    if isinstance(lines, str):
        return lines
    return ""


def _severity_counts(result: PipelineResult) -> dict[str, int]:
    counts = (result.stats or {}).get("severity_counts") if isinstance(result.stats, dict) else None
    if isinstance(counts, dict) and counts:
        return {str(key): int(value) for key, value in counts.items()}
    computed = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for finding in result.findings:
        computed[finding.risk_severity] = computed.get(finding.risk_severity, 0) + 1
    return computed


def _sanitize_warnings(warnings: list[Any] | None) -> list[str]:
    return [str(item)[:MAX_LOG_MESSAGE] for item in (warnings or [])][:MAX_WARNINGS]


def persist_scan_result(
    db: Session,
    *,
    scan: Scan,
    repository: Repository,
    result: PipelineResult,
    now: datetime | None = None,
) -> dict[str, int]:
    """Store a completed pipeline result for a scan inside the caller's transaction.

    * Packages and SBOM rows belong to this scan only.
    * Findings from earlier scans of the same repository stop being current.
      A finding that is no longer detected is marked resolved; a finding that is
      still detected carries over its status and original ``first_seen_at``.
    * Advisory metadata is snapshotted in ``vulnerability_records`` (upsert).
    """
    now = now or utcnow()
    org_id = scan.organization_id

    # ---- 1. Retire previous current findings for this repository -----------
    previous = list(
        db.execute(
            select(Finding)
            .where(
                Finding.organization_id == org_id,
                Finding.repository_id == repository.id,
                Finding.is_current.is_(True),
                Finding.scan_id != scan.id,
            )
            .order_by(Finding.created_at.desc())
        ).scalars()
    )
    carried: dict[str, Finding] = {}
    for prev in previous:
        carried.setdefault(prev.finding_key, prev)
        prev.is_current = False
        prev.updated_at = now

    new_keys = {str(record.finding_key)[:300] for record in result.findings}
    for prev in carried.values():
        if prev.finding_key not in new_keys and prev.resolved_at is None:
            prev.resolved_at = now
            if prev.status in {"open", "in_review"}:
                prev.status = "resolved"

    # ---- 2. Findings for this scan -----------------------------------------
    for record in result.findings:
        key = str(record.finding_key)[:300]
        prev = carried.get(key)
        carried_status = prev.status if prev is not None else "open"
        if carried_status == "resolved":
            # The finding is still present after having been marked resolved.
            carried_status = "open"
        db.add(
            Finding(
                id=uuid.uuid4(),
                organization_id=org_id,
                project_id=scan.project_id,
                repository_id=repository.id,
                scan_id=scan.id,
                finding_type=record.finding_type[:20],
                finding_key=key,
                title=str(record.title)[:400],
                description=str(record.description or ""),
                package_ecosystem=record.package_ecosystem,
                package_name=record.package_name,
                package_version=record.package_version,
                purl=record.purl,
                advisory_id=record.advisory_id[:80] if record.advisory_id else None,
                aliases=list(record.aliases or []),
                advisory=record.advisory if isinstance(record.advisory, dict) else None,
                severity_label=record.severity_label[:20] if record.severity_label else None,
                cvss_score=quantize_score(record.cvss_score),
                cvss_vector=record.cvss_vector[:200] if record.cvss_vector else None,
                risk_score=quantize_score(record.risk_score) or Decimal("0.0"),
                risk_severity=str(record.risk_severity)[:20],
                risk_factors=dict(record.risk_factors or {}),
                risk_explanation=_risk_explanation(record),
                fixed_versions=list(record.fixed_versions or []),
                locations=list(record.locations or []),
                secret=record.secret if isinstance(record.secret, dict) else None,
                status=carried_status,
                is_current=True,
                first_seen_at=prev.first_seen_at if prev is not None else now,
                last_seen_at=now,
                resolved_at=None,
                created_at=now,
                updated_at=now,
            )
        )

    # ---- 3. Advisory snapshots (one row per org + advisory id) -------------
    advisories: dict[str, FindingRecord] = {}
    for record in result.findings:
        if record.finding_type == "vulnerability" and record.advisory_id:
            advisories.setdefault(record.advisory_id[:80], record)
    if advisories:
        existing_rows = {
            row.advisory_id: row
            for row in db.execute(
                select(VulnerabilityRecord).where(
                    VulnerabilityRecord.organization_id == org_id,
                    VulnerabilityRecord.advisory_id.in_(list(advisories)),
                )
            ).scalars()
        }
        for advisory_id, record in advisories.items():
            payload = record.advisory if isinstance(record.advisory, dict) else {"id": advisory_id}
            existing = existing_rows.get(advisory_id)
            if existing is not None:
                existing.record = payload
                existing.cvss_score = quantize_score(record.cvss_score)
                existing.severity_label = record.severity_label[:20] if record.severity_label else None
                existing.last_seen_at = now
                existing.updated_at = now
            else:
                db.add(
                    VulnerabilityRecord(
                        id=uuid.uuid4(),
                        organization_id=org_id,
                        advisory_id=advisory_id,
                        record=payload,
                        cvss_score=quantize_score(record.cvss_score),
                        severity_label=record.severity_label[:20] if record.severity_label else None,
                        first_seen_at=now,
                        last_seen_at=now,
                        created_at=now,
                        updated_at=now,
                    )
                )

    # ---- 4. SBOM + packages (belong to this scan only) ---------------------
    sbom_generator = (result.scanner_versions or {}).get("sbom")
    db.add(
        Sbom(
            id=uuid.uuid4(),
            scan_id=scan.id,
            organization_id=org_id,
            format=str(result.sbom_format)[:40],
            spec_version=str((result.sbom or {}).get("specVersion") or "1.5")[:20],
            sha256=str(result.sbom_sha256)[:64],
            document=result.sbom if isinstance(result.sbom, dict) else {},
            package_count=int(result.package_count),
            generator=sbom_generator if isinstance(sbom_generator, dict) else {},
            created_at=now,
        )
    )
    for row in result.packages:
        db.add(
            Package(
                id=uuid.uuid4(),
                scan_id=scan.id,
                organization_id=org_id,
                ecosystem=str(row.get("ecosystem") or "")[:20],
                name=str(row.get("name") or "")[:200],
                raw_name=str(row.get("raw_name") or row.get("name") or "")[:200],
                version=str(row["version"])[:100] if row.get("version") else None,
                version_spec=str(row["version_spec"])[:120] if row.get("version_spec") else None,
                purl=str(row.get("purl") or "")[:300],
                locations=[str(item) for item in (row.get("locations") or [])],
                licenses=[str(item) for item in (row.get("licenses") or [])],
                license_category=str(row.get("license_category") or "unknown")[:30],
                license_review_required=bool(row.get("license_review_required")),
                direct=row.get("direct") if isinstance(row.get("direct"), bool) else None,
                scope=str(row["scope"])[:20] if row.get("scope") else None,
                created_at=now,
            )
        )

    # ---- 5. Scan + repository summary fields -------------------------------
    severity_counts = _severity_counts(result)
    scan.status = "completed"
    scan.stats = result.stats if isinstance(result.stats, dict) else {}
    scan.scanner_versions = result.scanner_versions if isinstance(result.scanner_versions, dict) else {}
    scan.warnings = _sanitize_warnings(result.warnings)
    scan.manifest_summary = result.manifest_summary if isinstance(result.manifest_summary, dict) else {}
    scan.license_summary = result.license_summary if isinstance(result.license_summary, dict) else {}
    scan.package_count = int(result.package_count)
    scan.finding_count = len(result.findings)
    scan.severity_counts = severity_counts
    scan.duration_ms = int(result.duration_ms)
    scan.completed_at = now
    scan.updated_at = now
    scan.error_code = None
    scan.error_message = None

    repository.last_scan_at = now
    repository.updated_at = now

    return {
        "packages": int(result.package_count),
        "findings": len(result.findings),
        "resolved_previous": sum(1 for prev in carried.values() if prev.finding_key not in new_keys),
    }


def write_scan_log(scan_id: uuid.UUID, organization_id: uuid.UUID, level: str, message: str) -> None:
    """Append one scan log line in its own short transaction. Never raises."""
    db = SessionLocal()
    try:
        db.add(
            ScanLog(
                id=uuid.uuid4(),
                scan_id=scan_id,
                organization_id=organization_id,
                level=level if level in {"info", "warning", "error"} else "info",
                message=str(message)[:MAX_LOG_MESSAGE],
                created_at=utcnow(),
            )
        )
        db.commit()
    except Exception:  # noqa: BLE001 - logging must never break a scan
        db.rollback()
        logger.warning("Could not persist scan log line for scan %s", scan_id)
    finally:
        db.close()


def mark_scan_failed(scan_id: uuid.UUID, *, code: str, message: str) -> None:
    """Mark a scan failed with a sanitized error in its own transaction."""
    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        if scan is None or scan.status == "completed":
            return
        now = utcnow()
        scan.status = "failed"
        scan.error_code = str(code)[:60]
        scan.error_message = str(message)[:500]
        scan.completed_at = now
        scan.updated_at = now
        if scan.started_at is not None:
            try:
                scan.duration_ms = max(0, int((now - scan.started_at).total_seconds() * 1000))
            except TypeError:
                scan.duration_ms = None
        db.add(
            ScanLog(
                id=uuid.uuid4(),
                scan_id=scan.id,
                organization_id=scan.organization_id,
                level="error",
                message=f"Scan failed ({str(code)[:60]}): {str(message)[:400]}",
                created_at=now,
            )
        )
        db.commit()
    except Exception:  # noqa: BLE001
        db.rollback()
        logger.exception("Could not mark scan %s as failed", scan_id)
    finally:
        db.close()


def record_worker_audit(
    db: Session,
    *,
    organization_id: uuid.UUID,
    action: str,
    target_type: str,
    target_id: str,
    details: dict[str, Any],
    now: datetime | None = None,
) -> None:
    db.add(
        AuditLog(
            id=uuid.uuid4(),
            organization_id=organization_id,
            actor_user_id=None,
            actor_email=None,
            action=action[:80],
            target_type=target_type[:40],
            target_id=target_id[:64],
            details=details,
            ip_address=None,
            user_agent="codeshield-worker",
            created_at=now or utcnow(),
        )
    )

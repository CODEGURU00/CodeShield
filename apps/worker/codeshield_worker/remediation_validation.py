"""Isolated remediation validation: plan patch, apply, rescan, compatibility check.

Everything here works on a fresh temporary extraction of the stored repository
archive. The archive itself is never modified, and no repository code or build
script is executed: npm runs with ``--ignore-scripts`` and pip runs in
``--dry-run --no-deps`` mode.
"""

from __future__ import annotations

import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from codeshield_engine.errors import ArchiveError, EngineError
from codeshield_engine.pipeline import PipelineResult, ScanOptions, ToolPaths, run_scan_from_dir
from codeshield_engine.remediation import (
    apply_patch_writes,
    default_python_executable,
    plan_upgrade_patch,
    probe_npm,
    run_npm_compatibility,
    run_pip_compatibility,
)
from codeshield_engine.sandbox import make_tree_writable, rmtree_writable, safe_extract_zip, single_root_dir
from codeshield_engine.scanners.normalize import ECOSYSTEM_NPM, ECOSYSTEM_PYPI, lookup_key, normalize_version

MAX_REMAINING_FINDINGS = 25

_REASON_MESSAGES = {
    "no_verified_fixed_version": "No verified fixed version is available above the installed version. Manual review required.",
    "ecosystem_not_supported_for_automatic_patch": "Automatic manifest patching is supported only for PyPI requirements files and npm package.json. Manual review required.",
    "manifest_declaration_not_found": "No exact manifest declaration of this package was found to patch. Manual review required.",
    "target_version_invalid": "The selected target version is not valid for this ecosystem. Manual review required.",
    "source_unavailable": "The stored repository archive is unavailable; the proposal cannot be validated.",
}


@dataclass(frozen=True)
class ValidationInputs:
    ecosystem: str | None
    package_name: str | None
    current_version: str | None
    target_version: str | None
    advisory_id: str | None
    finding_locations: list[str] = field(default_factory=list)
    archive_path: str | None = None


def _base_outcome(**overrides: Any) -> dict[str, Any]:
    outcome: dict[str, Any] = {
        "status": "needs_review",
        "patch": None,
        "compatibility": {},
        "security_rescan": {},
        "manifest_path": None,
        "validation_error": None,
    }
    outcome.update(overrides)
    return outcome


def validate_remediation_workspace(
    inputs: ValidationInputs,
    *,
    tools: ToolPaths | None,
    options: ScanOptions | None,
    work_root: str | Path,
    run_rescan: Callable[..., PipelineResult] = run_scan_from_dir,
    python_executable: str | None = None,
    npm_executable: str | None = None,
    npm_probe: Callable[[], str | None] = probe_npm,
    pip_check: Callable[..., dict[str, Any]] = run_pip_compatibility,
    npm_check: Callable[..., dict[str, Any]] = run_npm_compatibility,
) -> dict[str, Any]:
    """Validate a remediation proposal and return the persisted outcome fields."""
    if not inputs.target_version:
        return _base_outcome(
            patch={
                "supported": False,
                "reason": "no_verified_fixed_version",
                "strategy": "manual_review",
                "files": [],
                "inspected_files": [],
                "source_locations": [],
                "unified_diff": "",
            },
            compatibility={"status": "not_run", "tool": None, "details": "No verified fixed version was selected."},
            security_rescan={"status": "not_run", "reason": "patch_not_available"},
            validation_error=_REASON_MESSAGES["no_verified_fixed_version"],
        )
    archive = Path(inputs.archive_path) if inputs.archive_path else None
    if archive is None or not archive.is_file():
        return _base_outcome(
            status="failed",
            patch={
                "supported": False,
                "reason": "source_unavailable",
                "strategy": "manual_review",
                "files": [],
                "inspected_files": [],
                "source_locations": [],
                "unified_diff": "",
            },
            compatibility={"status": "not_run", "tool": None},
            security_rescan={"status": "not_run", "reason": "source_unavailable"},
            validation_error=_REASON_MESSAGES["source_unavailable"],
        )

    workspace = Path(tempfile.mkdtemp(prefix="codeshield-remediation-", dir=str(work_root)))
    try:
        extract_dir = workspace / "repo"
        try:
            safe_extract_zip(archive, extract_dir)
            # safe_extract_zip marks the tree read-only; this is a private temp copy
            # that the deterministic patch and npm lockfile refresh must be able to edit.
            make_tree_writable(extract_dir)
            source_root = single_root_dir(extract_dir)
        except ArchiveError:
            return _base_outcome(
                status="failed",
                patch={
                    "supported": False,
                    "reason": "archive_invalid",
                    "strategy": "manual_review",
                    "files": [],
                    "inspected_files": [],
                    "source_locations": [],
                    "unified_diff": "",
                },
                compatibility={"status": "not_run", "tool": None},
                security_rescan={"status": "not_run", "reason": "archive_invalid"},
                validation_error="The stored repository archive failed safety validation.",
            )

        plan = plan_upgrade_patch(
            source_root,
            ecosystem=inputs.ecosystem,
            package_name=inputs.package_name,
            locations=inputs.finding_locations,
            target_version=inputs.target_version,
        )
        patch: dict[str, Any] = dict(plan.public)
        patch["source_locations"] = [str(entry.get("path")) for entry in plan.files]
        patch["unified_diff"] = "\n\n".join(str(entry.get("diff") or "") for entry in plan.files if entry.get("diff"))

        if not plan.supported:
            reason = str(plan.public.get("reason") or "patch_not_supported")
            return _base_outcome(
                patch=patch,
                compatibility={"status": "not_run", "tool": None, "reason": reason},
                security_rescan={"status": "not_run", "reason": "patch_not_available", "patch_reason": reason},
                validation_error=_REASON_MESSAGES.get(reason, "A deterministic manifest patch could not be planned. Manual review required."),
            )

        manifest_path = patch["source_locations"][0] if patch["source_locations"] else None
        apply_patch_writes(source_root, plan.writes)

        # 1. Security rescan runs first on the clean patched tree.
        security_rescan = _run_security_rescan(
            source_root,
            inputs=inputs,
            tools=tools,
            options=options,
            workspace=workspace,
            run_rescan=run_rescan,
        )
        # 2. Compatibility check is recorded separately from the security result.
        compatibility = _run_compatibility(
            inputs,
            source_root=source_root,
            manifest_path=manifest_path,
            python_executable=python_executable,
            npm_executable=npm_executable,
            npm_probe=npm_probe,
            pip_check=pip_check,
            npm_check=npm_check,
        )

        ready = (
            compatibility.get("status") == "compatible"
            and security_rescan.get("status") == "completed"
            and security_rescan.get("target_resolved") is True
        )
        if ready:
            return _base_outcome(
                status="ready_for_review",
                patch=patch,
                compatibility=compatibility,
                security_rescan=security_rescan,
                manifest_path=manifest_path,
                validation_error=None,
            )
        return _base_outcome(
            status="needs_review",
            patch=patch,
            compatibility=compatibility,
            security_rescan=security_rescan,
            manifest_path=manifest_path,
            validation_error=_review_reason(compatibility, security_rescan),
        )
    finally:
        rmtree_writable(workspace)


def _review_reason(compatibility: dict[str, Any], security_rescan: dict[str, Any]) -> str:
    reasons: list[str] = []
    compat_status = str(compatibility.get("status") or "not_run")
    if compat_status == "incompatible":
        reasons.append("The compatibility check could not resolve the upgraded dependency tree.")
    elif compat_status != "compatible":
        reasons.append(f"Compatibility could not be verified (status: {compat_status}).")
    rescan_status = str(security_rescan.get("status") or "not_run")
    if rescan_status == "failed":
        reasons.append(f"The security rescan failed ({security_rescan.get('error_code') or 'RESCAN_FAILED'}).")
    elif rescan_status != "completed":
        reasons.append("The security rescan did not complete.")
    elif security_rescan.get("target_resolved") is not True:
        reasons.append("The security rescan still detected the target advisory for this package.")
    if not reasons:
        reasons.append("Manual review is required before this proposal can be approved.")
    return " ".join(reasons)[:500]


def _run_compatibility(
    inputs: ValidationInputs,
    *,
    source_root: Path,
    manifest_path: str | None,
    python_executable: str | None,
    npm_executable: str | None,
    npm_probe: Callable[[], str | None],
    pip_check: Callable[..., dict[str, Any]],
    npm_check: Callable[..., dict[str, Any]],
) -> dict[str, Any]:
    ecosystem = inputs.ecosystem or ""
    package_name = inputs.package_name or ""
    target_version = inputs.target_version or ""
    if ecosystem == ECOSYSTEM_PYPI:
        executable = python_executable or default_python_executable()
        return pip_check(executable, package_name, target_version)
    if ecosystem == ECOSYSTEM_NPM:
        executable = npm_executable if npm_executable is not None else npm_probe()
        if not executable:
            return {
                "tool": "npm",
                "command": "npm install --package-lock-only --ignore-scripts --no-audit --no-fund",
                "timeout_seconds": 180.0,
                "status": "tool_unavailable",
                "returncode": None,
                "duration_ms": None,
                "details": "npm was not found on PATH; the lockfile could not be regenerated.",
            }
        manifest_dir = source_root
        if manifest_path:
            candidate = (source_root / Path(manifest_path).parent).resolve()
            if candidate == source_root.resolve() or source_root.resolve() in candidate.parents:
                manifest_dir = candidate
        return npm_check(executable, manifest_dir)
    return {
        "tool": None,
        "command": None,
        "status": "not_supported",
        "returncode": None,
        "duration_ms": None,
        "details": f"No metadata-only compatibility check is implemented for ecosystem '{ecosystem or 'unknown'}'.",
    }


def _run_security_rescan(
    source_root: Path,
    *,
    inputs: ValidationInputs,
    tools: ToolPaths | None,
    options: ScanOptions | None,
    workspace: Path,
    run_rescan: Callable[..., PipelineResult],
) -> dict[str, Any]:
    try:
        rescan = run_rescan(source_root, tools=tools, options=options, work_root=workspace)
    except EngineError as exc:
        return {"status": "failed", "error_code": exc.code, "error_message": str(exc.message)[:300]}
    except Exception as exc:  # noqa: BLE001 - recorded, never fatal to the worker
        return {
            "status": "failed",
            "error_code": "RESCAN_INTERNAL_ERROR",
            "error_message": f"The security rescan failed due to an internal error ({type(exc).__name__}).",
        }

    ecosystem = inputs.ecosystem or ""
    package_key = lookup_key(ecosystem, inputs.package_name or "")
    original_advisory = inputs.advisory_id

    same_advisory = [
        finding
        for finding in rescan.findings
        if finding.finding_type == "vulnerability"
        and original_advisory
        and finding.advisory_id == original_advisory
        and lookup_key(ecosystem, finding.package_name or "") == package_key
    ]
    target_rows = [
        row
        for row in rescan.packages
        if row.get("ecosystem") == ecosystem
        and lookup_key(ecosystem, str(row.get("name") or "")) == package_key
    ]
    observed_versions = sorted({str(row["version"]) for row in target_rows if row.get("version")})
    expected = normalize_version(ecosystem, inputs.target_version) if inputs.target_version else None
    severity_counts = dict((rescan.stats or {}).get("severity_counts") or {})
    ordered = sorted(rescan.findings, key=lambda item: (-float(item.risk_score), item.finding_key))
    remaining = [
        {
            "finding_key": item.finding_key,
            "finding_type": item.finding_type,
            "title": str(item.title)[:240],
            "risk_severity": item.risk_severity,
            "risk_score": item.risk_score,
            "package_name": item.package_name,
            "package_version": item.package_version,
            "advisory_id": item.advisory_id,
        }
        for item in ordered[:MAX_REMAINING_FINDINGS]
    ]
    modes: dict[str, Any] = {}
    for stage, meta in (rescan.scanner_versions or {}).items():
        if isinstance(meta, dict):
            modes[str(stage)] = {
                "mode": meta.get("mode"),
                "producer": meta.get("producer"),
            }
    return {
        "status": "completed",
        "target_resolved": bool(original_advisory) and not same_advisory,
        "target_advisory_id": original_advisory,
        "target_package": inputs.package_name,
        "target_still_flagged": len(same_advisory),
        "expected_version": expected,
        "observed_versions": observed_versions[:10],
        "version_observed": bool(expected) and expected in observed_versions,
        "findings_total": len(rescan.findings),
        "vulnerabilities_total": sum(1 for item in rescan.findings if item.finding_type == "vulnerability"),
        "secrets_total": sum(1 for item in rescan.findings if item.finding_type == "secret"),
        "severity_counts": severity_counts,
        "package_count": int(rescan.package_count),
        "remaining_findings": remaining,
        "scanner_modes": modes,
        "warnings": [str(item)[:300] for item in (rescan.warnings or [])][:20],
        "sbom_sha256": rescan.sbom_sha256,
        "duration_ms": int(rescan.duration_ms),
    }

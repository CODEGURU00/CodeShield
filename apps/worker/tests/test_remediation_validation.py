"""Remediation validation workspace tests (real archive extraction + patch planning).

The security rescan and compatibility checks are injected fakes so the tests
can assert ordering, separation of results, status decisions and workspace
cleanup deterministically. Real scanners and real pip/npm checks are exercised
by engine tests and the live end-to-end run.
"""

from __future__ import annotations

import zipfile
from pathlib import Path
from typing import Any

import pytest
from codeshield_engine.errors import ArchiveError, ScannerUnavailable
from codeshield_engine.pipeline import ScanOptions, ToolPaths

from codeshield_worker.remediation_validation import ValidationInputs, validate_remediation_workspace
from apps.worker.tests.helpers import make_finding, make_package_row, make_pipeline_result, make_repo_zip

COMPAT_OK = {
    "tool": "pip",
    "command": "python -m pip install --dry-run",
    "timeout_seconds": 120.0,
    "status": "compatible",
    "returncode": 0,
    "duration_ms": 420,
    "details": "Would install requests==2.32.3",
}


def _pypi_inputs(archive: Path, **overrides: Any) -> ValidationInputs:
    values: dict[str, Any] = {
        "ecosystem": "PyPI",
        "package_name": "requests",
        "current_version": "2.31.0",
        "target_version": "2.32.3",
        "advisory_id": "GHSA-test-requests",
        "finding_locations": ["requirements.txt"],
        "archive_path": str(archive),
    }
    values.update(overrides)
    return ValidationInputs(**values)


def _npm_inputs(archive: Path, **overrides: Any) -> ValidationInputs:
    values: dict[str, Any] = {
        "ecosystem": "npm",
        "package_name": "lodash",
        "current_version": "4.17.15",
        "target_version": "4.17.21",
        "advisory_id": "GHSA-test-lodash",
        "finding_locations": ["package.json#dependencies"],
        "archive_path": str(archive),
    }
    values.update(overrides)
    return ValidationInputs(**values)


def _no_pip(*args: Any, **kwargs: Any) -> dict[str, Any]:
    raise AssertionError("pip compatibility check must not run for this ecosystem")


def _no_npm(*args: Any, **kwargs: Any) -> dict[str, Any]:
    raise AssertionError("npm compatibility check must not run for this ecosystem")


def _boom_rescan(*args: Any, **kwargs: Any):
    raise AssertionError("security rescan must not run when no patch was planned")


def test_pypi_patch_rescan_and_compatibility_ready_for_review(tmp_path: Path) -> None:
    archive = make_repo_zip(
        tmp_path / "archives",
        {
            "requirements.txt": "requests==2.31.0\nflask>=2.0\n",
            "app/main.py": "print('hello')\n",
        },
    )
    original_bytes = archive.read_bytes()
    work_root = tmp_path / "work"
    work_root.mkdir()
    observed: dict[str, Any] = {}

    def fake_rescan(source_root: Path, *, tools=None, options=None, work_root=None):
        observed["source_root"] = Path(source_root)
        observed["patched_requirements"] = (Path(source_root) / "requirements.txt").read_text(encoding="utf-8")
        observed["app_untouched"] = (Path(source_root) / "app/main.py").read_text(encoding="utf-8")
        observed["tools"] = tools
        observed["options"] = options
        observed["work_root"] = work_root
        # The original archive must remain byte-identical while validation runs.
        observed["archive_bytes_during"] = archive.read_bytes()
        return make_pipeline_result(
            findings=[],
            packages=[
                make_package_row(
                    ecosystem="PyPI",
                    name="requests",
                    raw_name="requests",
                    version="2.32.3",
                    purl="pkg:pypi/requests@2.32.3",
                )
            ],
        )

    def fake_pip(executable: str, package_name: str, target_version: str) -> dict[str, Any]:
        observed["pip_args"] = (executable, package_name, target_version)
        return dict(COMPAT_OK)

    tools = ToolPaths(gitleaks="gitleaks.exe")
    options = ScanOptions(allow_native_fallback=False)
    outcome = validate_remediation_workspace(
        _pypi_inputs(archive),
        tools=tools,
        options=options,
        work_root=work_root,
        run_rescan=fake_rescan,
        python_executable="python-test",
        npm_check=_no_npm,
        pip_check=fake_pip,
    )

    assert outcome["status"] == "ready_for_review"
    assert outcome["validation_error"] is None
    assert outcome["manifest_path"] == "requirements.txt"
    patch = outcome["patch"]
    assert patch["supported"] is True
    assert patch["source_locations"] == ["requirements.txt"]
    assert patch["files"][0]["path"] == "requirements.txt"
    assert patch["files"][0]["replacements"][0]["section"] == "requirements.txt:1"
    assert patch["files"][0]["replacements"][0]["before"] == "requests==2.31.0"
    assert patch["files"][0]["replacements"][0]["after"] == "requests==2.32.3"
    assert "-requests==2.31.0" in patch["unified_diff"]
    assert "+requests==2.32.3" in patch["unified_diff"]
    # Unchanged lines may appear as diff context, but never as a removed/added line.
    assert "-flask>=2.0" not in patch["unified_diff"]
    assert "+flask>=2.0" not in patch["unified_diff"]
    assert " flask>=2.0" in patch["unified_diff"]

    assert outcome["compatibility"] == COMPAT_OK
    rescan = outcome["security_rescan"]
    assert rescan["status"] == "completed"
    assert rescan["target_resolved"] is True
    assert rescan["target_still_flagged"] == 0
    assert rescan["target_advisory_id"] == "GHSA-test-requests"
    assert rescan["observed_versions"] == ["2.32.3"]
    assert rescan["version_observed"] is True
    assert rescan["expected_version"] == "2.32.3"
    assert rescan["findings_total"] == 0

    # The workspace received the patched manifest; the archive and source stayed untouched.
    assert observed["patched_requirements"] == "requests==2.32.3\nflask>=2.0\n"
    assert observed["app_untouched"] == "print('hello')\n"
    assert observed["tools"] is tools
    assert observed["options"] is options
    assert observed["pip_args"] == ("python-test", "requests", "2.32.3")
    assert observed["archive_bytes_during"] == original_bytes
    assert archive.read_bytes() == original_bytes
    assert work_root.is_dir() and list(work_root.iterdir()) == []


def test_npm_patch_preserves_caret_and_records_lockfile_refresh(tmp_path: Path) -> None:
    archive = make_repo_zip(
        tmp_path / "archives",
        {
            "package.json": '{\n  "name": "demo",\n  "dependencies": {\n    "lodash": "^4.17.15"\n  }\n}\n',
            "package-lock.json": '{"name": "demo", "lockfileVersion": 3}\n',
        },
    )
    work_root = tmp_path / "work"
    work_root.mkdir()
    observed: dict[str, Any] = {}

    def fake_rescan(source_root: Path, *, tools=None, options=None, work_root=None):
        observed["package_json"] = (Path(source_root) / "package.json").read_text(encoding="utf-8")
        return make_pipeline_result(
            findings=[],
            packages=[make_package_row(version="4.17.21", purl="pkg:npm/lodash@4.17.21")],
        )

    def fake_npm(executable: str, source_dir: Path) -> dict[str, Any]:
        observed["npm_args"] = (executable, str(source_dir))
        assert (Path(source_dir) / "package.json").read_text(encoding="utf-8") == observed["package_json"]
        return {
            "tool": "npm",
            "command": "npm install --package-lock-only --ignore-scripts",
            "status": "compatible",
            "returncode": 0,
            "duration_ms": 800,
            "timeout_seconds": 180.0,
            "details": "",
        }

    outcome = validate_remediation_workspace(
        _npm_inputs(archive),
        tools=None,
        options=None,
        work_root=work_root,
        run_rescan=fake_rescan,
        npm_executable="npm-test",
        pip_check=_no_pip,
        npm_check=fake_npm,
    )

    assert outcome["status"] == "ready_for_review"
    assert outcome["manifest_path"] == "package.json"
    assert outcome["patch"]["supported"] is True
    assert outcome["patch"]["requires_lockfile_refresh"] is True
    assert '"lodash": "^4.17.21"' in outcome["patch"]["unified_diff"]
    assert "-    \"lodash\": \"^4.17.15\"" in outcome["patch"]["unified_diff"]
    assert observed["package_json"].count('"lodash": "^4.17.21"') == 1
    assert observed["npm_args"] == ("npm-test", str(Path(observed["npm_args"][1])))
    # make_repo_zip wraps files in a single top-level directory (demo-repo);
    # validation unwraps it as the source root, just like the scan pipeline.
    assert Path(observed["npm_args"][1]).name == "demo-repo"
    # Validation runs in an isolated temp directory, never the archive's own folder.
    assert not Path(observed["npm_args"][1]).is_relative_to(tmp_path / "archives")
    assert outcome["security_rescan"]["observed_versions"] == ["4.17.21"]
    assert work_root.is_dir() and list(work_root.iterdir()) == []


def test_incompatible_compatibility_yields_needs_review_even_if_resolved(tmp_path: Path) -> None:
    archive = make_repo_zip(tmp_path / "a", {"requirements.txt": "requests==2.31.0\n"})
    work_root = tmp_path / "work"
    work_root.mkdir()
    outcome = validate_remediation_workspace(
        _pypi_inputs(archive),
        tools=None,
        options=None,
        work_root=work_root,
        run_rescan=lambda source_root, **kwargs: make_pipeline_result(
            findings=[], packages=[make_package_row(ecosystem="PyPI", name="requests", raw_name="requests", version="2.32.3")]
        ),
        python_executable="python-test",
        pip_check=lambda *a, **k: {**COMPAT_OK, "status": "incompatible", "returncode": 1, "details": "No matching distribution"},
        npm_check=_no_npm,
    )
    assert outcome["status"] == "needs_review"
    assert outcome["patch"]["supported"] is True
    assert outcome["compatibility"]["status"] == "incompatible"
    assert outcome["security_rescan"]["status"] == "completed"
    assert outcome["security_rescan"]["target_resolved"] is True
    assert "compatibility check could not resolve" in outcome["validation_error"]
    assert list(work_root.iterdir()) == []


def test_tool_unavailable_compatibility_yields_needs_review(tmp_path: Path) -> None:
    archive = make_repo_zip(tmp_path / "a", {"package.json": '{"dependencies": {"lodash": "4.17.15"}}\n'})
    work_root = tmp_path / "work"
    work_root.mkdir()
    outcome = validate_remediation_workspace(
        _npm_inputs(archive),
        tools=None,
        options=None,
        work_root=work_root,
        run_rescan=lambda source_root, **kwargs: make_pipeline_result(findings=[], packages=[]),
        npm_executable=None,
        npm_probe=lambda: None,
        pip_check=_no_pip,
        npm_check=_no_npm,
    )
    assert outcome["status"] == "needs_review"
    assert outcome["compatibility"]["status"] == "tool_unavailable"
    assert "Compatibility could not be verified (status: tool_unavailable)" in outcome["validation_error"]
    assert outcome["patch"]["requires_lockfile_refresh"] is False


def test_rescan_still_flagging_advisory_yields_needs_review(tmp_path: Path) -> None:
    archive = make_repo_zip(tmp_path / "a", {"requirements.txt": "requests==2.31.0\n"})
    work_root = tmp_path / "work"
    work_root.mkdir()
    still = make_finding(
        key="vuln:PyPI:requests:2.32.3:GHSA-test-requests",
        advisory_id="GHSA-test-requests",
        package_name="requests",
        package_version="2.32.3",
        risk_score=55.0,
        risk_severity="medium",
    )
    outcome = validate_remediation_workspace(
        _pypi_inputs(archive),
        tools=None,
        options=None,
        work_root=work_root,
        run_rescan=lambda source_root, **kwargs: make_pipeline_result(
            findings=[still],
            packages=[make_package_row(ecosystem="PyPI", name="requests", raw_name="requests", version="2.32.3")],
        ),
        python_executable="python-test",
        pip_check=lambda *a, **k: dict(COMPAT_OK),
        npm_check=_no_npm,
    )
    assert outcome["status"] == "needs_review"
    assert outcome["compatibility"]["status"] == "compatible"
    rescan = outcome["security_rescan"]
    assert rescan["status"] == "completed"
    assert rescan["target_resolved"] is False
    assert rescan["target_still_flagged"] == 1
    assert rescan["findings_total"] == 1
    assert "still detected the target advisory" in outcome["validation_error"]
    # Remaining findings are summarized for the reviewer.
    assert rescan["remaining_findings"][0]["advisory_id"] == "GHSA-test-requests"
    assert rescan["remaining_findings"][0]["risk_severity"] == "medium"
    assert rescan["severity_counts"] == {"critical": 0, "high": 0, "medium": 1, "low": 0}
    assert rescan["scanner_modes"]["sbom"]["producer"] == "codeshield-native-cataloger"


def test_rescan_resolution_matches_package_and_advisory(tmp_path: Path) -> None:
    archive = make_repo_zip(tmp_path / "a", {"requirements.txt": "requests==2.31.0\n"})
    work_root = tmp_path / "work"
    work_root.mkdir()
    unrelated_advisory = make_finding(
        key="vuln:PyPI:requests:2.32.3:GHSA-other",
        advisory_id="GHSA-other",
        package_name="requests",
        package_version="2.32.3",
        risk_score=40.0,
        risk_severity="medium",
    )
    same_advisory_other_package = make_finding(
        key="vuln:PyPI:urllib3:2.0.0:GHSA-test-requests",
        advisory_id="GHSA-test-requests",
        package_name="urllib3",
        package_version="2.0.0",
        risk_score=45.0,
        risk_severity="medium",
    )
    outcome = validate_remediation_workspace(
        _pypi_inputs(archive),
        tools=None,
        options=None,
        work_root=work_root,
        run_rescan=lambda source_root, **kwargs: make_pipeline_result(
            findings=[unrelated_advisory, same_advisory_other_package],
            packages=[make_package_row(ecosystem="PyPI", name="requests", raw_name="requests", version="2.32.3")],
        ),
        python_executable="python-test",
        pip_check=lambda *a, **k: dict(COMPAT_OK),
        npm_check=_no_npm,
    )
    assert outcome["status"] == "ready_for_review"
    assert outcome["security_rescan"]["target_resolved"] is True
    assert outcome["security_rescan"]["findings_total"] == 2
    assert outcome["security_rescan"]["vulnerabilities_total"] == 2
    assert outcome["validation_error"] is None


def test_missing_observed_target_version_is_reported_but_does_not_block_resolution(tmp_path: Path) -> None:
    archive = make_repo_zip(tmp_path / "a", {"requirements.txt": "requests>=2.0\nrequests==2.31.0\n"})
    work_root = tmp_path / "work"
    work_root.mkdir()
    outcome = validate_remediation_workspace(
        _pypi_inputs(archive),
        tools=None,
        options=None,
        work_root=work_root,
        run_rescan=lambda source_root, **kwargs: make_pipeline_result(findings=[], packages=[]),
        python_executable="python-test",
        pip_check=lambda *a, **k: dict(COMPAT_OK),
        npm_check=_no_npm,
    )
    assert outcome["patch"]["supported"] is True
    assert outcome["security_rescan"]["target_resolved"] is True
    assert outcome["security_rescan"]["observed_versions"] == []
    assert outcome["security_rescan"]["version_observed"] is False
    assert outcome["status"] == "ready_for_review"


def test_rescan_failure_is_recorded_separately(tmp_path: Path) -> None:
    archive = make_repo_zip(tmp_path / "a", {"requirements.txt": "requests==2.31.0\n"})
    work_root = tmp_path / "work"
    work_root.mkdir()

    def failing_rescan(source_root, **kwargs):
        raise ScannerUnavailable("GITLEAKS_UNAVAILABLE", "Gitleaks binary could not be executed.", stage="secrets")

    outcome = validate_remediation_workspace(
        _pypi_inputs(archive),
        tools=None,
        options=None,
        work_root=work_root,
        run_rescan=failing_rescan,
        python_executable="python-test",
        pip_check=lambda *a, **k: dict(COMPAT_OK),
        npm_check=_no_npm,
    )
    assert outcome["status"] == "needs_review"
    assert outcome["compatibility"]["status"] == "compatible"
    assert outcome["security_rescan"] == {
        "status": "failed",
        "error_code": "GITLEAKS_UNAVAILABLE",
        "error_message": "Gitleaks binary could not be executed.",
    }
    assert "security rescan failed (GITLEAKS_UNAVAILABLE)" in outcome["validation_error"]
    assert list(work_root.iterdir()) == []


def test_rescan_unexpected_exception_is_sanitized(tmp_path: Path) -> None:
    archive = make_repo_zip(tmp_path / "a", {"requirements.txt": "requests==2.31.0\n"})
    work_root = tmp_path / "work"
    work_root.mkdir()

    def exploding_rescan(source_root, **kwargs):
        raise RuntimeError("C:\\internal\\secret-stack-detail")

    outcome = validate_remediation_workspace(
        _pypi_inputs(archive),
        tools=None,
        options=None,
        work_root=work_root,
        run_rescan=exploding_rescan,
        python_executable="python-test",
        pip_check=lambda *a, **k: dict(COMPAT_OK),
        npm_check=_no_npm,
    )
    assert outcome["status"] == "needs_review"
    rescan = outcome["security_rescan"]
    assert rescan["status"] == "failed"
    assert rescan["error_code"] == "RESCAN_INTERNAL_ERROR"
    assert "secret-stack-detail" not in rescan["error_message"]
    assert "RuntimeError" in rescan["error_message"]


def test_unsupported_ecosystem_requires_manual_review(tmp_path: Path) -> None:
    archive = make_repo_zip(tmp_path / "a", {"Cargo.toml": "[package]\nname='demo'\n"})
    work_root = tmp_path / "work"
    work_root.mkdir()
    outcome = validate_remediation_workspace(
        _pypi_inputs(archive, ecosystem="cargo", package_name="serde", target_version="1.0.200"),
        tools=None,
        options=None,
        work_root=work_root,
        run_rescan=_boom_rescan,
        pip_check=_no_pip,
        npm_check=_no_npm,
    )
    assert outcome["status"] == "needs_review"
    patch = outcome["patch"]
    assert patch["supported"] is False
    assert patch["reason"] == "ecosystem_not_supported_for_automatic_patch"
    assert patch["strategy"] == "manual_review"
    assert patch["unified_diff"] == ""
    assert patch["source_locations"] == []
    assert outcome["compatibility"]["status"] == "not_run"
    assert outcome["security_rescan"] == {"status": "not_run", "reason": "patch_not_available", "patch_reason": "ecosystem_not_supported_for_automatic_patch"}
    assert outcome["manifest_path"] is None
    assert "Manual review required" in outcome["validation_error"]
    assert list(work_root.iterdir()) == []


def test_manifest_declaration_not_found_requires_manual_review(tmp_path: Path) -> None:
    archive = make_repo_zip(tmp_path / "a", {"requirements.txt": "flask>=2.0\nrequests>=2.0\n"})
    work_root = tmp_path / "work"
    work_root.mkdir()
    outcome = validate_remediation_workspace(
        _pypi_inputs(archive),
        tools=None,
        options=None,
        work_root=work_root,
        run_rescan=_boom_rescan,
        pip_check=_no_pip,
        npm_check=_no_npm,
    )
    assert outcome["status"] == "needs_review"
    assert outcome["patch"]["supported"] is False
    assert outcome["patch"]["reason"] == "manifest_declaration_not_found"
    assert "requirements.txt" in outcome["patch"]["inspected_files"]
    assert outcome["patch"]["unified_diff"] == ""
    assert outcome["manifest_path"] is None
    assert outcome["security_rescan"]["status"] == "not_run"
    assert "No exact manifest declaration" in outcome["validation_error"]
    assert list(work_root.iterdir()) == []


def test_missing_archive_fails_without_running_checks(tmp_path: Path) -> None:
    work_root = tmp_path / "work"
    work_root.mkdir()
    outcome = validate_remediation_workspace(
        _pypi_inputs(tmp_path / "does-not-exist.zip"),
        tools=None,
        options=None,
        work_root=work_root,
        run_rescan=_boom_rescan,
        pip_check=_no_pip,
        npm_check=_no_npm,
    )
    assert outcome["status"] == "failed"
    assert outcome["patch"]["reason"] == "source_unavailable"
    assert outcome["security_rescan"]["status"] == "not_run"
    assert "archive is unavailable" in outcome["validation_error"]
    assert list(work_root.iterdir()) == []


def test_no_target_version_requires_manual_review(tmp_path: Path) -> None:
    outcome = validate_remediation_workspace(
        _pypi_inputs(tmp_path / "does-not-exist.zip", target_version=None),
        tools=None,
        options=None,
        work_root=tmp_path,
        run_rescan=_boom_rescan,
        pip_check=_no_pip,
        npm_check=_no_npm,
    )
    assert outcome["status"] == "needs_review"
    assert outcome["patch"]["reason"] == "no_verified_fixed_version"
    assert outcome["compatibility"]["status"] == "not_run"
    assert outcome["security_rescan"]["status"] == "not_run"
    assert "No verified fixed version" in outcome["validation_error"]


def test_unsafe_archive_is_rejected_and_cleaned_up(tmp_path: Path) -> None:
    archive = tmp_path / "evil.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("../escape.txt", "owned")
        zf.writestr("repo/requirements.txt", "requests==2.31.0\n")
    work_root = tmp_path / "work"
    work_root.mkdir()
    outcome = validate_remediation_workspace(
        _pypi_inputs(archive),
        tools=None,
        options=None,
        work_root=work_root,
        run_rescan=_boom_rescan,
        pip_check=_no_pip,
        npm_check=_no_npm,
    )
    assert outcome["status"] == "failed"
    assert outcome["patch"]["reason"] == "archive_invalid"
    assert "failed safety validation" in outcome["validation_error"]
    assert not (tmp_path / "escape.txt").exists()
    assert not (work_root.parent / "escape.txt").exists()
    assert list(work_root.iterdir()) == []


def test_safe_extract_contract_still_raises_for_traversal(tmp_path: Path) -> None:
    # Guard against a regression in the engine primitive the worker relies on.
    from codeshield_engine.sandbox import safe_extract_zip

    archive = tmp_path / "evil.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("../escape.txt", "owned")
    with pytest.raises(ArchiveError):
        safe_extract_zip(archive, tmp_path / "out")

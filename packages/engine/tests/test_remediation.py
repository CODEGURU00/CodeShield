"""Tests for deterministic remediation planning and compatibility helpers.

No test starts a real installer against the network: pip/npm execution is
either rejected before running, fails to start a missing executable, or is
replaced by a monkeypatched ``run_command`` that records the exact argv/env.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from codeshield_engine import remediation
from codeshield_engine.errors import CommandError
from codeshield_engine.remediation import (
    apply_patch_writes,
    default_python_executable,
    plan_upgrade_patch,
    probe_npm,
    run_npm_compatibility,
    run_pip_compatibility,
    select_fixed_candidate,
)
from codeshield_engine.sandbox import CommandResult


# ---- 1. Candidate selection -------------------------------------------------


def test_select_fixed_candidate_pypi_picks_lowest_newer_and_rejects_rest() -> None:
    selection = select_fixed_candidate(
        "PyPI",
        "2.31.0",
        ["2.32.3", "2.31.0", "1.26.0", "", "not a version", "2.32.0", "2.32.0"],
    )
    assert selection["installed_version"] == "2.31.0"
    assert selection["target_version"] == "2.32.0"
    assert selection["candidates"] == ["2.32.0", "2.32.3"]
    assert selection["rejected_versions"] == [
        {"version": "2.31.0", "reason": "same_or_older_than_installed"},
        {"version": "1.26.0", "reason": "same_or_older_than_installed"},
        {"version": "not a version", "reason": "invalid_version"},
    ]
    assert "strictly newer" in selection["rule"]


def test_select_fixed_candidate_npm_orders_semver_numerically() -> None:
    selection = select_fixed_candidate("npm", "1.4.0", ["1.10.0", "1.5.0", "1.5.0", "1.4.0", "v1.6.0"])
    assert selection["target_version"] == "1.5.0"
    assert selection["candidates"] == ["1.5.0", "1.6.0", "1.10.0"]
    assert selection["rejected_versions"] == [{"version": "1.4.0", "reason": "same_or_older_than_installed"}]


def test_select_fixed_candidate_requires_concrete_installed_version() -> None:
    for installed in (None, ">=1.0.0", ""):
        selection = select_fixed_candidate("npm", installed, ["2.0.0", "3.0.0"])
        assert selection["installed_version"] is None
        assert selection["target_version"] is None
        assert selection["candidates"] == []
        assert selection["rejected_versions"] == [
            {"version": "2.0.0", "reason": "installed_version_unknown"},
            {"version": "3.0.0", "reason": "installed_version_unknown"},
        ]


def test_select_fixed_candidate_without_fixed_versions() -> None:
    selection = select_fixed_candidate("PyPI", "1.0.0", None)
    assert selection["target_version"] is None
    assert selection["candidates"] == []
    assert selection["rejected_versions"] == []


# ---- 2. Patch planning ------------------------------------------------------


def _repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    return root


def test_plan_upgrade_patch_pypi_requirements_preserves_extras_markers_and_comments(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    original = (
        "# pinned dependencies\n"
        "Requests[socks]==2.31.0\n"
        "flask>=2.0\n"
        'requests==2.31.0 ; python_version >= "3.8"\n'
        "requests-oauthlib==1.3.1\n"
    )
    (repo / "requirements.txt").write_text(original, encoding="utf-8", newline="")

    plan = plan_upgrade_patch(
        repo, ecosystem="PyPI", package_name="Requests", locations=None, target_version="2.32.3"
    )

    assert plan.supported is True
    assert plan.public["reason"] is None
    assert plan.public["requires_lockfile_refresh"] is False
    assert plan.public["inspected_files"] == ["requirements.txt"]
    assert list(plan.writes) == ["requirements.txt"]
    # The on-disk file is untouched until a caller explicitly applies the writes.
    assert (repo / "requirements.txt").read_text(encoding="utf-8") == original

    updated = plan.writes["requirements.txt"]
    assert updated == (
        "# pinned dependencies\n"
        "Requests[socks]==2.32.3\n"
        "flask>=2.0\n"
        'requests==2.32.3 ; python_version >= "3.8"\n'
        "requests-oauthlib==1.3.1\n"
    )
    entry = plan.files[0]
    assert entry["path"] == "requirements.txt"
    assert [r["section"] for r in entry["replacements"]] == ["requirements.txt:2", "requirements.txt:4"]
    assert entry["replacements"][0]["before"] == "Requests[socks]==2.31.0"
    assert entry["replacements"][0]["after"] == "Requests[socks]==2.32.3"
    assert "-Requests[socks]==2.31.0" in entry["diff"]
    assert "+Requests[socks]==2.32.3" in entry["diff"]
    # Unrelated lines may only appear as context, never as changed lines.
    assert "-flask>=2.0" not in entry["diff"] and "+flask>=2.0" not in entry["diff"]
    assert "-requests-oauthlib==1.3.1" not in entry["diff"]
    assert entry["original_sha256"] != entry["updated_sha256"]


def test_plan_upgrade_patch_pypi_unpinned_or_absent_declaration_is_not_patched(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    (repo / "requirements.txt").write_text("requests>=2.31.0\nrequests~=2.31.0\n", encoding="utf-8")
    (repo / "requirements-dev.txt").write_text("pytest==8.0.0\n", encoding="utf-8")

    plan = plan_upgrade_patch(repo, ecosystem="PyPI", package_name="requests", locations=None, target_version="2.32.3")

    assert plan.supported is False
    assert plan.public["reason"] == "manifest_declaration_not_found"
    assert plan.writes == {}
    assert plan.public["inspected_files"] == ["requirements-dev.txt", "requirements.txt"]


def test_plan_upgrade_patch_locations_cannot_escape_repository(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    outside = tmp_path / "outside.txt"
    outside.write_text("requests==2.31.0\n", encoding="utf-8")
    (repo / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    (repo / "sub").mkdir()
    (repo / "sub" / "requirements-dev.txt").write_text("requests==2.31.0\n", encoding="utf-8")

    plan = plan_upgrade_patch(
        repo,
        ecosystem="PyPI",
        package_name="requests",
        locations=["../outside.txt", "/etc/passwd", "C:/Windows/win.ini", "sub/requirements-dev.txt"],
        target_version="2.32.3",
    )

    assert plan.supported is True
    assert plan.public["inspected_files"] == ["sub/requirements-dev.txt", "requirements.txt"]
    assert sorted(plan.writes) == ["requirements.txt", "sub/requirements-dev.txt"]
    assert all("outside" not in path for path in plan.writes)
    assert outside.read_text(encoding="utf-8") == "requests==2.31.0\n"


def test_plan_upgrade_patch_npm_updates_dependency_sections_and_keeps_range_prefix(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    manifest = {
        "name": "demo",
        "version": "1.0.0",
        "dependencies": {"lodash": "^4.17.20", "express": "4.17.1"},
        "devDependencies": {"lodash": "~4.17.15"},
        "peerDependencies": {"lodash": "4.17.15"},
        "optionalDependencies": {"@scope/lodash": "4.17.15"},
    }
    (repo / "package.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (repo / "package-lock.json").write_text('{"lockfileVersion": 3}\n', encoding="utf-8")

    plan = plan_upgrade_patch(repo, ecosystem="npm", package_name="lodash", locations=None, target_version="4.17.21")

    assert plan.supported is True
    assert plan.public["requires_lockfile_refresh"] is True
    assert plan.public["inspected_files"] == ["package.json"]
    updated_text = plan.writes["package.json"]
    assert updated_text.endswith("\n")
    assert '\n    "lodash": "^4.17.21"' in updated_text
    updated = json.loads(updated_text)
    assert updated["dependencies"] == {"lodash": "^4.17.21", "express": "4.17.1"}
    assert updated["devDependencies"] == {"lodash": "~4.17.21"}
    assert updated["peerDependencies"] == {"lodash": "4.17.21"}
    assert updated["optionalDependencies"] == {"@scope/lodash": "4.17.15"}
    replacements = plan.files[0]["replacements"]
    assert {r["section"] for r in replacements} == {"dependencies", "devDependencies", "peerDependencies"}
    assert '"-lodash": "^4.17.20"' not in plan.files[0]["diff"]

    # Without a lockfile the plan flags that no lockfile needs refreshing.
    (repo / "package-lock.json").unlink()
    without_lock = plan_upgrade_patch(repo, ecosystem="npm", package_name="lodash", locations=None, target_version="4.17.21")
    assert without_lock.public["requires_lockfile_refresh"] is False


def test_plan_upgrade_patch_npm_missing_declaration_and_malformed_json(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    (repo / "package.json").write_text(json.dumps({"dependencies": {"express": "^4.17.1"}}), encoding="utf-8")
    plan = plan_upgrade_patch(repo, ecosystem="npm", package_name="lodash", locations=None, target_version="4.17.21")
    assert plan.supported is False
    assert plan.public["reason"] == "manifest_declaration_not_found"
    assert plan.writes == {}

    (repo / "package.json").write_text("{not valid json", encoding="utf-8")
    malformed = plan_upgrade_patch(repo, ecosystem="npm", package_name="lodash", locations=None, target_version="4.17.21")
    assert malformed.supported is False
    assert malformed.public["reason"] == "manifest_declaration_not_found"
    assert malformed.public["inspected_files"] == ["package.json"]


def test_plan_upgrade_patch_unsupported_ecosystem_invalid_target_and_missing_source(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    (repo / "Cargo.toml").write_text('[dependencies]\nserde = "1.0.0"\n', encoding="utf-8")

    cargo = plan_upgrade_patch(
        repo, ecosystem="crates.io", package_name="serde", locations=None, target_version="1.0.200"
    )
    assert cargo.supported is False
    assert cargo.public["reason"] == "ecosystem_not_supported_for_automatic_patch"
    assert cargo.public["strategy"] == "manual_review"
    assert cargo.writes == {}

    invalid_target = plan_upgrade_patch(
        repo, ecosystem="npm", package_name="lodash", locations=None, target_version="not-semver"
    )
    assert invalid_target.supported is False
    assert invalid_target.public["reason"] == "target_version_invalid"

    missing_source = plan_upgrade_patch(
        tmp_path / "does-not-exist", ecosystem="npm", package_name="lodash", locations=None, target_version="4.17.21"
    )
    assert missing_source.supported is False
    assert missing_source.public["reason"] == "source_unavailable"


def test_apply_patch_writes_updates_isolated_copy_and_blocks_escape(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    target = repo / "requirements.txt"
    target.write_text("requests==2.31.0\n", encoding="utf-8")

    written = apply_patch_writes(repo, {"requirements.txt": "requests==2.32.0\n"})
    assert written == ["requirements.txt"]
    assert target.read_text(encoding="utf-8") == "requests==2.32.0\n"

    with pytest.raises(ValueError, match="escapes"):
        apply_patch_writes(repo, {"../escape.txt": "owned"})
    with pytest.raises(ValueError, match="does not exist"):
        apply_patch_writes(repo, {"missing.txt": "content"})
    assert not (tmp_path / "escape.txt").exists()


# ---- 3. Compatibility checks ------------------------------------------------


def test_run_pip_compatibility_skips_invalid_names_and_versions() -> None:
    for package_name, version in (
        ("bad name", "1.0.0"),
        ("-evil", "1.0.0"),
        ("requests;rm", "1.0.0"),
        ("requests", "1.0.0; rm -rf /"),
        ("requests", ""),
    ):
        result = run_pip_compatibility(sys.executable, package_name, version)
        assert result["status"] == "skipped"
        assert result["returncode"] is None
        assert result["tool"] == "pip"


def test_run_pip_compatibility_tool_missing_is_reported_as_tool_unavailable(tmp_path: Path) -> None:
    missing = tmp_path / "no-such-python.exe"
    result = run_pip_compatibility(str(missing), "requests", "2.32.3", timeout=10)
    assert result["status"] == "tool_unavailable"
    assert result["returncode"] is None
    assert result["details"]


def test_run_pip_compatibility_runs_metadata_only_command_with_sanitized_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[dict[str, object]] = []

    def fake_run(argv, *, cwd=None, timeout=120.0, env=None, **kwargs):  # noqa: ANN001, ANN003, ANN202
        calls.append({"argv": list(argv), "cwd": cwd, "timeout": timeout, "env": dict(env or {}), "kwargs": kwargs})
        return CommandResult(returncode=0, stdout="Would install requests==2.32.3\n", stderr="", duration_ms=321)

    monkeypatch.setattr(remediation, "run_command", fake_run)
    monkeypatch.setenv("DATABASE_URL", "postgresql://user:secret@db/codeshield")
    monkeypatch.setenv("JWT_SECRET", "super-secret-jwt")

    result = run_pip_compatibility(sys.executable, "requests", "2.32.3", timeout=45)

    assert result["status"] == "compatible"
    assert result["returncode"] == 0
    assert result["duration_ms"] == 321
    assert "Would install requests==2.32.3" in result["details"]
    assert len(calls) == 1
    call = calls[0]
    argv = call["argv"]
    assert argv[:4] == [sys.executable, "-m", "pip", "install"]
    assert {"--dry-run", "--no-deps", "--ignore-installed", "--no-input"} <= set(argv)
    assert "--ignore-scripts" not in argv
    assert argv[-1] == "requests==2.32.3"
    assert call["cwd"] is None
    assert call["timeout"] == 45
    assert call["kwargs"] == {}
    env = call["env"]
    assert env["PIP_NO_INPUT"] == "1"
    assert "DATABASE_URL" not in env and "JWT_SECRET" not in env
    assert "<workspace>" not in result["command"]


def test_run_pip_compatibility_maps_nonzero_exit_to_incompatible(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        return CommandResult(returncode=1, stdout="", stderr="ERROR: No matching distribution found for requests==9.9.9", duration_ms=12)

    monkeypatch.setattr(remediation, "run_command", fake_run)
    result = run_pip_compatibility(sys.executable, "requests", "9.9.9")
    assert result["status"] == "incompatible"
    assert result["returncode"] == 1
    assert "No matching distribution" in result["details"]
    assert len(result["details"]) <= 400


def test_run_pip_compatibility_maps_command_error_to_tool_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        raise CommandError("COMMAND_TIMEOUT", "Command exceeded the 1s execution deadline.")

    monkeypatch.setattr(remediation, "run_command", fake_run)
    result = run_pip_compatibility(sys.executable, "requests", "2.32.3", timeout=1)
    assert result["status"] == "tool_unavailable"
    assert result["returncode"] is None
    assert "deadline" in result["details"]


def test_run_npm_compatibility_uses_isolated_workspace_cache_and_no_scripts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "workspace" / "repo"
    source.mkdir(parents=True)
    calls: list[dict[str, object]] = []

    def fake_run(argv, *, cwd=None, timeout=120.0, env=None, **kwargs):  # noqa: ANN001, ANN003, ANN202
        calls.append({"argv": list(argv), "cwd": cwd, "timeout": timeout, "env": dict(env or {})})
        return CommandResult(returncode=0, stdout="", stderr="", duration_ms=1500)

    monkeypatch.setattr(remediation, "run_command", fake_run)
    monkeypatch.setenv("DATABASE_URL", "postgresql://user:secret@db/codeshield")
    monkeypatch.setenv("LLM_API_KEY", "sk-test-secret")

    result = run_npm_compatibility("npm.cmd", source, timeout=60)

    assert result["status"] == "compatible"
    assert result["returncode"] == 0
    assert result["duration_ms"] == 1500
    assert result["details"] == "npm regenerated the lockfile with lifecycle scripts disabled."
    assert len(calls) == 1
    call = calls[0]
    argv = call["argv"]
    assert argv[0] == "npm.cmd" and argv[1] == "install"
    assert {"--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"} <= set(argv)
    assert call["cwd"] == source.resolve()
    assert call["timeout"] == 60
    cache_dir = source.parent / ".npm-cache"
    assert cache_dir.is_dir()
    env = call["env"]
    assert env["NPM_CONFIG_IGNORE_SCRIPTS"] == "true"
    assert env["NPM_CONFIG_CACHE"] == str(cache_dir)
    assert env["NPM_CONFIG_AUDIT"] == "false" and env["NPM_CONFIG_FUND"] == "false"
    assert "DATABASE_URL" not in env and "LLM_API_KEY" not in env
    assert str(source) not in result["command"]


def test_run_npm_compatibility_failure_and_unavailable_modes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source = tmp_path / "repo"
    source.mkdir()

    monkeypatch.setattr(
        remediation,
        "run_command",
        lambda *a, **k: CommandResult(returncode=1, stdout="", stderr="npm ERR! ERESOLVE unable to resolve dependency tree", duration_ms=40),
    )
    failed = run_npm_compatibility("npm.cmd", source)
    assert failed["status"] == "incompatible"
    assert failed["returncode"] == 1
    assert "ERESOLVE" in failed["details"]

    def raise_missing(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        raise CommandError("COMMAND_UNAVAILABLE", "Could not start executable: No such file or directory")

    monkeypatch.setattr(remediation, "run_command", raise_missing)
    missing = run_npm_compatibility("npm.cmd", source)
    assert missing["status"] == "tool_unavailable"
    assert missing["returncode"] is None
    assert "No such file" in missing["details"]


def test_environment_helpers() -> None:
    assert default_python_executable() == sys.executable
    probed = probe_npm()
    assert probed is None or isinstance(probed, str)

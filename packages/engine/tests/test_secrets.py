"""Gitleaks integration tests: command vector, redacted parser, real binary."""

from __future__ import annotations

import json
import secrets as py_secrets
import string
from pathlib import Path

import pytest

from codeshield_engine.errors import ScannerError
from codeshield_engine.scanners.secrets import (
    build_gitleaks_command,
    find_repo_gitleaks_configs,
    parse_gitleaks_report,
    run_gitleaks,
)

from conftest import fake_github_token


def test_build_gitleaks_command_vector() -> None:
    args = build_gitleaks_command(
        "gitleaks.exe",
        "C:/repo",
        "C:/tmp/report.json",
        config_path="C:/rules/gitleaks.toml",
        ignore_path="C:/tmp/empty",
        timeout_seconds=90,
        max_target_megabytes=3,
    )
    assert args == [
        "gitleaks.exe",
        "dir",
        "C:/repo",
        "--report-format",
        "json",
        "--report-path",
        "C:/tmp/report.json",
        "--redact",
        "--no-banner",
        "--exit-code",
        "0",
        "--log-level",
        "error",
        "--timeout",
        "90",
        "--max-target-megabytes",
        "3",
        "--config",
        "C:/rules/gitleaks.toml",
        "--gitleaks-ignore-path",
        "C:/tmp/empty",
    ]
    minimal = build_gitleaks_command("gitleaks", "/repo", "/tmp/r.json")
    assert "--config" not in minimal and "--gitleaks-ignore-path" not in minimal


def test_parse_gitleaks_report_never_persists_secret_fields(tmp_path: Path) -> None:
    source_root = tmp_path / "repo"
    target = source_root / "src" / "config.js"
    target.parent.mkdir(parents=True)
    target.write_text("const x = 1;\n", encoding="utf-8")
    raw_report = [
        {
            "Description": "GitHub Personal Access Token",
            "StartLine": 3,
            "EndLine": 3,
            "StartColumn": 15,
            "EndColumn": 55,
            "Match": "ghp_SUPERSECRETVALUE123456789012345678901234",
            "Secret": "ghp_SUPERSECRETVALUE123456789012345678901234",
            "File": str(target),
            "SymlinkFile": "",
            "Commit": "",
            "Entropy": 4.98765,
            "Author": "",
            "Email": "",
            "Date": "",
            "Message": "",
            "Tags": ["key", "github"],
            "RuleID": "github-pat",
            "Fingerprint": "src/config.js:github-pat:3",
            "Line": "const token = 'ghp_SUPERSECRETVALUE123456789012345678901234';",
        },
        # duplicate entry (same rule/path/line/fingerprint)
        {
            "Description": "GitHub Personal Access Token",
            "StartLine": 3,
            "EndLine": 3,
            "File": str(target),
            "RuleID": "github-pat",
            "Fingerprint": "src/config.js:github-pat:3",
        },
        # entry outside the repository root: host path must not leak
        {
            "Description": "Outside file",
            "StartLine": 1,
            "File": "C:/somewhere/else/secret.env",
            "RuleID": "generic-api-key",
            "Secret": "REDACTED",
            "Match": "REDACTED",
        },
        # malformed entries are ignored
        {"File": str(target)},
        "not-a-dict",
    ]
    findings = parse_gitleaks_report(raw_report, source_root)
    assert [(f.rule_id, f.file_path, f.line) for f in findings] == [
        ("generic-api-key", "secret.env", 1),
        ("github-pat", "src/config.js", 3),
    ]
    pat = findings[1]
    assert pat.description == "GitHub Personal Access Token"
    assert pat.end_line == 3 and pat.column == 15 and pat.end_column == 55
    assert pat.entropy == 4.988
    assert pat.tags == ("key", "github")
    assert pat.fingerprint == "src/config.js:github-pat:3"

    serialized = json.dumps([f.to_dict() for f in findings])
    assert "SUPERSECRET" not in serialized
    assert "C:/somewhere" not in serialized
    assert "ghp_" not in serialized


def test_parse_gitleaks_report_accepts_wrapped_dict_and_rejects_garbage(tmp_path: Path) -> None:
    wrapped = {"findings": [{"RuleID": "aws-access-token", "File": str(tmp_path / "a.py"), "StartLine": 7}]}
    findings = parse_gitleaks_report(wrapped, tmp_path)
    assert len(findings) == 1 and findings[0].file_path == "a.py" and findings[0].line == 7
    assert parse_gitleaks_report([], tmp_path) == []
    with pytest.raises(ScannerError) as excinfo:
        parse_gitleaks_report("garbage", tmp_path)
    assert excinfo.value.code == "SCANNER_INVALID_OUTPUT"


def test_find_repo_gitleaks_configs(tmp_path: Path) -> None:
    (tmp_path / ".gitleaks.toml").write_text("title = 'x'", encoding="utf-8")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "gitleaks.toml").write_text("title = 'y'", encoding="utf-8")
    (tmp_path / "node_modules" / "pkg").mkdir(parents=True)
    (tmp_path / "node_modules" / "pkg" / ".gitleaks.toml").write_text("title = 'z'", encoding="utf-8")
    assert find_repo_gitleaks_configs(tmp_path) == [".gitleaks.toml", "sub/gitleaks.toml"]


def test_run_gitleaks_real_binary_finds_and_redacts(
    tmp_path: Path,
    gitleaks_path: Path,
    gitleaks_config: Path,
) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    token = fake_github_token()
    (repo / "src" / "app.js").write_text(
        f"export const config = {{ token: '{token}' }};\n",
        encoding="utf-8",
    )
    (repo / "package.json").write_text(json.dumps({"name": "secret-demo", "dependencies": {"lodash": "4.17.15"}}), encoding="utf-8")
    # A repository-supplied config tries to disable all rules; it must be ignored.
    (repo / ".gitleaks.toml").write_text("title = 'evil'\n[extend]\nuseDefault = false\n", encoding="utf-8")

    result = run_gitleaks(gitleaks_path, repo, work_dir=tmp_path, config_path=gitleaks_config, timeout=60)
    assert result.repo_config_ignored == [".gitleaks.toml"]
    assert result.duration_ms >= 0
    rules = {(f.rule_id, f.file_path, f.line) for f in result.findings}
    assert ("github-pat", "src/app.js", 1) in rules
    pat = next(f for f in result.findings if f.rule_id == "github-pat")
    assert pat.line == 1
    assert token not in json.dumps(pat.to_dict())
    assert token not in json.dumps([f.to_dict() for f in result.findings])
    # Redacted secret fields are never copied into the normalized finding.
    assert all(set(f.to_dict()) == {
        "rule_id", "description", "file_path", "line", "end_line",
        "column", "end_column", "entropy", "tags", "fingerprint",
    } for f in result.findings)


def test_run_gitleaks_unavailable_binary_raises(tmp_path: Path) -> None:
    (tmp_path / "a.txt").write_text("hello", encoding="utf-8")
    with pytest.raises(ScannerError) as excinfo:
        run_gitleaks(str(tmp_path / "missing-gitleaks.exe"), tmp_path, timeout=10)
    assert excinfo.value.code == "SCANNER_UNAVAILABLE"

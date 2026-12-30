"""Secret scanning through the Gitleaks CLI.

Security properties enforced here:

* Gitleaks runs with ``--redact`` so neither stdout nor the JSON report contain
  raw secret values; the parser never reads the ``Secret`` or ``Match`` fields.
* The repository's own ``.gitleaks.toml`` is ignored because CodeShield passes
  an explicit, pinned ruleset via ``--config``.
* Only the rule id, description, relative file path, line/column numbers,
  entropy and fingerprint are kept. Raw secrets are never stored or returned.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Mapping, Sequence

from ..errors import ScannerError
from ..sandbox import run_command

GITLEAKS_REDACTED = "REDACTED"
DEFAULT_MAX_TARGET_MEGABYTES = 5


@dataclass(frozen=True)
class SecretFinding:
    rule_id: str
    description: str
    file_path: str
    line: int
    end_line: int
    column: int | None
    end_column: int | None
    entropy: float | None
    tags: tuple[str, ...]
    fingerprint: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "description": self.description,
            "file_path": self.file_path,
            "line": self.line,
            "end_line": self.end_line,
            "column": self.column,
            "end_column": self.end_column,
            "entropy": self.entropy,
            "tags": list(self.tags),
            "fingerprint": self.fingerprint,
        }


@dataclass
class SecretsResult:
    findings: list[SecretFinding] = field(default_factory=list)
    duration_ms: int = 0
    repo_config_ignored: list[str] = field(default_factory=list)


def build_gitleaks_command(
    binary: str,
    source_dir: str,
    report_path: str,
    *,
    config_path: str | None = None,
    ignore_path: str | None = None,
    timeout_seconds: int = 180,
    max_target_megabytes: int = DEFAULT_MAX_TARGET_MEGABYTES,
    exit_code: int = 0,
) -> list[str]:
    """Exact argument vector for Gitleaks v8 ``dir`` mode."""
    args = [
        binary,
        "dir",
        source_dir,
        "--report-format",
        "json",
        "--report-path",
        report_path,
        "--redact",
        "--no-banner",
        "--exit-code",
        str(exit_code),
        "--log-level",
        "error",
        "--timeout",
        str(timeout_seconds),
        "--max-target-megabytes",
        str(max_target_megabytes),
    ]
    if config_path:
        args.extend(["--config", config_path])
    if ignore_path:
        args.extend(["--gitleaks-ignore-path", ignore_path])
    return args


def _relative_path(raw_path: str, source_root: Path) -> str | None:
    """Convert scanner paths to safe repository-relative POSIX paths.

    Gitleaks may emit Windows paths even when its JSON report is parsed on a
    Linux worker (and vice versa in tests). pathlib.Path follows the host
    platform, so on POSIX a value such as C:/outside/secret.env looks relative
    and can accidentally retain the full host path. Detect Windows path syntax
    explicitly before applying host-native path resolution.
    """
    raw = str(raw_path or "").strip()
    if not raw:
        return None

    windows_path = PureWindowsPath(raw)
    is_windows_path = bool(windows_path.drive) or ("\\" in raw and bool(windows_path.root))
    if is_windows_path:
        root_windows = PureWindowsPath(str(source_root.resolve()))
        if windows_path.is_absolute():
            try:
                # A rooted Windows path without a drive inherits the source
                # root's drive on Windows; it is not safe as a relative path.
                if not windows_path.drive and root_windows.drive:
                    windows_path = PureWindowsPath(root_windows.drive + str(windows_path))
                relative = windows_path.relative_to(root_windows)
                if any(part == ".." for part in relative.parts):
                    return windows_path.name or None
                return PurePosixPath(*relative.parts).as_posix() or windows_path.name or None
            except (ValueError, OSError):
                # Outside the scanned repository: retain only the basename.
                return windows_path.name or None
        # Windows-style relative path: normalize separators before resolving.
        candidate = source_root / Path(windows_path.as_posix())
    else:
        candidate = Path(raw)

    try:
        if not candidate.is_absolute():
            candidate = source_root / candidate
        resolved = candidate.resolve()
        root = source_root.resolve()
        relative = resolved.relative_to(root)
        return relative.as_posix()
    except (ValueError, OSError):
        # Never leak host absolute paths into persisted findings.
        name = PureWindowsPath(raw).name or Path(raw).name
        return name or None


def parse_gitleaks_report(payload: Any, source_root: Path) -> list[SecretFinding]:
    """Normalize Gitleaks JSON, discarding any secret-like fields."""
    if isinstance(payload, dict):
        payload = payload.get("findings", payload.get("Findings", []))
    if not isinstance(payload, list):
        raise ScannerError("SCANNER_INVALID_OUTPUT", "Gitleaks report has an unexpected shape.")

    findings: list[SecretFinding] = []
    seen: set[tuple[str, str, int, str]] = set()
    for raw in payload:
        if not isinstance(raw, dict):
            continue
        # Deliberately never read Secret / Match / Line values.
        rule_id = raw.get("RuleID") or raw.get("rule_id") or raw.get("ruleId")
        if not isinstance(rule_id, str) or not rule_id.strip():
            continue
        rel_path = _relative_path(str(raw.get("File") or raw.get("file") or ""), source_root)
        if not rel_path:
            continue
        try:
            start_line = int(raw.get("StartLine") or raw.get("start_line") or 0)
        except (TypeError, ValueError):
            start_line = 0
        try:
            end_line = int(raw.get("EndLine") or raw.get("end_line") or start_line)
        except (TypeError, ValueError):
            end_line = start_line

        def optional_int(value: Any) -> int | None:
            try:
                return int(value) if value is not None else None
            except (TypeError, ValueError):
                return None

        entropy: float | None
        try:
            entropy = float(raw["Entropy"]) if raw.get("Entropy") is not None else None
        except (TypeError, ValueError):
            entropy = None
        tags_raw = raw.get("Tags") or []
        tags = tuple(str(tag) for tag in tags_raw if isinstance(tag, (str, int, float))) if isinstance(tags_raw, list) else ()
        fingerprint = raw.get("Fingerprint") if isinstance(raw.get("Fingerprint"), str) else None

        key = (rule_id.strip(), rel_path, start_line, fingerprint or "")
        if key in seen:
            continue
        seen.add(key)
        findings.append(
            SecretFinding(
                rule_id=rule_id.strip()[:80],
                description=str(raw.get("Description") or "").strip()[:300],
                file_path=rel_path,
                line=max(start_line, 1),
                end_line=max(end_line, start_line, 1),
                column=optional_int(raw.get("StartColumn") or raw.get("start_column")),
                end_column=optional_int(raw.get("EndColumn") or raw.get("end_column")),
                entropy=round(entropy, 3) if entropy is not None else None,
                tags=tags,
                fingerprint=fingerprint[:200] if fingerprint else None,
            )
        )
    findings.sort(key=lambda f: (f.file_path, f.line, f.rule_id))
    return findings


def find_repo_gitleaks_configs(source_root: Path, max_depth: int = 3) -> list[str]:
    """List untrusted Gitleaks config files shipped inside the repository."""
    found: list[str] = []
    for dirpath, dirnames, filenames in os.walk(source_root):
        current = Path(dirpath)
        try:
            depth = len(current.relative_to(source_root).parts)
        except ValueError:
            depth = 0
        if depth >= max_depth:
            dirnames[:] = []
            continue
        dirnames[:] = [d for d in dirnames if d not in ("node_modules", ".git", ".venv", "venv")]
        for name in filenames:
            if name.lower() in (".gitleaks.toml", "gitleaks.toml"):
                try:
                    found.append((current / name).relative_to(source_root).as_posix())
                except ValueError:
                    pass
    return sorted(found)


def run_gitleaks(
    binary: str,
    source_dir: str | os.PathLike[str],
    *,
    work_dir: str | os.PathLike[str] | None = None,
    config_path: str | None = None,
    timeout: float = 180.0,
) -> SecretsResult:
    """Run Gitleaks against a repository snapshot and normalize the report."""
    root = Path(source_dir)
    result = SecretsResult()
    result.repo_config_ignored = find_repo_gitleaks_configs(root)

    with tempfile.TemporaryDirectory(prefix="codeshield-gitleaks-", dir=str(work_dir) if work_dir else None) as tmp:
        tmp_path = Path(tmp)
        report_path = str(tmp_path / "gitleaks-report.json")
        empty_ignore_dir = str(tmp_path / "empty")
        os.makedirs(empty_ignore_dir, exist_ok=True)
        effective_config = str(Path(config_path).resolve()) if config_path and Path(config_path).is_file() else None
        args = build_gitleaks_command(
            binary,
            str(root),
            report_path,
            config_path=effective_config,
            ignore_path=empty_ignore_dir,
            timeout_seconds=max(1, int(timeout)),
        )
        started = time.monotonic()
        try:
            cmd = run_command(
                args,
                cwd=tmp_path,
                timeout=timeout,
                error_cls=ScannerError,
                error_prefix="SCANNER",
            )
        except ScannerError as exc:
            if exc.code.endswith("_TIMEOUT"):
                raise ScannerError("SCANNER_TIMEOUT", "Gitleaks exceeded its execution deadline.") from exc
            if exc.code.endswith("_UNAVAILABLE"):
                raise ScannerError("SCANNER_UNAVAILABLE", "Gitleaks could not be executed on this host.") from exc
            raise
        result.duration_ms = int((time.monotonic() - started) * 1000)
        if cmd.returncode != 0:
            detail = (cmd.stderr or cmd.stdout or "").strip().splitlines()
            raw_hint = detail[-1] if detail else f"exit code {cmd.returncode}"
            hint = re.sub(r"\x1b\[[0-9;]*m", "", raw_hint)[:200]
            raise ScannerError("SCANNER_FAILED", f"Gitleaks exited with code {cmd.returncode}: {hint}")
        if not os.path.exists(report_path):
            raise ScannerError("SCANNER_INVALID_OUTPUT", "Gitleaks did not produce a JSON report.")
        try:
            with open(report_path, "r", encoding="utf-8") as handle:
                payload = json.load(handle)
        except (OSError, ValueError) as exc:
            raise ScannerError("SCANNER_INVALID_OUTPUT", "Gitleaks produced unreadable JSON output.") from exc
        result.findings = parse_gitleaks_report(payload, root)
    return result

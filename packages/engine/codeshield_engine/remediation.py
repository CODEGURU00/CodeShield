"""Deterministic remediation planning helpers (pure, no DB/network except explicit checks).

The remediation flow is split into clearly separated steps:

1. **Candidate selection** – pick the lowest advisory-listed fixed version that
   is strictly newer than the installed version.
2. **Isolated patch planning** – produce a textual upgrade patch for supported
   manifest files inside a copy of the repository. The original archive is
   never modified.
3. **Compatibility check** – an explicit, optional metadata-only command
   (``pip install --dry-run --no-deps`` or ``npm install --package-lock-only
   --ignore-scripts``). This step is recorded separately from security.
4. **Security re-scan** – performed by the worker with the full scan pipeline.

No function in this module executes repository code or build scripts.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
import shutil
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .errors import CommandError
from .sandbox import run_command, sanitized_env
from .scanners.normalize import (
    ECOSYSTEM_NPM,
    ECOSYSTEM_PYPI,
    compare_versions,
    is_fixed_candidate,
    lookup_key,
    normalize_version,
    sorted_versions,
)

SUPPORTED_PATCH_ECOSYSTEMS = (ECOSYSTEM_PYPI, ECOSYSTEM_NPM)
MAX_PATCH_FILES = 12
MAX_PATCH_FILE_BYTES = 2 * 1024 * 1024
MAX_DIFF_CHARS = 20_000
_SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache"}
_REQ_LINE = re.compile(
    r"^(?P<lead>\s*)(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?P<extras>\[[^\]]*\])?(?P<pre>\s*)==(?P<post>\s*)"
    r"(?P<version>[A-Za-z0-9][A-Za-z0-9.!+_-]*)(?P<tail>\s*(?:;.*)?)$"
)
_SAFE_DIST_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
NPM_DEP_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")


# ---- 1. Candidate selection -------------------------------------------------


def select_fixed_candidate(ecosystem: str, installed_version: str | None, fixed_versions: list[str] | None) -> dict[str, Any]:
    """Select the lowest verified fixed version strictly newer than installed."""
    installed = normalize_version(ecosystem, installed_version) if installed_version else None
    rejected: list[dict[str, str]] = []
    valid: list[str] = []
    for raw in fixed_versions or []:
        text = str(raw).strip()
        if not text:
            continue
        normalized = normalize_version(ecosystem, text)
        if normalized is None:
            rejected.append({"version": text[:100], "reason": "invalid_version"})
            continue
        if installed is None:
            rejected.append({"version": normalized, "reason": "installed_version_unknown"})
            continue
        if not is_fixed_candidate(ecosystem, installed, normalized):
            try:
                cmp = compare_versions(ecosystem, normalized, installed)
            except ValueError:
                cmp = 0
            rejected.append(
                {
                    "version": normalized,
                    "reason": "same_or_older_than_installed" if cmp <= 0 else "not_a_valid_candidate",
                }
            )
            continue
        valid.append(normalized)
    candidates = sorted_versions(ecosystem, valid)
    target = candidates[0] if candidates else None
    return {
        "installed_version": installed,
        "target_version": target,
        "candidates": candidates,
        "rejected_versions": rejected[:20],
        "rule": "lowest advisory-listed fixed version strictly newer than the installed version",
    }


# ---- 2. Patch planning ------------------------------------------------------


@dataclass(frozen=True)
class PatchPlan:
    public: dict[str, Any]
    writes: dict[str, str]  # relative POSIX path -> updated file content

    @property
    def supported(self) -> bool:
        return bool(self.public.get("supported"))

    @property
    def files(self) -> list[dict[str, Any]]:
        return list(self.public.get("files") or [])


def _is_inside(root: Path, candidate: Path) -> bool:
    try:
        candidate.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def _normalize_rel_location(location: str) -> str | None:
    text = (location or "").replace("\\", "/").strip()
    if not text or "\x00" in text or text.startswith("/") or ".." in text.split("/"):
        return None
    if len(text) >= 2 and text[1] == ":" and text[0].isalpha():
        return None
    while text.startswith("./"):
        text = text[2:]
    parts = [part for part in text.split("/") if part not in ("", ".")]
    return "/".join(parts) if parts else None


def _discover_manifest_files(source_root: Path, ecosystem: str) -> list[str]:
    found: list[str] = []
    for dirpath, dirnames, filenames in os.walk(source_root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        rel_dir = Path(dirpath).relative_to(source_root)
        depth = 0 if str(rel_dir) == "." else len(rel_dir.parts)
        if depth > 2:
            dirnames[:] = []
            continue
        for filename in sorted(filenames):
            lower = filename.lower()
            if ecosystem == ECOSYSTEM_PYPI and re.fullmatch(r"requirements[^/]*\.txt", lower):
                rel = f"{rel_dir.as_posix()}/{filename}" if depth else filename
                found.append(rel)
            elif ecosystem == ECOSYSTEM_NPM and lower == "package.json":
                rel = f"{rel_dir.as_posix()}/{filename}" if depth else filename
                found.append(rel)
    return found


def _candidate_locations(source_root: Path, ecosystem: str, locations: list[str] | None) -> list[str]:
    ordered: list[str] = []
    for raw in locations or []:
        rel = _normalize_rel_location(raw)
        if rel and rel not in ordered:
            ordered.append(rel)
    for rel in _discover_manifest_files(source_root, ecosystem):
        if rel not in ordered:
            ordered.append(rel)
    return ordered[: MAX_PATCH_FILES * 2]


def _make_diff(path: str, original: str, updated: str) -> str:
    diff = "\n".join(
        difflib.unified_diff(
            original.splitlines(),
            updated.splitlines(),
            fromfile=f"a/{path}",
            tofile=f"b/{path}",
            lineterm="",
            n=2,
        )
    )
    if len(diff) > MAX_DIFF_CHARS:
        diff = diff[: MAX_DIFF_CHARS - 20] + "\n... (diff truncated)"
    return diff


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _patch_requirements_text(text: str, package_key: str, target_version: str) -> tuple[str, list[dict[str, str]]]:
    replacements: list[dict[str, str]] = []
    out_lines: list[str] = []
    for lineno, line in enumerate(text.splitlines(keepends=True), start=1):
        body = line.rstrip("\r\n")
        ending = line[len(body):]
        match = _REQ_LINE.match(body)
        if match and lookup_key(ECOSYSTEM_PYPI, match.group("name")) == package_key:
            before = match.group("version")
            if before != target_version:
                new_body = (
                    f"{match.group('lead')}{match.group('name')}{match.group('extras') or ''}"
                    f"{match.group('pre')}=={match.group('post')}{target_version}{match.group('tail')}"
                )
                replacements.append({"section": f"requirements.txt:{lineno}", "before": body.strip(), "after": new_body.strip()})
                body = new_body
        out_lines.append(body + ending)
    return "".join(out_lines), replacements


def _patch_package_json_text(text: str, package_key: str, target_version: str) -> tuple[str, list[dict[str, str]]]:
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return text, []
    if not isinstance(data, dict):
        return text, []
    replacements: list[dict[str, str]] = []
    for section in NPM_DEP_SECTIONS:
        block = data.get(section)
        if not isinstance(block, dict):
            continue
        for key in list(block.keys()):
            if lookup_key(ECOSYSTEM_NPM, key) != package_key:
                continue
            before_value = block[key]
            if not isinstance(before_value, str):
                continue
            prefix = before_value[0] if before_value[:1] in {"^", "~"} else ""
            after_value = f"{prefix}{target_version}"
            if after_value != before_value:
                replacements.append({"section": section, "before": f'"{key}": "{before_value}"', "after": f'"{key}": "{after_value}"'})
                block[key] = after_value
    if not replacements:
        return text, []
    newline = "\r\n" if "\r\n" in text else "\n"
    trailing = newline if text.endswith(("\n", "\r\n")) else ""
    updated = json.dumps(data, indent=2, ensure_ascii=False) + trailing
    if newline == "\r\n":
        updated = updated.replace("\n", "\r\n")
    return updated, replacements


def plan_upgrade_patch(
    source_dir: str | os.PathLike[str],
    *,
    ecosystem: str | None,
    package_name: str | None,
    locations: list[str] | None,
    target_version: str | None,
) -> PatchPlan:
    """Plan a textual manifest upgrade patch inside an already extracted repository."""
    base: dict[str, Any] = {
        "supported": False,
        "reason": None,
        "strategy": "upgrade_package",
        "ecosystem": ecosystem,
        "package_name": package_name,
        "target_version": target_version,
        "files": [],
        "limits": {"max_files": MAX_PATCH_FILES, "max_file_bytes": MAX_PATCH_FILE_BYTES},
    }
    if ecosystem not in SUPPORTED_PATCH_ECOSYSTEMS:
        base["reason"] = "ecosystem_not_supported_for_automatic_patch"
        base["strategy"] = "manual_review"
        return PatchPlan(base, {})
    if not package_name or not target_version or normalize_version(ecosystem, target_version) is None:
        base["reason"] = "target_version_invalid"
        return PatchPlan(base, {})
    canonical_target = normalize_version(ecosystem, target_version)
    assert canonical_target is not None
    source_root = Path(source_dir).resolve()
    if not source_root.is_dir():
        base["reason"] = "source_unavailable"
        return PatchPlan(base, {})
    package_key = lookup_key(ecosystem, package_name)

    files: list[dict[str, Any]] = []
    writes: dict[str, str] = {}
    inspected: list[str] = []
    for rel in _candidate_locations(source_root, ecosystem, locations):
        path = source_root / rel
        if not _is_inside(source_root, path) or not path.is_file():
            continue
        if len(writes) >= MAX_PATCH_FILES:
            break
        try:
            if path.stat().st_size > MAX_PATCH_FILE_BYTES:
                continue
            original = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lower = path.name.lower()
        if ecosystem == ECOSYSTEM_PYPI and re.fullmatch(r"requirements[^/]*\.txt", lower):
            updated, replacements = _patch_requirements_text(original, package_key, canonical_target)
        elif ecosystem == ECOSYSTEM_NPM and lower == "package.json":
            updated, replacements = _patch_package_json_text(original, package_key, canonical_target)
        else:
            continue
        inspected.append(rel)
        if not replacements:
            continue
        writes[rel] = updated
        files.append(
            {
                "path": rel,
                "replacements": replacements,
                "diff": _make_diff(rel, original, updated),
                "original_sha256": _sha256_text(original),
                "updated_sha256": _sha256_text(updated),
            }
        )

    base["inspected_files"] = inspected[:MAX_PATCH_FILES * 2]
    if not files:
        base["reason"] = "manifest_declaration_not_found"
        return PatchPlan(base, {})
    base["supported"] = True
    base["files"] = files
    base["requires_lockfile_refresh"] = ecosystem == ECOSYSTEM_NPM and any(
        (source_root / Path(rel).parent / "package-lock.json").is_file() for rel in writes
    )
    return PatchPlan(base, writes)


def apply_patch_writes(source_dir: str | os.PathLike[str], writes: dict[str, str]) -> list[str]:
    """Write planned files into the isolated workspace; returns written relative paths."""
    source_root = Path(source_dir).resolve()
    written: list[str] = []
    for rel, content in writes.items():
        target = (source_root / rel).resolve()
        if source_root not in target.parents:
            raise ValueError("Patch path escapes the workspace.")
        if not target.is_file():
            raise ValueError("Patch target does not exist.")
        target.write_text(content, encoding="utf-8", newline="")
        written.append(rel)
    return written


# ---- 3. Compatibility checks (metadata only, never repo scripts) -----------


def _tail(text: str, limit: int = 400) -> str:
    collapsed = " ".join((text or "").split())
    return collapsed[-limit:] if len(collapsed) > limit else collapsed


def probe_npm() -> str | None:
    for candidate in ("npm.cmd", "npm"):
        found = shutil.which(candidate)
        if found:
            return found
    return None


def _compat_base(tool: str, command: list[str], timeout: float) -> dict[str, Any]:
    return {
        "tool": tool,
        "command": " ".join(command[:6]),
        "timeout_seconds": timeout,
        "status": "not_run",
        "returncode": None,
        "duration_ms": None,
        "details": "",
    }


def _sanitize_command_for_output(command: list[str], cwd: Path) -> list[str]:
    sanitized = []
    cwd_text = str(cwd)
    for part in command:
        sanitized.append(part.replace(cwd_text, "<workspace>"))
    return sanitized


def run_pip_compatibility(
    python_executable: str,
    package_name: str,
    target_version: str,
    *,
    timeout: float = 120.0,
) -> dict[str, Any]:
    """Check that a PyPI target version can be resolved (metadata only, no install)."""
    command = [python_executable, "-m", "pip", "install", "--dry-run", "--ignore-installed", "--no-deps", "--disable-pip-version-check", "--no-input"]
    base = _compat_base("pip", command, timeout)
    if not package_name or not _SAFE_DIST_NAME.fullmatch(package_name) or package_name.startswith("-"):
        base.update(status="skipped", details="Package name is not a valid PyPI distribution name.")
        return base
    if not target_version or not _SAFE_DIST_NAME.fullmatch(target_version):
        base.update(status="skipped", details="Target version contains unsupported characters.")
        return base
    argv = [*command, f"{package_name}=={target_version}"]
    started = time.monotonic()
    try:
        result = run_command(
            argv,
            cwd=None,
            timeout=timeout,
            env=sanitized_env({"PIP_DISABLE_PIP_VERSION_CHECK": "1", "PIP_NO_INPUT": "1"}),
        )
    except CommandError as exc:
        base.update(
            status="tool_unavailable",
            duration_ms=int((time.monotonic() - started) * 1000),
            details=exc.message[:300],
        )
        return base
    base["duration_ms"] = result.duration_ms
    base["returncode"] = result.returncode
    if result.returncode == 0:
        base["status"] = "compatible"
        base["details"] = _tail(result.stdout) or "pip resolved the target version in dry-run mode."
    else:
        base["status"] = "incompatible"
        base["details"] = _tail(result.stderr or result.stdout) or "pip could not resolve the target version."
    return base


def run_npm_compatibility(npm_executable: str, source_dir: str | os.PathLike[str], *, timeout: float = 180.0) -> dict[str, Any]:
    """Regenerate package-lock.json in the isolated workspace with lifecycle scripts disabled."""
    cwd = Path(source_dir).resolve()
    cache_dir = cwd.parent / ".npm-cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    command = [
        npm_executable,
        "install",
        "--package-lock-only",
        "--ignore-scripts",
        "--no-audit",
        "--no-fund",
        "--loglevel=error",
    ]
    base = _compat_base("npm", _sanitize_command_for_output(command, cwd), timeout)
    base["details"] = ""
    env = sanitized_env(
        {
            "NPM_CONFIG_CACHE": str(cache_dir),
            "NPM_CONFIG_UPDATE_NOTIFIER": "false",
            "NPM_CONFIG_FUND": "false",
            "NPM_CONFIG_AUDIT": "false",
            "NPM_CONFIG_IGNORE_SCRIPTS": "true",
        }
    )
    started = time.monotonic()
    try:
        result = run_command(command, cwd=cwd, timeout=timeout, env=env)
    except CommandError as exc:
        base.update(
            status="tool_unavailable",
            duration_ms=int((time.monotonic() - started) * 1000),
            details=exc.message[:300],
        )
        return base
    base["duration_ms"] = result.duration_ms
    base["returncode"] = result.returncode
    base["details"] = _tail(result.stderr or result.stdout)
    if result.returncode == 0:
        base["status"] = "compatible"
        if not base["details"]:
            base["details"] = "npm regenerated the lockfile with lifecycle scripts disabled."
    else:
        base["status"] = "incompatible"
        base["details"] = base["details"] or "npm could not resolve the upgraded dependency tree."
    return base


def default_python_executable() -> str:
    return sys.executable

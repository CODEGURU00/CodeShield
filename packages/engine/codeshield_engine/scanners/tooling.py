"""Binary discovery and health probing for external scanner CLIs."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from ..errors import ScannerError
from ..sandbox import first_line, run_command


@dataclass(frozen=True)
class BinaryProbe:
    available: bool
    path: str
    version: str | None = None
    reason: str | None = None


def probe_binary(path: str | None, version_args: tuple[str, ...], *, timeout: float = 10.0) -> BinaryProbe:
    """Check whether a scanner binary exists and can actually be executed.

    On Windows hosts with Application Control policies, unsigned binaries may
    be blocked by the OS. That surfaces here as ``available=False`` with an
    explicit reason instead of an unhandled exception.
    """
    if not path:
        return BinaryProbe(available=False, path="", reason="binary path is not configured")
    binary = Path(path)
    if not binary.exists():
        return BinaryProbe(available=False, path=str(binary), reason="binary not found")
    try:
        result = run_command(
            [str(binary), *version_args],
            timeout=timeout,
            error_cls=ScannerError,
            error_prefix="SCANNER",
        )
    except ScannerError as exc:
        reason = "version check timed out" if exc.code.endswith("_TIMEOUT") else exc.message
        return BinaryProbe(available=False, path=str(binary), reason=reason[:240])
    output = (result.stdout or "") + ("\n" + result.stderr if result.stderr else "")
    version = first_line(output, limit=120) or None
    if result.returncode != 0:
        detail = first_line(result.stderr or result.stdout, limit=120)
        return BinaryProbe(
            available=False,
            path=str(binary),
            reason=f"version check exited with code {result.returncode}: {detail}".strip(),
        )
    return BinaryProbe(available=True, path=str(binary), version=version)

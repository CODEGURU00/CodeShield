"""Error taxonomy for the CodeShield engine.

Every failure that can surface in a scan log or API error carries a stable
machine-readable ``code`` so the worker, API and UI never have to parse
free-form messages.
"""

from __future__ import annotations


class EngineError(Exception):
    """Base class for all engine errors."""

    def __init__(self, code: str, message: str, *, stage: str | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.stage = stage

    def to_dict(self) -> dict[str, str | None]:
        return {"code": self.code, "message": self.message, "stage": self.stage}


class ArchiveError(EngineError):
    """The uploaded/downloaded repository archive is unsafe or invalid."""


class ScannerError(EngineError):
    """A scanner failed, timed out, was unavailable, or returned invalid output."""


class ScannerUnavailable(ScannerError):
    """The scanner binary could not be executed on this host."""


class ScannerTimeout(ScannerError):
    """A scanner exceeded its execution deadline."""


class CommandError(EngineError):
    """A sandboxed helper command failed or timed out."""


class AiProviderError(EngineError):
    """An LLM provider call failed."""


class RemediationError(EngineError):
    """A remediation could not be proposed or validated."""


# Stable error codes (kept explicit so tests can assert on them)
ARCHIVE_INVALID = "ARCHIVE_INVALID"
ARCHIVE_TOO_LARGE = "ARCHIVE_TOO_LARGE"
ARCHIVE_TOO_MANY_ENTRIES = "ARCHIVE_TOO_MANY_ENTRIES"
ARCHIVE_PATH_TRAVERSAL = "ARCHIVE_PATH_TRAVERSAL"
ARCHIVE_SYMLINK = "ARCHIVE_SYMLINK"
ARCHIVE_ENCRYPTED = "ARCHIVE_ENCRYPTED"
ARCHIVE_BOMB = "ARCHIVE_BOMB"
SCANNER_UNAVAILABLE = "SCANNER_UNAVAILABLE"
SCANNER_TIMEOUT = "SCANNER_TIMEOUT"
SCANNER_FAILED = "SCANNER_FAILED"
SCANNER_INVALID_OUTPUT = "SCANNER_INVALID_OUTPUT"
SCAN_INTERNAL_ERROR = "SCAN_INTERNAL_ERROR"
SOURCE_UNAVAILABLE = "SOURCE_UNAVAILABLE"

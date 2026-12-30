"""Worker runtime configuration: engine tool paths and scan options from Settings."""

from __future__ import annotations

import logging
from pathlib import Path

from codeshield_api.config import Settings, get_settings
from codeshield_engine.pipeline import ScanOptions, ToolPaths

logger = logging.getLogger("codeshield.worker")


def configure_logging(settings: Settings | None = None) -> None:
    settings = settings or get_settings()
    level = getattr(logging, str(settings.log_level).upper(), logging.INFO)
    root = logging.getLogger()
    if not root.handlers:
        logging.basicConfig(
            level=level,
            format="%(asctime)s %(levelname)s %(name)s %(message)s",
        )
    logging.getLogger("codeshield.worker").setLevel(level)


def _resolve_tool(raw: str | None) -> str | None:
    if not raw:
        return None
    candidate = Path(raw)
    return str(candidate.resolve()) if candidate.exists() else raw


def build_tool_paths(settings: Settings) -> ToolPaths:
    return ToolPaths(
        syft=_resolve_tool(settings.syft_path),
        osv_scanner=_resolve_tool(settings.osv_scanner_path),
        gitleaks=_resolve_tool(settings.gitleaks_path),
        gitleaks_config=_resolve_tool(settings.gitleaks_config_path),
        osv_api_base=settings.osv_api_base,
        epss_api_url=settings.epss_api_url,
    )


def build_scan_options(settings: Settings) -> ScanOptions:
    return ScanOptions(
        allow_native_fallback=settings.allow_native_fallback,
        scanner_timeout=float(settings.scanner_timeout_seconds),
        gitleaks_timeout=float(settings.gitleaks_timeout_seconds),
        epss_enabled=settings.epss_enabled,
    )


def ensure_work_dir(settings: Settings) -> Path:
    path = settings.work_dir
    path.mkdir(parents=True, exist_ok=True)
    return path

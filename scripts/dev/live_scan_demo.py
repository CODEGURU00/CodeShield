"""Run a real CodeShield scan of the demo fixture archive and print a summary.

Uses the local Gitleaks binary and live OSV.dev + FIRST EPSS APIs. Syft and
OSV-Scanner binaries are probed; if the host blocks them the recorded fallback
modes are shown explicitly in the output.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "packages" / "engine"))

from codeshield_engine.pipeline import ScanOptions, ToolPaths, run_scan_from_archive  # noqa: E402

TOOLS = REPO_ROOT / ".tools"


def main() -> int:
    archive = REPO_ROOT / ".local" / "fixtures" / "vulnerable-demo.zip"
    if not archive.is_file():
        print("Run scripts/dev/make_demo_fixture.py first.", file=sys.stderr)
        return 2
    gitleaks = TOOLS / "gitleaks" / "gitleaks.exe"
    tools = ToolPaths(
        syft=str(TOOLS / "syft" / "syft.exe") if (TOOLS / "syft" / "syft.exe").is_file() else None,
        osv_scanner=str(TOOLS / "osv-scanner.exe") if (TOOLS / "osv-scanner.exe").is_file() else None,
        gitleaks=str(gitleaks),
        gitleaks_config=str(TOOLS / "gitleaks" / "gitleaks.toml"),
    )
    result = run_scan_from_archive(
        archive,
        tools=tools,
        options=ScanOptions(scanner_timeout=90, gitleaks_timeout=90),
    )
    summary = {
        "duration_ms": result.duration_ms,
        "sbom_sha256": result.sbom_sha256,
        "sbom_sha256_stable": result.sbom_sha256
        == run_scan_from_archive(
            archive,
            tools=tools,
            options=ScanOptions(scanner_timeout=90, gitleaks_timeout=90),
        ).sbom_sha256,
        "scanner_versions": result.scanner_versions,
        "stats": result.stats,
        "package_count": result.package_count,
        "unknown_version_count": result.unknown_version_count,
        "unsupported_components": result.unsupported_components,
        "manifest_summary": result.manifest_summary,
        "license_summary": result.license_summary,
        "warnings": result.warnings,
        "findings": [
            {
                "type": f.finding_type,
                "title": f.title,
                "advisory_id": f.advisory_id,
                "package": f"{f.package_ecosystem}:{f.package_name}@{f.package_version}" if f.package_name else None,
                "risk_score": f.risk_score,
                "risk_severity": f.risk_severity,
                "cvss_score": f.cvss_score,
                "severity_label": f.severity_label,
                "fixed_versions": f.fixed_versions[:5],
                "locations": f.locations[:3],
                "flags": f.risk_factors.get("flags"),
                "secret": f.secret,
            }
            for f in result.findings[:40]
        ],
        "finding_count": len(result.findings),
    }
    print(json.dumps(summary, indent=2, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())

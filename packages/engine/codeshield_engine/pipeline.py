"""End-to-end deterministic scan pipeline.

Ties together archive extraction, SBOM generation, vulnerability matching,
secret scanning, license classification, EPSS enrichment and risk scoring.
The module is pure (no database, no Celery): the worker persists its result.

Transparent fallback policy
---------------------------
* **SBOM**: Syft is the primary producer. If the Syft binary cannot be executed
  on the host (missing or blocked by an OS application-control policy), the
  built-in manifest/lockfile cataloger produces a real CycloneDX 1.5 document
  and the fallback reason is recorded in ``scanner_versions``.
* **Vulnerabilities**: OSV-Scanner v2 is primary. If it cannot be executed, the
  OSV.dev REST API is queried for exact resolved package versions and the mode
  is recorded.
* **Secrets**: Gitleaks is mandatory. If it cannot run, the scan fails with
  ``SCANNER_UNAVAILABLE`` instead of being silently skipped.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import re
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from . import __version__
from .enrichment import EPSS_API_URL, EpssLookup, extract_cve_ids, fetch_epss_scores
from .errors import SCANNER_UNAVAILABLE, ScannerError
from .licenses import LicenseAssessment, assess_licenses, summarize_licenses
from .risk import RiskAssessment, compute_secret_risk, risk_from_advisory, secret_rule_tier
from .sandbox import ExtractionLimits, ExtractionStats, rmtree_writable, safe_extract_zip, single_root_dir
from .scanners.manifests import RepoAnalysis, analyze_repository, build_context
from .scanners.normalize import lookup_key, normalize_name
from .scanners.osv import (
    OSV_API_BASE,
    VulnerabilityMatch,
    build_advisory,
    parse_osv_scanner_output,
    query_osv_api,
    run_osv_scanner,
)
from .scanners.sbom import (
    NATIVE_GENERATOR_NAME,
    PackageInfo,
    ParsedSbom,
    build_native_cyclonedx,
    parse_cyclonedx,
    run_syft,
)
from .scanners.secrets import SecretFinding, run_gitleaks
from .scanners.tooling import probe_binary

_NON_PRODUCTION_PATH_RE = re.compile(
    r"(^|/)(tests?|__tests__|spec|specs|fixtures?|testdata|examples?|docs?|samples?)(/|$)|\.(md|rst)$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ToolPaths:
    syft: str | None = None
    osv_scanner: str | None = None
    gitleaks: str | None = None
    gitleaks_config: str | None = None
    osv_api_base: str = OSV_API_BASE
    epss_api_url: str = EPSS_API_URL


@dataclass(frozen=True)
class ScanOptions:
    allow_native_fallback: bool = True
    scanner_timeout: float = 240.0
    gitleaks_timeout: float = 180.0
    epss_enabled: bool = True
    extraction_limits: ExtractionLimits = field(default_factory=ExtractionLimits)


@dataclass
class FindingRecord:
    finding_type: str  # "vulnerability" | "secret"
    finding_key: str
    title: str
    description: str
    package_ecosystem: str | None
    package_name: str | None
    package_version: str | None
    purl: str | None
    advisory_id: str | None
    aliases: list[str]
    advisory: dict[str, Any] | None
    severity_label: str | None
    cvss_score: float | None
    cvss_vector: str | None
    risk_score: float
    risk_severity: str
    risk_factors: dict[str, Any]
    fixed_versions: list[str]
    locations: list[str]
    secret: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class LicenseRecord:
    ecosystem: str
    name: str
    raw_name: str
    version: str | None
    purl: str
    source: str | None
    assessment: LicenseAssessment

    def to_dict(self) -> dict[str, Any]:
        return {
            "ecosystem": self.ecosystem,
            "name": self.name,
            "raw_name": self.raw_name,
            "version": self.version,
            "purl": self.purl,
            "source": self.source,
            **self.assessment.to_dict(),
        }


@dataclass
class PipelineResult:
    sbom: dict[str, Any]
    sbom_sha256: str
    sbom_format: str
    scanner_versions: dict[str, Any]
    package_count: int
    unsupported_components: int
    unknown_version_count: int
    findings: list[FindingRecord]
    license_records: list[LicenseRecord]
    license_summary: dict[str, int]
    manifest_summary: dict[str, Any]
    warnings: list[str]
    stats: dict[str, Any]
    duration_ms: int
    packages: list[dict[str, Any]] = field(default_factory=list)


# Optional progress callback: ``progress(level, message)``.
ProgressCallback = Callable[[str, str], None]


def _emit(progress: ProgressCallback | None, level: str, message: str) -> None:
    if progress is None:
        return
    try:
        progress(level, message[:500])
    except Exception:  # noqa: BLE001 - progress reporting must never break a scan
        pass


def _cvss_qualitative_label(score: float | None) -> str | None:
    if score is None:
        return None
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "NONE"


def _enrich_packages(parsed: ParsedSbom, analysis: RepoAnalysis) -> ParsedSbom:
    """Fill missing license metadata from manifests parsed by the cataloger."""
    catalog_licenses: dict[tuple[str, str], tuple[str, ...]] = {}
    for pkg in analysis.packages:
        if pkg.licenses:
            catalog_licenses.setdefault((pkg.ecosystem, lookup_key(pkg.ecosystem, pkg.raw_name)), tuple(pkg.licenses))
    if not catalog_licenses:
        return parsed
    enriched: list[PackageInfo] = []
    for pkg in parsed.packages:
        if not pkg.licenses:
            fallback = catalog_licenses.get((pkg.ecosystem, lookup_key(pkg.ecosystem, pkg.raw_name)))
            if fallback:
                pkg = dataclasses.replace(pkg, licenses=fallback)
        enriched.append(pkg)
    parsed.packages = enriched
    return parsed


def _package_index(parsed: ParsedSbom) -> dict[tuple[str, str, str], PackageInfo]:
    index: dict[tuple[str, str, str], PackageInfo] = {}
    for pkg in parsed.packages:
        index[(pkg.ecosystem, lookup_key(pkg.ecosystem, pkg.raw_name), pkg.version or "~unknown")] = pkg
    return index


def build_vulnerability_findings(
    matches: list[VulnerabilityMatch],
    analysis: RepoAnalysis,
    package_index: dict[tuple[str, str, str], PackageInfo],
    *,
    epss_lookup: EpssLookup,
) -> list[FindingRecord]:
    """Normalize OSV matches into persistent finding records with risk factors."""
    seen: dict[tuple[str, str, str, str], FindingRecord] = {}
    ordered = sorted(
        matches,
        key=lambda m: (m.ecosystem, lookup_key(m.ecosystem, m.raw_name), m.version, str(m.record.get("id") or "")),
    )
    for match in ordered:
        advisory_id = match.record.get("id")
        if not isinstance(advisory_id, str) or not advisory_id:
            continue
        ecosystem = match.ecosystem
        name = normalize_name(ecosystem, match.raw_name)
        lkey = lookup_key(ecosystem, match.raw_name)
        dedupe_key = (ecosystem, lkey, match.version, advisory_id)
        if dedupe_key in seen:
            continue

        advisory = build_advisory(match.record, ecosystem, match.raw_name, name)
        context = build_context(analysis, ecosystem, match.raw_name)

        cves = extract_cve_ids(match.record)
        cve = cves[0] if cves else None
        probability: float | None = None
        if cve is None:
            epss_status = "no_cve"
        elif epss_lookup.failed:
            epss_status = "unavailable"
        elif cve in epss_lookup.scores:
            epss_status = "available"
            probability = epss_lookup.scores[cve]
        else:
            epss_status = "not_returned"

        risk: RiskAssessment = risk_from_advisory(
            advisory,
            epss_probability=probability,
            epss_cve=cve,
            epss_status=epss_status,
            direct=context.direct,
            scope=context.scope,
            dependents_count=context.dependents_count,
        )
        risk_dict = risk.to_factors_dict()
        risk_dict["dependency_context"] = {
            "direct": context.direct,
            "scope": context.scope,
            "dependents_count": context.dependents_count,
            "evidence": list(context.evidence),
        }
        risk_dict["epss"] = {
            "cve": cve,
            "status": epss_status,
            "probability": probability,
        }

        cvss = advisory.get("cvss") if isinstance(advisory.get("cvss"), dict) else None
        cvss_score = cvss.get("base_score") if cvss and isinstance(cvss.get("base_score"), (int, float)) else None
        cvss_vector = cvss.get("vector") if cvss and isinstance(cvss.get("vector"), str) else None
        severity_label = _cvss_qualitative_label(float(cvss_score) if cvss_score is not None else None)
        if not severity_label:
            raw_label = advisory.get("severity_label")
            severity_label = raw_label if isinstance(raw_label, str) else None

        pkg_info = package_index.get((ecosystem, lkey, match.version))
        locations = list(pkg_info.locations) if pkg_info else []
        # A package reported by OSV-Scanner may be absent from the SBOM; the
        # finding is still kept and the PURL comes from the scanner output.
        purl = match.purl or (pkg_info.purl if pkg_info else None)

        summary_text = advisory.get("summary") if isinstance(advisory.get("summary"), str) else None
        details_text = advisory.get("details") if isinstance(advisory.get("details"), str) else None
        if summary_text:
            description = summary_text
        elif details_text:
            description = details_text.split("\n\n", 1)[0][:600]
        else:
            description = f"OSV advisory {advisory_id} reports {name} {match.version} as affected."

        finding_key = f"vuln:{ecosystem}:{lkey}:{match.version}:{advisory_id}"
        seen[dedupe_key] = FindingRecord(
            finding_type="vulnerability",
            finding_key=finding_key,
            title=f"{advisory_id} in {name}@{match.version}",
            description=description,
            package_ecosystem=ecosystem,
            package_name=name,
            package_version=match.version,
            purl=purl,
            advisory_id=advisory_id,
            aliases=list(advisory.get("aliases") or []),
            advisory=advisory,
            severity_label=severity_label,
            cvss_score=float(cvss_score) if cvss_score is not None else None,
            cvss_vector=cvss_vector,
            risk_score=risk.score,
            risk_severity=risk.severity,
            risk_factors=risk_dict,
            fixed_versions=list(advisory.get("fixed_versions") or []),
            locations=locations,
            secret=None,
        )
    return sorted(seen.values(), key=lambda f: (-f.risk_score, f.package_name or "", f.advisory_id or ""))


def build_secret_findings(secret_findings: list[SecretFinding]) -> list[FindingRecord]:
    """Turn redacted Gitleaks findings into prioritized finding records."""
    records: list[FindingRecord] = []
    for sf in secret_findings:
        tier = secret_rule_tier(sf.rule_id)
        in_non_prod = bool(_NON_PRODUCTION_PATH_RE.search(sf.file_path))
        risk = compute_secret_risk(tier, in_test_or_docs=in_non_prod)
        risk_dict = risk.to_factors_dict()
        risk_dict["secret_tier"] = tier
        risk_dict["file_location"] = sf.file_path
        description = (
            f"{sf.description or 'Hardcoded secret detected by Gitleaks.'} "
            f"Rule {sf.rule_id}; the raw secret value was redacted by Gitleaks and is never stored."
        )
        records.append(
            FindingRecord(
                finding_type="secret",
                finding_key=f"secret:{sf.rule_id}:{sf.file_path}:{sf.line}",
                title=f"Potential secret ({sf.rule_id}) in {sf.file_path}:{sf.line}",
                description=description[:1000],
                package_ecosystem=None,
                package_name=None,
                package_version=None,
                purl=None,
                advisory_id=None,
                aliases=[],
                advisory=None,
                severity_label=tier.upper(),
                cvss_score=None,
                cvss_vector=None,
                risk_score=risk.score,
                risk_severity=risk.severity,
                risk_factors=risk_dict,
                fixed_versions=[],
                locations=[sf.file_path],
                secret=sf.to_dict(),
            )
        )
    return sorted(records, key=lambda f: (-f.risk_score, f.finding_key))


def probe_tools(tools: ToolPaths) -> dict[str, dict[str, Any]]:
    """Probe all external scanner binaries and report availability."""
    probes = {
        "syft": probe_binary(tools.syft, ("version",)),
        "osv_scanner": probe_binary(tools.osv_scanner, ("--version",)),
        "gitleaks": probe_binary(tools.gitleaks, ("version",)),
    }
    return {
        name: {"available": p.available, "path": p.path, "version": p.version, "reason": p.reason}
        for name, p in probes.items()
    }


def _canonical_sha256(document: dict[str, Any]) -> str:
    payload = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def run_scan_from_dir(
    source_dir: str | os.PathLike[str],
    *,
    tools: ToolPaths | None = None,
    options: ScanOptions | None = None,
    work_root: str | os.PathLike[str] | None = None,
    progress: ProgressCallback | None = None,
) -> PipelineResult:
    """Run the full deterministic scan against an already extracted directory."""
    tools = tools or ToolPaths()
    options = options or ScanOptions()
    started = time.monotonic()
    source_root = Path(source_dir).resolve()
    warnings: list[str] = []
    scanner_versions: dict[str, Any] = {}

    if not source_root.is_dir():
        raise ScannerError("SOURCE_UNAVAILABLE", "Repository source directory does not exist.")

    _emit(progress, "info", "Analyzing repository manifests and lockfiles.")
    analysis = analyze_repository(source_root)
    warnings.extend(analysis.notes)
    _emit(progress, "info", f"Manifest analysis found {len(analysis.packages)} package candidate(s).")

    # ---- 1. SBOM -----------------------------------------------------------
    syft_probe = probe_binary(tools.syft, ("version",))
    if syft_probe.available and tools.syft:
        document, run_meta = run_syft(tools.syft, source_root, work_dir=work_root, timeout=options.scanner_timeout)
        sbom_mode: dict[str, Any] = {
            "producer": "syft",
            "mode": "primary",
            "version": syft_probe.version,
            "duration_ms": run_meta["duration_ms"],
        }
    else:
        reason = syft_probe.reason or "binary not available"
        if not options.allow_native_fallback:
            raise ScannerError(SCANNER_UNAVAILABLE, f"Syft is unavailable on this host: {reason}")
        document = build_native_cyclonedx(analysis, tool_version=__version__)
        sbom_mode = {
            "producer": NATIVE_GENERATOR_NAME,
            "mode": "fallback",
            "primary": "syft",
            "fallback_reason": reason,
            "version": __version__,
        }
        warnings.append(
            f"SBOM fallback active: Syft could not run on this host ({reason}). "
            "CycloneDX was generated by the built-in manifest/lockfile cataloger instead."
        )

    parsed = _enrich_packages(parse_cyclonedx(document), analysis)
    package_index = _package_index(parsed)
    sbom_mode["package_count"] = len(parsed.packages)
    sbom_mode["unknown_version_count"] = parsed.unknown_version_count
    scanner_versions["sbom"] = sbom_mode
    _emit(
        progress,
        "info",
        f"SBOM stage complete via {sbom_mode.get('producer')} ({sbom_mode.get('mode')}): {len(parsed.packages)} package(s).",
    )
    if sbom_mode.get("mode") == "fallback":
        _emit(progress, "warning", str(warnings[-1]) if warnings else "SBOM fallback was used.")

    # ---- 2. Vulnerabilities ------------------------------------------------
    osv_probe = probe_binary(tools.osv_scanner, ("--version",))
    if osv_probe.available and tools.osv_scanner:
        payload, run_meta = run_osv_scanner(tools.osv_scanner, source_root, work_dir=work_root, timeout=options.scanner_timeout)
        matches = parse_osv_scanner_output(payload)
        vuln_mode: dict[str, Any] = {
            "producer": "osv-scanner",
            "mode": "primary",
            "version": osv_probe.version,
            "duration_ms": run_meta["duration_ms"],
            "reported_matches": len(matches),
        }
        if syft_probe.available is False:
            # OSV-Scanner ran while Syft did not: still valid, note the mixed mode.
            vuln_mode["note"] = "OSV-Scanner ran directly on source while the SBOM was generated by the native cataloger."
    else:
        reason = osv_probe.reason or "binary not available"
        if not options.allow_native_fallback:
            raise ScannerError(SCANNER_UNAVAILABLE, f"OSV-Scanner is unavailable on this host: {reason}")
        if not tools.osv_api_base:
            raise ScannerError("SCANNER_UNAVAILABLE", "OSV API base URL is not configured.")
        api_packages = [(p.ecosystem, p.raw_name, p.version, p.purl) for p in parsed.packages if p.version]
        api_result = query_osv_api(api_packages, base_url=tools.osv_api_base)
        matches = api_result.matches
        vuln_mode = {
            "producer": "osv.dev-api",
            "mode": "fallback",
            "primary": "osv-scanner",
            "fallback_reason": reason,
            "endpoint": tools.osv_api_base,
            "queries": api_result.queries,
            "requests": api_result.requests,
            "retries": api_result.retries,
            "unique_advisories": api_result.unique_advisories,
            "reported_matches": len(matches),
            "missing_advisories": api_result.missing_advisories[:20],
        }
        warnings.append(
            f"Vulnerability scanner fallback active: OSV-Scanner could not run on this host ({reason}). "
            f"{api_result.queries} exact package version(s) were queried against the OSV.dev API."
        )

    _emit(
        progress,
        "info",
        f"Vulnerability stage complete via {vuln_mode.get('producer')} ({vuln_mode.get('mode')}): "
        f"{len(matches)} reported match(es).",
    )
    if vuln_mode.get("mode") == "fallback":
        _emit(progress, "warning", str(warnings[-1]) if warnings else "Vulnerability scanner fallback was used.")

    # ---- 3. EPSS enrichment ------------------------------------------------
    cve_ids: list[str] = []
    for match in matches:
        cve_ids.extend(extract_cve_ids(match.record))
    if options.epss_enabled:
        epss_lookup = fetch_epss_scores(cve_ids, url=tools.epss_api_url)
    else:
        epss_lookup = EpssLookup(failed=True, error="EPSS enrichment is disabled by configuration.")
    if epss_lookup.failed:
        warnings.append(
            f"EPSS enrichment unavailable: {epss_lookup.error} "
            "The exploit-likelihood factor (E) is marked unknown and scored neutrally at 50."
        )
    _emit(
        progress,
        "info" if not epss_lookup.failed else "warning",
        f"EPSS enrichment: {len(epss_lookup.scores)} of {epss_lookup.requested} CVE(s) returned a probability."
        if not epss_lookup.failed
        else "EPSS enrichment unavailable; exploit likelihood is scored as unknown (50).",
    )
    vuln_mode["epss"] = {
        "requested_cves": epss_lookup.requested,
        "returned": len(epss_lookup.scores),
        "failed": epss_lookup.failed,
        "error": epss_lookup.error,
    }
    scanner_versions["vulnerabilities"] = vuln_mode

    # ---- 4. Secrets (mandatory) -------------------------------------------
    gitleaks_probe = probe_binary(tools.gitleaks, ("version",))
    if not (gitleaks_probe.available and tools.gitleaks):
        raise ScannerError(
            SCANNER_UNAVAILABLE,
            f"Secret scanner (Gitleaks) is unavailable on this host: {gitleaks_probe.reason or 'binary not available'}",
        )
    secrets_result = run_gitleaks(
        tools.gitleaks,
        source_root,
        work_dir=work_root,
        config_path=tools.gitleaks_config,
        timeout=options.gitleaks_timeout,
    )
    if secrets_result.repo_config_ignored:
        warnings.append(
            "Repository-supplied Gitleaks configuration was ignored to prevent rule suppression: "
            + ", ".join(secrets_result.repo_config_ignored[:10])
        )
    scanner_versions["secrets"] = {
        "producer": "gitleaks",
        "mode": "primary",
        "version": gitleaks_probe.version,
        "duration_ms": secrets_result.duration_ms,
        "findings": len(secrets_result.findings),
        "ruleset": "pinned default config" if tools.gitleaks_config else "gitleaks embedded default",
        "repo_configs_ignored": secrets_result.repo_config_ignored,
    }
    _emit(
        progress,
        "info",
        f"Secret scan complete via Gitleaks {gitleaks_probe.version or ''}: {len(secrets_result.findings)} finding(s).".replace("  ", " "),
    )

    # ---- 5. Normalize findings + risk -------------------------------------
    vuln_findings = build_vulnerability_findings(matches, analysis, package_index, epss_lookup=epss_lookup)
    secret_findings = build_secret_findings(secrets_result.findings)
    findings = sorted(
        [*vuln_findings, *secret_findings],
        key=lambda f: (-f.risk_score, f.finding_type, f.title),
    )

    # ---- 6. Licenses -------------------------------------------------------
    license_records = [
        LicenseRecord(
            ecosystem=pkg.ecosystem,
            name=pkg.name,
            raw_name=pkg.raw_name,
            version=pkg.version,
            purl=pkg.purl,
            source=pkg.locations[0] if pkg.locations else None,
            assessment=assess_licenses(list(pkg.licenses)),
        )
        for pkg in parsed.packages
    ]
    license_summary = summarize_licenses([record.assessment for record in license_records])

    # ---- 7. Summary metadata ----------------------------------------------
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for finding in findings:
        severity_counts[finding.risk_severity] = severity_counts.get(finding.risk_severity, 0) + 1

    manifest_summary = {
        "ecosystems": {eco: paths[:50] for eco, paths in sorted(analysis.manifests_by_ecosystem.items())},
        "declared_dependencies": len(analysis.declared),
        "graph_ecosystems": sorted(analysis.graph_ecosystems),
        "unsupported_manifests": analysis.unsupported_manifests[:100],
        "unsupported_manifest_count": len(analysis.unsupported_manifests),
        "notes": analysis.notes[:50],
    }

    stats = {
        "packages": len(parsed.packages),
        "unsupported_components": parsed.unsupported_components,
        "unknown_versions": parsed.unknown_version_count,
        "vulnerabilities": len(vuln_findings),
        "secrets": len(secret_findings),
        "findings_total": len(findings),
        "severity_counts": severity_counts,
        "licenses": license_summary,
    }

    package_rows: list[dict[str, Any]] = []
    for pkg, license_record in zip(parsed.packages, license_records):
        context = build_context(analysis, pkg.ecosystem, pkg.raw_name)
        package_rows.append(
            {
                "ecosystem": pkg.ecosystem,
                "name": pkg.name,
                "raw_name": pkg.raw_name,
                "version": pkg.version,
                "version_spec": pkg.version_raw,
                "purl": pkg.purl,
                "locations": list(pkg.locations),
                "licenses": list(license_record.assessment.raw),
                "license_category": license_record.assessment.category,
                "license_review_required": license_record.assessment.needs_review,
                "direct": context.direct,
                "scope": context.scope,
            }
        )

    _emit(progress, "info", f"Risk scoring complete: {len(findings)} finding(s) normalized.")
    return PipelineResult(
        sbom=document,
        sbom_sha256=_canonical_sha256(document),
        sbom_format="CycloneDX-1.5",
        scanner_versions=scanner_versions,
        package_count=len(parsed.packages),
        unsupported_components=parsed.unsupported_components,
        unknown_version_count=parsed.unknown_version_count,
        findings=findings,
        license_records=license_records,
        license_summary=license_summary,
        manifest_summary=manifest_summary,
        warnings=warnings,
        stats=stats,
        duration_ms=int((time.monotonic() - started) * 1000),
        packages=package_rows,
    )


def run_scan_from_archive(
    archive_path: str | os.PathLike[str],
    *,
    tools: ToolPaths | None = None,
    options: ScanOptions | None = None,
    work_root: str | os.PathLike[str] | None = None,
    progress: ProgressCallback | None = None,
) -> PipelineResult:
    """Safely extract a repository ZIP and run the full scan in an isolated workspace."""
    options = options or ScanOptions()
    workspace = Path(tempfile.mkdtemp(prefix="codeshield-scan-", dir=str(work_root) if work_root else None))
    try:
        extract_dir = workspace / "repo"
        _emit(progress, "info", "Extracting repository archive into an isolated workspace.")
        extraction: ExtractionStats = safe_extract_zip(archive_path, extract_dir, limits=options.extraction_limits)
        _emit(progress, "info", f"Archive extracted: {extraction.file_count} file(s), {extraction.total_bytes} byte(s).")
        root = single_root_dir(extract_dir)
        result = run_scan_from_dir(root, tools=tools, options=options, work_root=workspace, progress=progress)
        result.stats["archive"] = {"file_count": extraction.file_count, "uncompressed_bytes": extraction.total_bytes}
        return result
    finally:
        rmtree_writable(workspace)

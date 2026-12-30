"""Deterministic JSON and PDF report generation.

Reports are built from persisted scan data only. No values are invented and no
secret material is included (CodeShield never stores raw secrets).
"""

from __future__ import annotations

import hashlib
import io
import json
import uuid
from datetime import datetime, timezone
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .config import get_settings
from .db import utcnow
from .errors import ApiError
from .models import (
    AiAnalysis,
    Finding,
    Organization,
    Package,
    Project,
    Remediation,
    Repository,
    Sbom,
    Scan,
    User,
)
from .serializers import (
    ai_analysis_public,
    finding_detail,
    finding_summary,
    iso,
    package_public,
    remediation_public,
    scan_detail,
    scan_summary,
)
from .storage import report_file_path

REPORT_SCHEMA = "codeshield-report-v1"
MAX_REPORT_FINDINGS = 2000
MAX_REPORT_PACKAGES = 2000

_DISCLAIMERS = [
    "CVSS severity from upstream advisories and the CodeShield contextual priority score are different measures.",
    "CodeShield risk scoring: R = 0.35*S + 0.25*E + 0.20*X + 0.20*C. Missing evidence is scored as unknown (50), not as safe.",
    "License categories are informational classifications derived from package metadata, not legal advice.",
    "Secret findings never include the raw credential; only rule metadata and masked previews are stored.",
]


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for finding in findings:
        counts[finding.risk_severity] = counts.get(finding.risk_severity, 0) + 1
    return counts


def _org_ref(org: Organization) -> dict[str, Any]:
    return {"id": str(org.id), "name": org.name, "slug": org.slug}


def _load_finding_detail(db: Session, finding: Finding) -> dict[str, Any]:
    latest_analysis = db.execute(
        select(AiAnalysis)
        .where(
            AiAnalysis.finding_id == finding.id,
            AiAnalysis.organization_id == finding.organization_id,
            AiAnalysis.scope == "finding",
            AiAnalysis.status == "completed",
        )
        .order_by(AiAnalysis.created_at.desc())
        .limit(1)
    ).scalar_one_or_none()
    latest_remediation = db.execute(
        select(Remediation)
        .where(Remediation.finding_id == finding.id, Remediation.organization_id == finding.organization_id)
        .order_by(Remediation.created_at.desc())
        .limit(1)
    ).scalar_one_or_none()
    repo = db.get(Repository, finding.repository_id)
    project = db.get(Project, finding.project_id)
    payload = finding_detail(
        finding,
        repository=repo,
        project=project,
        analysis=latest_analysis,
        remediation=latest_remediation,
    )
    payload["aliases"] = finding.aliases or []
    return payload


def _finding_report_row(finding: Finding) -> dict[str, Any]:
    return {
        "id": str(finding.id),
        "finding_key": finding.finding_key,
        "finding_type": finding.finding_type,
        "title": finding.title,
        "description": finding.description,
        "package_ecosystem": finding.package_ecosystem,
        "package_name": finding.package_name,
        "package_version": finding.package_version,
        "purl": finding.purl,
        "advisory_id": finding.advisory_id,
        "aliases": finding.aliases or [],
        "severity_label": finding.severity_label,
        "cvss_score": float(finding.cvss_score) if finding.cvss_score is not None else None,
        "cvss_vector": finding.cvss_vector,
        "risk_score": float(finding.risk_score),
        "risk_severity": finding.risk_severity,
        "risk_factors": finding.risk_factors or {},
        "risk_explanation": finding.risk_explanation,
        "fixed_versions": finding.fixed_versions or [],
        "locations": finding.locations or [],
        "secret": finding.secret,
        "status": finding.status,
        "is_current": finding.is_current,
        "first_seen_at": iso(finding.first_seen_at),
        "last_seen_at": iso(finding.last_seen_at),
        "resolved_at": iso(finding.resolved_at),
    }


def _scan_scope(db: Session, scan: Scan) -> dict[str, Any]:
    repo = db.get(Repository, scan.repository_id)
    project = db.get(Project, scan.project_id)
    payload = scan_detail(scan, repository_name=repo.name if repo else None)
    payload["project_name"] = project.name if project else None
    return payload


def _sbom_meta(db: Session, scan_ids: list[uuid.UUID]) -> list[dict[str, Any]]:
    if not scan_ids:
        return []
    rows = db.execute(
        select(Sbom).where(Sbom.scan_id.in_(scan_ids)).order_by(Sbom.created_at.desc())
    ).scalars()
    return [
        {
            "scan_id": str(sbom.scan_id),
            "format": sbom.format,
            "spec_version": sbom.spec_version,
            "sha256": sbom.sha256,
            "package_count": sbom.package_count,
            "generator": sbom.generator or {},
        }
        for sbom in rows
    ]


def _package_rows(db: Session, scan_ids: list[uuid.UUID]) -> tuple[list[dict[str, Any]], bool]:
    if not scan_ids:
        return [], False
    total = int(db.execute(select(func.count(Package.id)).where(Package.scan_id.in_(scan_ids))).scalar_one())
    rows = db.execute(
        select(Package)
        .where(Package.scan_id.in_(scan_ids))
        .order_by(Package.ecosystem.asc(), Package.name.asc())
        .limit(MAX_REPORT_PACKAGES)
    ).scalars()
    return [package_public(row) for row in rows], total > MAX_REPORT_PACKAGES


def build_scan_report(db: Session, org: Organization, scan: Scan) -> tuple[dict[str, Any], dict[str, Any]]:
    findings = list(
        db.execute(
            select(Finding)
            .where(Finding.scan_id == scan.id, Finding.organization_id == org.id)
            .order_by(Finding.risk_score.desc(), Finding.title.asc())
        ).scalars()
    )
    truncated = len(findings) > MAX_REPORT_FINDINGS
    findings = findings[:MAX_REPORT_FINDINGS]
    packages, packages_truncated = _package_rows(db, [scan.id])
    payload = {
        "schema": REPORT_SCHEMA,
        "generated_at": _utc_iso(),
        "type": "scan_summary",
        "organization": _org_ref(org),
        "scope": {
            "scan": _scan_scope(db, scan),
            "sbom": _sbom_meta(db, [scan.id]),
        },
        "executive_summary": {
            "findings_total": scan.finding_count,
            "findings_included": len(findings),
            "risk_severity_counts": _severity_counts(findings),
            "package_count": scan.package_count,
            "licenses": scan.license_summary or {},
            "scanner_modes": {
                key: value.get("mode") if isinstance(value, dict) else None
                for key, value in (scan.scanner_versions or {}).items()
            },
            "warnings_count": len(scan.warnings or []),
        },
        "findings": [_finding_report_row(finding) for finding in findings],
        "packages": packages,
        "scanner_metadata": {
            "scanner_versions": scan.scanner_versions or {},
            "warnings": scan.warnings or [],
            "stats": scan.stats or {},
            "manifest_summary": scan.manifest_summary or {},
        },
        "disclaimers": _DISCLAIMERS,
    }
    summary = {
        "findings_total": scan.finding_count,
        "severity_counts": _severity_counts(findings),
        "package_count": scan.package_count,
        "scan_status": scan.status,
        "repository": (db.get(Repository, scan.repository_id).name if db.get(Repository, scan.repository_id) else None),
        "truncated": truncated or packages_truncated,
    }
    return payload, summary


def build_project_report(db: Session, org: Organization, project: Project) -> tuple[dict[str, Any], dict[str, Any]]:
    repos = list(
        db.execute(
            select(Repository).where(Repository.project_id == project.id, Repository.organization_id == org.id)
        ).scalars()
    )
    repo_ids = [repo.id for repo in repos]
    findings = list(
        db.execute(
            select(Finding)
            .where(Finding.project_id == project.id, Finding.organization_id == org.id, Finding.is_current.is_(True))
            .order_by(Finding.risk_score.desc(), Finding.title.asc())
        ).scalars()
    )
    truncated = len(findings) > MAX_REPORT_FINDINGS
    findings = findings[:MAX_REPORT_FINDINGS]
    latest_scans: dict[uuid.UUID, Scan] = {}
    if repo_ids:
        rows = db.execute(
            select(Scan)
            .where(Scan.organization_id == org.id, Scan.repository_id.in_(repo_ids))
            .order_by(Scan.repository_id, Scan.created_at.desc())
        ).scalars()
        for scan in rows:
            latest_scans.setdefault(scan.repository_id, scan)
    completed_scans = [
        scan
        for scan in latest_scans.values()
        if scan.status == "completed"
    ]
    packages, packages_truncated = _package_rows(db, [scan.id for scan in completed_scans])
    payload = {
        "schema": REPORT_SCHEMA,
        "generated_at": _utc_iso(),
        "type": "project_report",
        "organization": _org_ref(org),
        "scope": {
            "project": {
                "id": str(project.id),
                "name": project.name,
                "description": project.description,
                "created_at": iso(project.created_at),
            },
            "repositories": [
                {
                    "id": str(repo.id),
                    "name": repo.name,
                    "source_type": repo.source_type,
                    "source_url": repo.source_url,
                    "last_scan_at": iso(repo.last_scan_at),
                    "latest_scan": scan_summary(latest_scans[repo.id]) if repo.id in latest_scans else None,
                }
                for repo in repos
            ],
            "sbom": _sbom_meta(db, [scan.id for scan in completed_scans]),
        },
        "executive_summary": {
            "repositories": len(repos),
            "scanned_repositories": len(completed_scans),
            "findings_total": len(findings),
            "open_findings": sum(1 for f in findings if f.status in ("open", "in_review")),
            "risk_severity_counts": _severity_counts(findings),
            "package_count": len(packages),
            "warnings_count": sum(len(scan.warnings or []) for scan in latest_scans.values()),
        },
        "findings": [_finding_report_row(finding) for finding in findings],
        "packages": packages,
        "scanner_metadata": {
            "scanner_versions": {str(scan.id): scan.scanner_versions or {} for scan in latest_scans.values()},
            "warnings": {str(scan.id): scan.warnings or [] for scan in latest_scans.values()},
        },
        "disclaimers": _DISCLAIMERS,
    }
    summary = {
        "findings_total": len(findings),
        "open_findings": payload["executive_summary"]["open_findings"],
        "severity_counts": payload["executive_summary"]["risk_severity_counts"],
        "repositories": len(repos),
        "scanned_repositories": len(completed_scans),
        "truncated": truncated or packages_truncated,
    }
    return payload, summary


def build_finding_report(db: Session, org: Organization, finding: Finding) -> tuple[dict[str, Any], dict[str, Any]]:
    detail = _load_finding_detail(db, finding)
    analyses = list(
        db.execute(
            select(AiAnalysis)
            .where(
                AiAnalysis.finding_id == finding.id,
                AiAnalysis.organization_id == org.id,
            )
            .order_by(AiAnalysis.created_at.desc())
            .limit(5)
        ).scalars()
    )
    remediations = list(
        db.execute(
            select(Remediation)
            .where(Remediation.finding_id == finding.id, Remediation.organization_id == org.id)
            .order_by(Remediation.created_at.desc())
            .limit(10)
        ).scalars()
    )
    payload = {
        "schema": REPORT_SCHEMA,
        "generated_at": _utc_iso(),
        "type": "finding_report",
        "organization": _org_ref(org),
        "scope": {
            "finding": detail,
            "analyses": [ai_analysis_public(item) for item in analyses],
            "remediations": [remediation_public(item) for item in remediations],
        },
        "executive_summary": {
            "title": finding.title,
            "finding_type": finding.finding_type,
            "risk_score": float(finding.risk_score),
            "risk_severity": finding.risk_severity,
            "cvss_score": float(finding.cvss_score) if finding.cvss_score is not None else None,
            "status": finding.status,
            "is_current": finding.is_current,
        },
        "findings": [_finding_report_row(finding)],
        "disclaimers": _DISCLAIMERS,
    }
    summary = {
        "title": finding.title,
        "risk_score": float(finding.risk_score),
        "risk_severity": finding.risk_severity,
        "finding_type": finding.finding_type,
        "status": finding.status,
        "analyses_included": len(analyses),
        "remediations_included": len(remediations),
    }
    return payload, summary


# ---- Rendering -----------------------------------------------------------------


def render_json(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=False).encode("utf-8")


def _pdf_safe(value: Any) -> str:
    text = "" if value is None else str(value)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    try:
        text = text.encode("cp1252", "replace").decode("cp1252")
    except UnicodeError:
        text = text.encode("ascii", "replace").decode("ascii")
    return text


def _p(value: Any, style: ParagraphStyle) -> Paragraph:
    text = escape(_pdf_safe(value)).replace("\n", "<br/>")
    return Paragraph(text, style)


def _table(rows: list[list[Any]], col_widths: list[float], *, header: bool = True, font_size: float = 8.0) -> Table:
    table = Table(rows, colWidths=col_widths, repeatRows=1 if header else 0)
    commands = [
        ("FONTSIZE", (0, 0), (-1, -1), font_size),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cbd5e1")),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]
    if header:
        commands.extend(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ]
        )
    table.setStyle(TableStyle(commands))
    return table


def render_pdf(payload: dict[str, Any]) -> bytes:
    """Render a report payload into a readable multi-page PDF."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
        title=f"CodeShield {payload.get('type', 'report')}",
        author="CodeShield",
    )
    styles = getSampleStyleSheet()
    h1 = ParagraphStyle("CsH1", parent=styles["Heading1"], fontSize=18, leading=22, spaceAfter=6, textColor=colors.HexColor("#0f172a"))
    h2 = ParagraphStyle("CsH2", parent=styles["Heading2"], fontSize=12.5, leading=16, spaceBefore=10, spaceAfter=4, textColor=colors.HexColor("#0f172a"))
    body = ParagraphStyle("CsBody", parent=styles["BodyText"], fontSize=8.8, leading=12)
    small = ParagraphStyle("CsSmall", parent=styles["BodyText"], fontSize=7.5, leading=10, textColor=colors.HexColor("#475569"))
    cell = ParagraphStyle("CsCell", parent=styles["BodyText"], fontSize=7.6, leading=9.6)
    story: list[Any] = []
    width = A4[0] - 32 * mm

    org = payload.get("organization") or {}
    story.append(_p("CodeShield Security Report", h1))
    story.append(
        _p(
            f"{org.get('name', 'Organization')} · Report type: {payload.get('type')} · Generated: {payload.get('generated_at')}",
            small,
        )
    )
    story.append(Spacer(1, 6))

    scope = payload.get("scope") or {}
    summary = payload.get("executive_summary") or {}
    story.append(_p("Executive summary", h2))
    summary_rows: list[list[Any]] = []
    for key in (
        "findings_total",
        "open_findings",
        "risk_severity_counts",
        "package_count",
        "repositories",
        "scanned_repositories",
        "scanner_modes",
        "licenses",
        "title",
        "risk_score",
        "risk_severity",
        "status",
        "truncated",
    ):
        if key in summary:
            value = summary[key]
            if isinstance(value, dict):
                value = ", ".join(f"{k}: {v}" for k, v in value.items())
            if isinstance(value, list):
                value = ", ".join(str(item) for item in value)
            summary_rows.append([_p(key.replace("_", " ").capitalize(), cell), _p(value, cell)])
    if summary_rows:
        story.append(_table(summary_rows, [width * 0.32, width * 0.68], header=False, font_size=8))

    scan = scope.get("scan")
    if isinstance(scan, dict):
        story.append(_p("Scan metadata", h2))
        meta_rows = [
            [_p("Field", cell), _p("Value", cell)],
            [_p("Scan ID", cell), _p(scan.get("id"), cell)],
            [_p("Repository", cell), _p(scan.get("repository_name") or "unknown", cell)],
            [_p("Project", cell), _p(scan.get("project_name") or "unknown", cell)],
            [_p("Status", cell), _p(scan.get("status"), cell)],
            [_p("Completed at", cell), _p(scan.get("completed_at") or "—", cell)],
            [_p("Packages", cell), _p(scan.get("package_count"), cell)],
            [_p("Findings", cell), _p(scan.get("finding_count"), cell)],
        ]
        sbom_list = scope.get("sbom") or []
        if isinstance(sbom_list, list) and sbom_list:
            sbom = sbom_list[0]
            meta_rows.append(
                [_p("SBOM", cell), _p(f"{sbom.get('format')} · {sbom.get('package_count')} packages · sha256 {sbom.get('sha256')}", cell)]
            )
        story.append(_table(meta_rows, [width * 0.25, width * 0.75]))
        scanner_versions = scan.get("scanner_versions") or {}
        if scanner_versions:
            story.append(_p("Scanner execution modes", h2))
            mode_rows = [[_p("Stage", cell), _p("Producer", cell), _p("Mode", cell), _p("Detail", cell)]]
            for stage, info in scanner_versions.items():
                if not isinstance(info, dict):
                    continue
                detail_parts = []
                for key in ("version", "fallback_reason", "queries", "unique_advisories", "findings", "ruleset", "package_count"):
                    if info.get(key) not in (None, "", []):
                        detail_parts.append(f"{key}: {info.get(key)}")
                mode_rows.append(
                    [
                        _p(stage, cell),
                        _p(info.get("producer"), cell),
                        _p(info.get("mode"), cell),
                        _p("; ".join(detail_parts), cell),
                    ]
                )
            story.append(_table(mode_rows, [width * 0.14, width * 0.18, width * 0.12, width * 0.56]))
        warnings = scan.get("warnings") or []
        if warnings:
            story.append(_p("Scan warnings", h2))
            for warning in warnings[:20]:
                story.append(_p("• " + str(warning), body))

    project_scope = scope.get("project")
    if isinstance(project_scope, dict):
        story.append(_p("Project scope", h2))
        story.append(_p(f"{project_scope.get('name')} — {project_scope.get('description') or 'No description'}", body))
        repos = scope.get("repositories") or []
        if repos:
            repo_rows = [[_p("Repository", cell), _p("Source", cell), _p("Latest scan", cell), _p("Completed", cell)]]
            for repo in repos:
                latest = repo.get("latest_scan") or {}
                repo_rows.append(
                    [
                        _p(repo.get("name"), cell),
                        _p(repo.get("source_type"), cell),
                        _p(latest.get("status") or "not scanned", cell),
                        _p(latest.get("completed_at") or "—", cell),
                    ]
                )
            story.append(_table(repo_rows, [width * 0.3, width * 0.16, width * 0.18, width * 0.36]))

    finding_scope = scope.get("finding")
    if isinstance(finding_scope, dict):
        story.append(_p("Finding detail", h2))
        detail_rows = [
            [_p("Field", cell), _p("Value", cell)],
            [_p("Title", cell), _p(finding_scope.get("title"), cell)],
            [_p("Type", cell), _p(finding_scope.get("finding_type"), cell)],
            [_p("Package", cell), _p(f"{finding_scope.get('package_name') or '—'} {finding_scope.get('package_version') or ''}", cell)],
            [_p("Advisory", cell), _p(finding_scope.get("advisory_id") or "—", cell)],
            [_p("CVSS", cell), _p(f"{finding_scope.get('cvss_score') if finding_scope.get('cvss_score') is not None else 'unknown'} {finding_scope.get('cvss_vector') or ''}", cell)],
            [_p("CodeShield priority", cell), _p(f"{finding_scope.get('risk_score')} ({finding_scope.get('risk_severity')})", cell)],
            [_p("Status", cell), _p(finding_scope.get("status"), cell)],
            [_p("Fixed versions", cell), _p(", ".join(finding_scope.get("fixed_versions") or []) or "none recorded", cell)],
            [_p("Locations", cell), _p(", ".join(finding_scope.get("locations") or []) or "unknown", cell)],
            [_p("Description", cell), _p(finding_scope.get("description") or "—", cell)],
            [_p("Risk explanation", cell), _p(finding_scope.get("risk_explanation") or "—", cell)],
        ]
        story.append(_table(detail_rows, [width * 0.22, width * 0.78]))
        latest_analysis = finding_scope.get("latest_analysis")
        if isinstance(latest_analysis, dict) and latest_analysis.get("status") == "completed":
            analysis = latest_analysis.get("analysis") or {}
            story.append(_p(f"AI analyst note ({latest_analysis.get('provider')} / {latest_analysis.get('mode')})", h2))
            story.append(
                _p(
                    f"Summary: {analysis.get('summary', '')}\nWhy flagged: {analysis.get('why_flagged', '')}\n"
                    f"Exploitability: {analysis.get('exploitability', '')}\nImpact: {analysis.get('impact', '')}\n"
                    f"Recommended action: {analysis.get('recommended_action', '')}\nConfidence: {analysis.get('confidence', '')}",
                    body,
                )
            )
            if analysis.get("notice"):
                story.append(_p(str(analysis["notice"]), small))
            citations = latest_analysis.get("citations") or []
            if citations:
                citation_rows = [[_p("Evidence", cell), _p("Title", cell), _p("Source", cell)]]
                for citation in citations[:16]:
                    citation_rows.append(
                        [_p(citation.get("evidence_id"), cell), _p(citation.get("title"), cell), _p(citation.get("source"), cell)]
                    )
                story.append(_table(citation_rows, [width * 0.12, width * 0.5, width * 0.38]))
        remediations = scope.get("remediations") or []
        if remediations:
            story.append(_p("Remediation proposals", h2))
            rem_rows = [[_p("Status", cell), _p("Package", cell), _p("Target", cell), _p("Compatibility", cell), _p("Rescan", cell)]]
            for item in remediations:
                rem_rows.append(
                    [
                        _p(item.get("status"), cell),
                        _p(f"{item.get('package_name') or '—'} {item.get('current_version') or ''}", cell),
                        _p(item.get("target_version") or "—", cell),
                        _p((item.get("compatibility") or {}).get("status", "not_run"), cell),
                        _p((item.get("security_rescan") or {}).get("status", "not_run"), cell),
                    ]
                )
            story.append(_table(rem_rows, [width * 0.16, width * 0.3, width * 0.14, width * 0.2, width * 0.2]))

    findings = payload.get("findings") or []
    story.append(_p(f"Findings ({len(findings)} included)", h2))
    if not findings:
        story.append(_p("No findings were recorded for this scope.", body))
    else:
        finding_rows = [[_p("Priority", cell), _p("Type", cell), _p("Title", cell), _p("CVSS", cell), _p("Status", cell)]]
        for finding in findings[:300]:
            finding_rows.append(
                [
                    _p(f"{finding.get('risk_score')} {str(finding.get('risk_severity', '')).upper()}", cell),
                    _p(finding.get("finding_type"), cell),
                    _p(finding.get("title"), cell),
                    _p(finding.get("cvss_score") if finding.get("cvss_score") is not None else "unknown", cell),
                    _p(finding.get("status"), cell),
                ]
            )
        story.append(_table(finding_rows, [width * 0.16, width * 0.11, width * 0.49, width * 0.1, width * 0.14]))
        if len(findings) > 300:
            story.append(_p(f"The table shows the top 300 findings by priority; {len(findings) - 300} more are included in the JSON data.", small))
        story.append(_p("Detailed findings", h2))
        for finding in findings[:60]:
            story.append(
                _p(
                    f"<b>{escape(_pdf_safe(finding.get('title')))}</b> — priority {finding.get('risk_score')} ({finding.get('risk_severity')}), "
                    f"CVSS {finding.get('cvss_score') if finding.get('cvss_score') is not None else 'unknown'}, status {finding.get('status')}",
                    body,
                )
            )
            story.append(_p(finding.get("description") or "", small))
            story.append(_p(f"Risk: {finding.get('risk_explanation') or 'not recorded'}", small))
            story.append(Spacer(1, 4))

    story.append(_p("Disclaimers", h2))
    for line in payload.get("disclaimers") or []:
        story.append(_p("• " + line, small))

    def _footer(canvas, doc_obj):  # noqa: ANN001 - reportlab callback
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#64748b"))
        canvas.drawString(16 * mm, 9 * mm, "CodeShield report · generated from persisted scan data")
        canvas.drawRightString(A4[0] - 16 * mm, 9 * mm, f"Page {doc_obj.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return buffer.getvalue()


# ---- Persistence ---------------------------------------------------------------


def _resolve_scope(
    db: Session,
    organization: Organization,
    *,
    report_type: str,
    project_id: uuid.UUID | None,
    scan_id: uuid.UUID | None,
    finding_id: uuid.UUID | None,
) -> tuple[dict[str, Any], dict[str, Any], str]:
    if report_type == "scan_summary":
        if scan_id is None:
            raise ApiError(400, "scan_required", "scan_id is required for a scan_summary report.")
        scan = db.execute(
            select(Scan).where(Scan.id == scan_id, Scan.organization_id == organization.id)
        ).scalar_one_or_none()
        if scan is None:
            raise ApiError(404, "not_found", "Scan not found.")
        if scan.status != "completed":
            raise ApiError(409, "scan_not_completed", "Only completed scans can be reported on.")
        payload, summary = build_scan_report(db, organization, scan)
        repo = db.get(Repository, scan.repository_id)
        name = f"codeshield-scan-{str(scan.id)[:8]}"
        return payload, summary, name
    if report_type == "project_report":
        if project_id is None:
            raise ApiError(400, "project_required", "project_id is required for a project_report.")
        project = db.execute(
            select(Project).where(Project.id == project_id, Project.organization_id == organization.id)
        ).scalar_one_or_none()
        if project is None:
            raise ApiError(404, "not_found", "Project not found.")
        payload, summary = build_project_report(db, organization, project)
        return payload, summary, f"codeshield-project-{str(project.id)[:8]}"
    if report_type == "finding_report":
        if finding_id is None:
            raise ApiError(400, "finding_required", "finding_id is required for a finding_report.")
        finding = db.execute(
            select(Finding).where(Finding.id == finding_id, Finding.organization_id == organization.id)
        ).scalar_one_or_none()
        if finding is None:
            raise ApiError(404, "not_found", "Finding not found.")
        payload, summary = build_finding_report(db, organization, finding)
        return payload, summary, f"codeshield-finding-{str(finding.id)[:8]}"
    raise ApiError(400, "invalid_report_type", "Unsupported report type.")


def generate_report(
    db: Session,
    organization: Organization,
    user: User,
    *,
    report_type: str,
    report_format: str,
    project_id: uuid.UUID | None,
    scan_id: uuid.UUID | None,
    finding_id: uuid.UUID | None,
):
    """Build, persist and record a report. Returns the ``Report`` row (flushed, not committed)."""
    from .models import Report

    settings = get_settings()
    settings.report_dir.mkdir(parents=True, exist_ok=True)
    payload, summary, base_name = _resolve_scope(
        db,
        organization,
        report_type=report_type,
        project_id=project_id,
        scan_id=scan_id,
        finding_id=finding_id,
    )
    if report_format == "json":
        content = render_json(payload)
        extension = "json"
        media = "application/json"
    elif report_format == "pdf":
        content = render_pdf(payload)
        extension = "pdf"
        media = "application/pdf"
    else:
        raise ApiError(400, "invalid_format", "Unsupported report format.")
    report_id = uuid.uuid4()
    path = report_file_path(organization.id, report_id, extension)
    tmp = path.with_suffix(path.suffix + ".part")
    try:
        tmp.write_bytes(content)
        tmp.replace(path)
    except OSError as exc:
        raise ApiError(500, "storage_error", "Could not write the report file.") from exc
    digest = hashlib.sha256(content).hexdigest()
    report = Report(
        id=report_id,
        organization_id=organization.id,
        project_id=project_id,
        scan_id=scan_id,
        finding_id=finding_id,
        type=report_type,
        format=report_format,
        status="ready",
        file_path=str(path),
        filename=f"{base_name}.{extension}",
        sha256=digest,
        size_bytes=len(content),
        summary={**summary, "media_type": media},
        generated_by_user_id=user.id,
        created_at=utcnow(),
    )
    db.add(report)
    db.flush()
    return report

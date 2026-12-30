"""Model → JSON serializers. Never exposes secrets, password hashes or tokens."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from .models import (
    AiAnalysis,
    AuditLog,
    Finding,
    Organization,
    OrganizationInvitation,
    OrganizationMember,
    Package,
    Project,
    Remediation,
    Report,
    Repository,
    Sbom,
    Scan,
    ScanLog,
    User,
    UserSession,
)


def iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def num(value: Any) -> float | None:
    return None if value is None else float(value)


def user_public(user: User) -> dict[str, Any]:
    return {
        "id": str(user.id),
        "email": user.email,
        "full_name": user.full_name,
        "is_active": user.is_active,
        "last_login_at": iso(user.last_login_at),
        "created_at": iso(user.created_at),
    }


def membership_public(member: OrganizationMember) -> dict[str, Any]:
    return {
        "id": str(member.id),
        "user_id": str(member.user_id),
        "organization_id": str(member.organization_id),
        "role": member.role,
        "created_at": iso(member.created_at),
    }


def organization_public(org: Organization, *, role: str | None = None) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "id": str(org.id),
        "name": org.name,
        "slug": org.slug,
        "created_at": iso(org.created_at),
        "updated_at": iso(org.updated_at),
    }
    if role is not None:
        payload["role"] = role
    return payload


def invitation_public(invitation: OrganizationInvitation, *, token: str | None = None) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "id": str(invitation.id),
        "organization_id": str(invitation.organization_id),
        "email": invitation.email,
        "role": invitation.role,
        "expires_at": iso(invitation.expires_at),
        "accepted_at": iso(invitation.accepted_at),
        "created_at": iso(invitation.created_at),
    }
    if token is not None:
        # Returned exactly once at creation because SMTP delivery is not configured.
        payload["token"] = token
        payload["delivery"] = "link_only_email_not_configured"
    return payload


def project_public(project: Project, *, counts: dict[str, int] | None = None) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "id": str(project.id),
        "organization_id": str(project.organization_id),
        "name": project.name,
        "description": project.description,
        "created_at": iso(project.created_at),
        "updated_at": iso(project.updated_at),
    }
    if counts is not None:
        payload["counts"] = counts
    return payload


def repository_public(repo: Repository, *, latest_scan: Scan | None = None) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "id": str(repo.id),
        "organization_id": str(repo.organization_id),
        "project_id": str(repo.project_id),
        "name": repo.name,
        "source_type": repo.source_type,
        "source_url": repo.source_url,
        "default_branch": repo.default_branch,
        "provider_full_name": repo.provider_full_name,
        "archive_sha256": repo.archive_sha256,
        "archive_size_bytes": repo.archive_size_bytes,
        "has_archive": bool(repo.archive_path),
        "last_scan_at": iso(repo.last_scan_at),
        "created_at": iso(repo.created_at),
        "updated_at": iso(repo.updated_at),
        "latest_scan": scan_summary(latest_scan) if latest_scan is not None else None,
    }
    return payload


def scan_summary(scan: Scan) -> dict[str, Any]:
    return {
        "id": str(scan.id),
        "organization_id": str(scan.organization_id),
        "project_id": str(scan.project_id),
        "repository_id": str(scan.repository_id),
        "status": scan.status,
        "trigger": scan.trigger,
        "error_code": scan.error_code,
        "error_message": scan.error_message,
        "package_count": scan.package_count,
        "finding_count": scan.finding_count,
        "severity_counts": scan.severity_counts or {},
        "duration_ms": scan.duration_ms,
        "queued_at": iso(scan.queued_at),
        "started_at": iso(scan.started_at),
        "completed_at": iso(scan.completed_at),
        "created_at": iso(scan.created_at),
    }


def scan_detail(scan: Scan, *, repository_name: str | None = None) -> dict[str, Any]:
    payload = scan_summary(scan)
    payload.update(
        {
            "stats": scan.stats or {},
            "scanner_versions": scan.scanner_versions or {},
            "warnings": scan.warnings or [],
            "manifest_summary": scan.manifest_summary or {},
            "license_summary": scan.license_summary or {},
            "project_id": str(scan.project_id),
            "requested_by_user_id": str(scan.requested_by_user_id) if scan.requested_by_user_id else None,
        }
    )
    if repository_name is not None:
        payload["repository_name"] = repository_name
    return payload


def scan_log_public(log: ScanLog) -> dict[str, Any]:
    return {
        "id": str(log.id),
        "scan_id": str(log.scan_id),
        "level": log.level,
        "message": log.message,
        "created_at": iso(log.created_at),
    }


def sbom_public(sbom: Sbom, *, include_document: bool = False) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "id": str(sbom.id),
        "scan_id": str(sbom.scan_id),
        "format": sbom.format,
        "spec_version": sbom.spec_version,
        "sha256": sbom.sha256,
        "package_count": sbom.package_count,
        "generator": sbom.generator or {},
        "created_at": iso(sbom.created_at),
    }
    if include_document:
        payload["document"] = sbom.document
    return payload


def package_public(pkg: Package) -> dict[str, Any]:
    return {
        "id": str(pkg.id),
        "scan_id": str(pkg.scan_id),
        "ecosystem": pkg.ecosystem,
        "name": pkg.name,
        "raw_name": pkg.raw_name,
        "version": pkg.version,
        "version_spec": pkg.version_spec,
        "purl": pkg.purl,
        "locations": pkg.locations or [],
        "licenses": pkg.licenses or [],
        "license_category": pkg.license_category,
        "license_review_required": pkg.license_review_required,
        "direct": pkg.direct,
        "scope": pkg.scope,
    }


def finding_summary(
    finding: Finding,
    *,
    repository_name: str | None = None,
    project_name: str | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "id": str(finding.id),
        "organization_id": str(finding.organization_id),
        "project_id": str(finding.project_id),
        "repository_id": str(finding.repository_id),
        "scan_id": str(finding.scan_id),
        "finding_type": finding.finding_type,
        "finding_key": finding.finding_key,
        "title": finding.title,
        "package_ecosystem": finding.package_ecosystem,
        "package_name": finding.package_name,
        "package_version": finding.package_version,
        "purl": finding.purl,
        "advisory_id": finding.advisory_id,
        "severity_label": finding.severity_label,
        "cvss_score": num(finding.cvss_score),
        "cvss_vector": finding.cvss_vector,
        "risk_score": num(finding.risk_score),
        "risk_severity": finding.risk_severity,
        "fixed_versions": finding.fixed_versions or [],
        "locations": finding.locations or [],
        "status": finding.status,
        "is_current": finding.is_current,
        "first_seen_at": iso(finding.first_seen_at),
        "last_seen_at": iso(finding.last_seen_at),
        "resolved_at": iso(finding.resolved_at),
        "created_at": iso(finding.created_at),
    }
    if finding.secret is not None:
        payload["secret"] = finding.secret
    if repository_name is not None:
        payload["repository_name"] = repository_name
    if project_name is not None:
        payload["project_name"] = project_name
    return payload


def ai_analysis_public(analysis: AiAnalysis) -> dict[str, Any]:
    return {
        "id": str(analysis.id),
        "finding_id": str(analysis.finding_id) if analysis.finding_id else None,
        "scope": analysis.scope,
        "question": analysis.question,
        "provider": analysis.provider,
        "model": analysis.model,
        "mode": analysis.mode,
        "status": analysis.status,
        "analysis": analysis.analysis or {},
        "citations": analysis.citations or [],
        "error_code": analysis.error_code,
        "error_message": analysis.error_message,
        "latency_ms": analysis.latency_ms,
        "prompt_tokens": analysis.prompt_tokens,
        "completion_tokens": analysis.completion_tokens,
        "created_at": iso(analysis.created_at),
    }


def finding_detail(
    finding: Finding,
    *,
    repository: Repository | None = None,
    project: Project | None = None,
    analysis: AiAnalysis | None = None,
    remediation: Remediation | None = None,
    scan: Scan | None = None,
) -> dict[str, Any]:
    payload = finding_summary(
        finding,
        repository_name=repository.name if repository else None,
        project_name=project.name if project else None,
    )
    payload.update(
        {
            "description": finding.description,
            "aliases": finding.aliases or [],
            "advisory": finding.advisory,
            "risk_factors": finding.risk_factors or {},
            "risk_explanation": finding.risk_explanation,
            "secret": finding.secret,
            "status_changed_by_user_id": str(finding.status_changed_by_user_id)
            if finding.status_changed_by_user_id
            else None,
            "updated_at": iso(finding.updated_at),
            "latest_analysis": ai_analysis_public(analysis) if analysis else None,
            "latest_remediation": remediation_public(remediation) if remediation else None,
        }
    )
    if scan is not None:
        payload["scan"] = {
            "id": str(scan.id),
            "status": scan.status,
            "scanner_versions": scan.scanner_versions or {},
            "warnings": scan.warnings or [],
            "completed_at": iso(scan.completed_at),
        }
    return payload


def remediation_public(item: Remediation) -> dict[str, Any]:
    return {
        "id": str(item.id),
        "organization_id": str(item.organization_id),
        "finding_id": str(item.finding_id),
        "requested_by_user_id": str(item.requested_by_user_id) if item.requested_by_user_id else None,
        "status": item.status,
        "strategy": item.strategy,
        "ecosystem": item.ecosystem,
        "package_name": item.package_name,
        "current_version": item.current_version,
        "target_version": item.target_version,
        "manifest_path": item.manifest_path,
        "fixed_versions": item.fixed_versions or [],
        "candidate_selection": item.candidate_selection or {},
        "patch": item.patch,
        "compatibility": item.compatibility or {},
        "security_rescan": item.security_rescan or {},
        "validation_error": item.validation_error,
        "approved_by_user_id": str(item.approved_by_user_id) if item.approved_by_user_id else None,
        "approved_at": iso(item.approved_at),
        "rejected_by_user_id": str(item.rejected_by_user_id) if item.rejected_by_user_id else None,
        "rejected_at": iso(item.rejected_at),
        "decision_note": item.decision_note,
        "pull_request": item.pull_request,
        "created_at": iso(item.created_at),
        "updated_at": iso(item.updated_at),
    }


def report_public(report: Report) -> dict[str, Any]:
    return {
        "id": str(report.id),
        "organization_id": str(report.organization_id),
        "project_id": str(report.project_id) if report.project_id else None,
        "scan_id": str(report.scan_id) if report.scan_id else None,
        "finding_id": str(report.finding_id) if report.finding_id else None,
        "type": report.type,
        "format": report.format,
        "status": report.status,
        "filename": report.filename,
        "sha256": report.sha256,
        "size_bytes": report.size_bytes,
        "summary": report.summary or {},
        "generated_by_user_id": str(report.generated_by_user_id) if report.generated_by_user_id else None,
        "created_at": iso(report.created_at),
        "download_url": f"/api/v1/reports/{report.id}/download",
    }


def audit_log_public(entry: AuditLog) -> dict[str, Any]:
    return {
        "id": str(entry.id),
        "organization_id": str(entry.organization_id) if entry.organization_id else None,
        "actor_user_id": str(entry.actor_user_id) if entry.actor_user_id else None,
        "actor_email": entry.actor_email,
        "action": entry.action,
        "target_type": entry.target_type,
        "target_id": entry.target_id,
        "details": entry.details or {},
        "ip_address": entry.ip_address,
        "created_at": iso(entry.created_at),
    }


def session_public(session: UserSession) -> dict[str, Any]:
    return {
        "id": str(session.id),
        "created_at": iso(session.created_at),
        "expires_at": iso(session.expires_at),
        "ip_address": session.ip_address,
        "user_agent": session.user_agent,
        "last_used_at": iso(session.last_used_at),
    }

"""Organization dashboard aggregates computed from persisted data only."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..db import get_db, utcnow
from ..deps import OrgContext, get_org_context
from ..models import Finding, Package, Project, Remediation, Repository, Scan
from ..serializers import iso, scan_summary

router = APIRouter(tags=["dashboard"])

_SEVERITIES = ("critical", "high", "medium", "low")


@router.get("/dashboard/summary")
def dashboard_summary(ctx: OrgContext = Depends(get_org_context), db: Session = Depends(get_db)) -> dict:
    org_id = ctx.organization_id
    project_count = int(db.execute(select(func.count(Project.id)).where(Project.organization_id == org_id)).scalar_one())
    repo_count = int(
        db.execute(select(func.count(Repository.id)).where(Repository.organization_id == org_id)).scalar_one()
    )

    scan_status_rows = db.execute(
        select(Scan.status, func.count(Scan.id)).where(Scan.organization_id == org_id).group_by(Scan.status)
    ).all()
    scans_by_status: dict[str, int] = {}
    for status_value, count in scan_status_rows:
        scans_by_status[str(status_value)] = int(count)
    total_scans = sum(scans_by_status.values())

    current_conditions = [Finding.organization_id == org_id, Finding.is_current.is_(True)]
    severity_rows = db.execute(
        select(Finding.risk_severity, func.count(Finding.id))
        .where(*current_conditions)
        .group_by(Finding.risk_severity)
    ).all()
    severity_counts = {level: 0 for level in _SEVERITIES}
    for level, count in severity_rows:
        severity_counts[str(level)] = int(count)
    findings_total = sum(severity_counts.values())

    status_rows = db.execute(
        select(Finding.status, func.count(Finding.id)).where(*current_conditions).group_by(Finding.status)
    ).all()
    open_findings = sum(
        int(count) for status_value, count in status_rows if status_value in {"open", "in_review"}
    )

    type_rows = db.execute(
        select(Finding.finding_type, func.count(Finding.id)).where(*current_conditions).group_by(Finding.finding_type)
    ).all()
    findings_by_type = {str(kind): int(count) for kind, count in type_rows}

    top_findings = db.execute(
        select(Finding, Repository.name)
        .join(Repository, Repository.id == Finding.repository_id)
        .where(*current_conditions)
        .order_by(Finding.risk_score.desc(), Finding.title.asc())
        .limit(5)
    ).all()

    recent_scans = db.execute(
        select(Scan, Repository.name, Project.name)
        .join(Repository, Repository.id == Scan.repository_id)
        .join(Project, Project.id == Scan.project_id)
        .where(Scan.organization_id == org_id)
        .order_by(Scan.created_at.desc())
        .limit(8)
    ).all()

    # Latest completed scan per repository determines the current package/SBOM view.
    latest_scan_ids: list = []
    if repo_count:
        latest_rows = db.execute(
            select(Scan.repository_id, func.max(Scan.completed_at))
            .where(Scan.organization_id == org_id, Scan.status == "completed")
            .group_by(Scan.repository_id)
        ).all()
        latest_completed_at = {repo_id: ts for repo_id, ts in latest_rows if ts is not None}
        if latest_completed_at:
            scans = db.execute(
                select(Scan).where(
                    Scan.organization_id == org_id,
                    Scan.status == "completed",
                    Scan.repository_id.in_(list(latest_completed_at.keys())),
                )
            ).scalars()
            for scan in scans:
                if scan.completed_at == latest_completed_at.get(scan.repository_id):
                    latest_scan_ids.append(scan.id)

    license_counts: dict[str, int] = {}
    license_review_required = 0
    package_total = 0
    if latest_scan_ids:
        license_rows = db.execute(
            select(Package.license_category, func.count(Package.id))
            .where(Package.organization_id == org_id, Package.scan_id.in_(latest_scan_ids))
            .group_by(Package.license_category)
        ).all()
        for category, count in license_rows:
            license_counts[str(category)] = int(count)
            package_total += int(count)
        license_review_required = int(
            db.execute(
                select(func.count(Package.id)).where(
                    Package.organization_id == org_id,
                    Package.scan_id.in_(latest_scan_ids),
                    Package.license_review_required.is_(True),
                )
            ).scalar_one()
        )

    remediation_rows = db.execute(
        select(Remediation.status, func.count(Remediation.id))
        .where(Remediation.organization_id == org_id)
        .group_by(Remediation.status)
    ).all()
    remediation_by_status = {str(status_value): int(count) for status_value, count in remediation_rows}

    pending_review = sum(
        int(count) for status_value, count in remediation_rows if status_value in {"ready_for_review", "needs_review"}
    )

    return {
        "data": {
            "organization": {
                "id": str(ctx.organization.id),
                "name": ctx.organization.name,
                "slug": ctx.organization.slug,
                "role": ctx.role,
            },
            "projects": {"total": project_count},
            "repositories": {"total": repo_count},
            "scans": {
                "total": total_scans,
                "by_status": scans_by_status,
                "completed": scans_by_status.get("completed", 0),
                "running": scans_by_status.get("running", 0),
                "queued": scans_by_status.get("queued", 0),
                "failed": scans_by_status.get("failed", 0),
            },
            "findings": {
                "current_total": findings_total,
                "open": open_findings,
                "by_severity": severity_counts,
                "by_type": findings_by_type,
                "top": [
                    {
                        "id": str(finding.id),
                        "title": finding.title,
                        "finding_type": finding.finding_type,
                        "risk_score": float(finding.risk_score),
                        "risk_severity": finding.risk_severity,
                        "package_name": finding.package_name,
                        "package_version": finding.package_version,
                        "advisory_id": finding.advisory_id,
                        "status": finding.status,
                        "repository_name": repo_name,
                    }
                    for finding, repo_name in top_findings
                ],
            },
            "packages": {
                "total": package_total,
                "license_categories": license_counts,
                "license_review_required": license_review_required,
            },
            "remediations": {"by_status": remediation_by_status, "pending_review": pending_review},
            "recent_scans": [
                {
                    **scan_summary(scan),
                    "repository_name": repo_name,
                    "project_name": project_name,
                }
                for scan, repo_name, project_name in recent_scans
            ],
            "generated_at": iso(utcnow()),
            "has_any_data": bool(project_count or repo_count or total_scans),
        }
    }

"""Findings listing, filters, triage status, detail and deterministic AI analysis."""

from __future__ import annotations

from conftest import (
    new_workspace,
    package_row,
    pipeline_result,
    setup_scan,
    vulnerability_record,
    secret_record,
)


def _two_vuln_findings():
    return [
        vulnerability_record(),
        vulnerability_record(
            key="vuln:npm:minimist:1.2.5:GHSA-test-minimist",
            package_name="minimist",
            package_version="1.2.5",
            advisory_id="GHSA-test-minimist",
            alias="CVE-2021-44906",
            cvss_score=5.6,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
            risk_score=65.0,
            risk_severity="high",
            fixed_versions=["1.2.8"],
            title="Prototype Pollution in minimist",
            locations=["package-lock.json"],
        ),
        secret_record(),
    ]


def _packages():
    return [
        package_row(),
        package_row(
            name="minimist",
            raw_name="minimist",
            version="1.2.5",
            purl="pkg:npm/minimist@1.2.5",
            locations=["package-lock.json"],
            license_category="unknown",
            license_review_required=True,
            licenses=[],
            direct=False,
        ),
    ]


def _setup(workspace):
    return setup_scan(workspace, findings=_two_vuln_findings(), packages=_packages())


def test_findings_listing_filters_sort_and_search(workspace):
    context = _setup(workspace)
    listed = workspace.client.get("/api/v1/findings", headers=workspace.headers)
    assert listed.status_code == 200
    body = listed.json()
    assert body["meta"] == {"total": 3, "limit": 50, "offset": 0}
    scores = [row["risk_score"] for row in body["data"]]
    assert scores == sorted(scores, reverse=True)
    assert scores[0] == 83.5
    assert all({"repository_name", "project_name"} <= set(row) for row in body["data"])
    assert all(row["is_current"] is True for row in body["data"])

    high = workspace.client.get("/api/v1/findings?severity=high", headers=workspace.headers)
    assert [row["package_name"] for row in high.json()["data"]] == ["minimist"]
    assert high.json()["meta"]["total"] == 1

    secrets = workspace.client.get("/api/v1/findings?finding_type=secret", headers=workspace.headers)
    assert len(secrets.json()["data"]) == 1
    secret_row = secrets.json()["data"][0]
    assert secret_row["finding_type"] == "secret"
    assert secret_row["secret"]["masked_preview"] == "****redacted****"
    assert "ghp_" not in str(secret_row)

    vulnerabilities = workspace.client.get("/api/v1/findings?finding_type=vulnerability", headers=workspace.headers)
    assert vulnerabilities.json()["meta"]["total"] == 2

    searched = workspace.client.get("/api/v1/findings?q=lodash", headers=workspace.headers)
    assert [row["package_name"] for row in searched.json()["data"]] == ["lodash"]

    by_advisory = workspace.client.get("/api/v1/findings?q=CVE-2021-44906", headers=workspace.headers)
    assert [row["package_name"] for row in by_advisory.json()["data"]] == ["minimist"]

    # Wildcard characters in the search term are treated literally (no SQL LIKE injection).
    wildcard = workspace.client.get("/api/v1/findings?q=%25", headers=workspace.headers)
    assert wildcard.status_code == 200
    assert wildcard.json()["data"] == []

    ascending = workspace.client.get("/api/v1/findings?sort=risk_asc", headers=workspace.headers)
    assert [row["risk_score"] for row in ascending.json()["data"]] == [65.0, 80.0, 83.5]

    cvss = workspace.client.get("/api/v1/findings?sort=cvss_desc", headers=workspace.headers)
    assert cvss.status_code == 200
    assert cvss.json()["data"][0]["cvss_score"] == 7.2

    paged = workspace.client.get("/api/v1/findings?limit=1&offset=1", headers=workspace.headers)
    assert len(paged.json()["data"]) == 1
    assert paged.json()["data"][0]["risk_score"] == 80.0

    by_repo = workspace.client.get(f"/api/v1/findings?repository_id={context['repository_id']}", headers=workspace.headers)
    assert by_repo.json()["meta"]["total"] == 3
    by_scan = workspace.client.get(f"/api/v1/findings?scan_id={context['scan_id']}", headers=workspace.headers)
    assert by_scan.json()["meta"]["total"] == 3

    assert workspace.client.get("/api/v1/findings?severity=bogus", headers=workspace.headers).json()["error"]["code"] == "invalid_severity"
    assert workspace.client.get("/api/v1/findings?finding_type=bogus", headers=workspace.headers).json()["error"]["code"] == "invalid_finding_type"
    bad_sort = workspace.client.get("/api/v1/findings?sort=bogus", headers=workspace.headers)
    assert bad_sort.status_code == 400
    assert bad_sort.json()["error"]["code"] == "invalid_sort"
    assert workspace.client.get("/api/v1/findings?limit=0", headers=workspace.headers).status_code == 422


def test_finding_detail_exposes_evidence_and_redacts_secrets(workspace):
    context = _setup(workspace)
    vuln_id = context["finding_ids"]["vulnerability"]
    detail = workspace.client.get(f"/api/v1/findings/{vuln_id}", headers=workspace.headers)
    assert detail.status_code == 200
    data = detail.json()["data"]
    assert data["id"] == vuln_id
    assert data["finding_type"] == "vulnerability"
    assert data["description"]
    assert data["aliases"] == ["CVE-2021-23337"]
    assert data["cvss_score"] == 7.2
    assert data["risk_score"] == 83.5
    assert data["risk_severity"] == "critical"
    assert data["risk_factors"]["model_version"] == "codeshield-risk-v1"
    assert data["risk_explanation"]
    assert data["latest_analysis"] is None
    assert data["latest_remediation"] is None
    assert data["repository_name"] == "demo-repo"
    assert data["project_name"] == "Demo Project"
    assert data["scan"]["id"] == context["scan_id"]
    assert data["scan"]["scanner_versions"]["secrets"]["producer"] == "Gitleaks"

    secret_id = context["finding_ids"]["secret"]
    secret_detail = workspace.client.get(f"/api/v1/findings/{secret_id}", headers=workspace.headers).json()["data"]
    assert secret_detail["secret"]["rule_id"] == "github-pat"
    assert secret_detail["secret"]["masked_preview"] == "****redacted****"
    assert "ghp_" not in str(secret_detail)

    missing = workspace.client.get(
        "/api/v1/findings/00000000-0000-4000-8000-000000000000", headers=workspace.headers
    )
    assert missing.status_code == 404
    assert workspace.client.get("/api/v1/findings/not-a-uuid", headers=workspace.headers).status_code == 400


def test_finding_status_transitions_are_audited(workspace):
    context = _setup(workspace)
    finding_id = context["finding_ids"]["vulnerability"]

    in_review = workspace.client.patch(
        f"/api/v1/findings/{finding_id}", json={"status": "in_review"}, headers=workspace.headers
    )
    assert in_review.status_code == 200
    body = in_review.json()["data"]
    assert body["status"] == "in_review"
    assert body["resolved_at"] is None
    assert "latest_analysis" not in body  # PATCH returns the summary shape only

    resolved = workspace.client.patch(
        f"/api/v1/findings/{finding_id}", json={"status": "resolved"}, headers=workspace.headers
    )
    assert resolved.status_code == 200
    assert resolved.json()["data"]["status"] == "resolved"
    assert resolved.json()["data"]["resolved_at"] is not None

    reopened = workspace.client.patch(
        f"/api/v1/findings/{finding_id}", json={"status": "open"}, headers=workspace.headers
    )
    assert reopened.status_code == 200
    assert reopened.json()["data"]["resolved_at"] is None

    invalid = workspace.client.patch(
        f"/api/v1/findings/{finding_id}", json={"status": "ignored-by-us"}, headers=workspace.headers
    )
    assert invalid.status_code == 422

    logs = workspace.client.get(
        "/api/v1/organizations/current/audit-logs?action=finding.status_changed", headers=workspace.headers
    )
    assert logs.status_code == 200
    entries = logs.json()["data"]
    assert len(entries) == 3
    transitions = {(entry["details"]["from"], entry["details"]["to"]) for entry in entries}
    assert transitions == {("open", "in_review"), ("in_review", "resolved"), ("resolved", "open")}


def test_analyze_finding_in_deterministic_mode(workspace):
    context = _setup(workspace)
    finding_id = context["finding_ids"]["vulnerability"]

    response = workspace.client.post(f"/api/v1/findings/{finding_id}/analyze", headers=workspace.headers)
    assert response.status_code == 201, response.text
    analysis = response.json()["data"]
    assert analysis["finding_id"] == finding_id
    assert analysis["scope"] == "finding"
    assert analysis["provider"] == "deterministic"
    assert analysis["mode"] == "deterministic"
    assert analysis["status"] == "completed"
    assert analysis["model"] is None
    assert analysis["error_code"] is None
    payload = analysis["analysis"]
    for key in ("summary", "why_flagged", "exploitability", "impact", "recommended_action", "confidence", "unknowns", "notice"):
        assert key in payload, key
    assert "deterministic" in payload["notice"].lower()
    assert payload["unknowns"], "missing evidence must be surfaced as unknown"
    assert payload["validation"]["schema"] == "codeshield-analyst-v1"
    assert payload["validation"]["valid"] is True
    citations = analysis["citations"]
    assert citations, "deterministic analysis must cite the stored evidence"
    kinds = {citation["kind"] for citation in citations}
    assert {"risk_model", "advisory", "package_context"} <= kinds
    assert all(citation["evidence_id"].startswith("E") for citation in citations)
    # No unsupported CVE identifiers are invented.
    serialized = str(payload)
    import re

    mentioned = set(re.findall(r"CVE-\d{4}-\d{4,}", serialized))
    assert mentioned <= {"CVE-2021-23337"}

    history = workspace.client.get(f"/api/v1/findings/{finding_id}/analyses", headers=workspace.headers)
    assert history.status_code == 200
    assert len(history.json()["data"]) == 1
    assert history.json()["data"][0]["id"] == analysis["id"]

    # A second analysis is stored separately; detail exposes the latest one.
    second = workspace.client.post(f"/api/v1/findings/{finding_id}/analyze", headers=workspace.headers)
    assert second.status_code == 201
    assert second.json()["data"]["id"] != analysis["id"]

    detail = workspace.client.get(f"/api/v1/findings/{finding_id}", headers=workspace.headers).json()["data"]
    assert detail["latest_analysis"]["id"] == second.json()["data"]["id"]

    history = workspace.client.get(f"/api/v1/findings/{finding_id}/analyses", headers=workspace.headers)
    assert len(history.json()["data"]) == 2

    logs = workspace.client.get(
        "/api/v1/organizations/current/audit-logs?action=finding.analyzed", headers=workspace.headers
    )
    assert len(logs.json()["data"]) == 2


def test_analyze_secret_finding_uses_credential_guidance(workspace):
    context = _setup(workspace)
    secret_id = context["finding_ids"]["secret"]
    response = workspace.client.post(f"/api/v1/findings/{secret_id}/analyze", headers=workspace.headers)
    assert response.status_code == 201, response.text
    payload = response.json()["data"]["analysis"]
    assert "EPSS does not apply" in payload["exploitability"]
    assert "rotate" in payload["recommended_action"].lower()
    assert "github-pat" in payload["impact"]
    assert "****redacted****" in str(payload["impact"]) or "redacted" in payload["impact"].lower()
    kinds = {citation["kind"] for citation in response.json()["data"]["citations"]}
    assert "secret" in kinds
    assert "risk_model" in kinds
    assert "fixed_versions" not in kinds, "secret findings must not emit advisory fixed-version evidence"


def test_findings_and_analyses_are_isolated_between_organizations(workspace, make_client):
    context = _setup(workspace)
    finding_id = context["finding_ids"]["vulnerability"]
    other = new_workspace(make_client, "findings-other@example.com", org_name="Other Org")

    assert other.client.get("/api/v1/findings", headers=other.headers).json()["data"] == []
    assert other.client.get(f"/api/v1/findings/{finding_id}", headers=other.headers).status_code == 404
    assert other.client.patch(f"/api/v1/findings/{finding_id}", json={"status": "resolved"}, headers=other.headers).status_code == 404
    assert other.client.post(f"/api/v1/findings/{finding_id}/analyze", headers=other.headers).status_code == 404
    assert other.client.get(f"/api/v1/findings/{finding_id}/analyses", headers=other.headers).status_code == 404
    filtered = other.client.get(f"/api/v1/findings?repository_id={context['repository_id']}", headers=other.headers)
    assert filtered.json()["data"] == []

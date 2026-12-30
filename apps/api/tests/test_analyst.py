"""Evidence-grounded analyst status, queries, history and scope validation."""

from __future__ import annotations

from conftest import new_workspace, setup_scan


def _setup(workspace):
    return setup_scan(workspace)


def test_analyst_status_reports_deterministic_mode(workspace):
    response = workspace.client.get("/api/v1/analyst/status", headers=workspace.headers)
    assert response.status_code == 200
    data = response.json()["data"]
    assert data["llm_configured"] is False
    assert data["provider"] == "deterministic"
    assert data["configured_provider"] == "none"
    assert data["model"] is None
    assert data["mode"] == "deterministic"
    assert "deterministic" in data["notice"].lower()


def test_analyst_query_matches_findings_with_evidence_map(workspace):
    context = _setup(workspace)
    response = workspace.client.post(
        "/api/v1/analyst/query",
        json={"question": "Which lodash findings are the most urgent?"},
        headers=workspace.headers,
    )
    assert response.status_code == 201, response.text
    data = response.json()["data"]
    assert data["scope"] == "organization"
    assert data["provider"] == "deterministic"
    assert data["mode"] == "deterministic"
    assert data["status"] == "completed"
    assert data["question"] == "Which lodash findings are the most urgent?"
    assert data["citations"], "answer must cite matched findings"
    evidence_map = data["evidence_map"]
    assert evidence_map, "the UI needs the evidence map to link citations back to findings"
    first = next(iter(evidence_map.values()))
    assert first["finding_id"] == context["finding_ids"]["vulnerability"]
    assert "lodash" in data["analysis"]["summary"].lower()
    assert "deterministic" in data["analysis"]["notice"].lower()

    logs = workspace.client.get(
        "/api/v1/organizations/current/audit-logs?action=analyst.queried", headers=workspace.headers
    )
    assert logs.status_code == 200
    assert len(logs.json()["data"]) == 1
    assert logs.json()["data"][0]["details"]["matched_findings"] == len(evidence_map)


def test_analyst_query_scopes_project_and_finding(workspace):
    context = _setup(workspace)
    project_query = workspace.client.post(
        "/api/v1/analyst/query",
        json={"question": "Summarize supply chain risk in this project", "project_id": context["project_id"]},
        headers=workspace.headers,
    )
    assert project_query.status_code == 201, project_query.text
    assert project_query.json()["data"]["scope"] == "project"
    assert project_query.json()["data"]["evidence_map"]

    finding_id = context["finding_ids"]["secret"]
    finding_query = workspace.client.post(
        "/api/v1/analyst/query",
        json={"question": "What should we do about this credential?", "finding_id": finding_id},
        headers=workspace.headers,
    )
    assert finding_query.status_code == 201, finding_query.text
    finding_data = finding_query.json()["data"]
    assert finding_data["scope"] == "finding"
    assert finding_data["finding_id"] == finding_id
    assert list(finding_data["evidence_map"].values())[0]["finding_id"] == finding_id


def test_analyst_query_without_matching_findings_does_not_invent(workspace):
    _setup(workspace)
    response = workspace.client.post(
        "/api/v1/analyst/query",
        json={"question": "Tell me about zzzznonexistentpackage"},
        headers=workspace.headers,
    )
    assert response.status_code == 201, response.text
    data = response.json()["data"]
    assert data["evidence_map"] == {}
    assert data["citations"] == []
    assert "no current findings" in data["analysis"]["summary"].lower()
    assert data["analysis"]["confidence"] == "high"


def test_analyst_query_validation_and_not_found(workspace, make_client):
    context = _setup(workspace)

    too_short = workspace.client.post("/api/v1/analyst/query", json={"question": "hi"}, headers=workspace.headers)
    assert too_short.status_code == 422

    too_long = workspace.client.post(
        "/api/v1/analyst/query", json={"question": "x" * 501}, headers=workspace.headers
    )
    assert too_long.status_code == 422

    extra = workspace.client.post(
        "/api/v1/analyst/query",
        json={"question": "Which findings matter?", "unexpected": True},
        headers=workspace.headers,
    )
    assert extra.status_code == 422

    unknown_project = workspace.client.post(
        "/api/v1/analyst/query",
        json={"question": "Which findings matter?", "project_id": "00000000-0000-4000-8000-000000000000"},
        headers=workspace.headers,
    )
    assert unknown_project.status_code == 404
    assert unknown_project.json()["error"]["code"] == "not_found"

    unknown_finding = workspace.client.post(
        "/api/v1/analyst/query",
        json={"question": "Which findings matter?", "finding_id": "00000000-0000-4000-8000-000000000000"},
        headers=workspace.headers,
    )
    assert unknown_finding.status_code == 404

    other = new_workspace(make_client, "analyst-other@example.com", org_name="Other Org")
    cross_project = other.client.post(
        "/api/v1/analyst/query",
        json={"question": "Which findings matter?", "project_id": context["project_id"]},
        headers=other.headers,
    )
    assert cross_project.status_code == 404
    cross_finding = other.client.post(
        "/api/v1/analyst/query",
        json={"question": "Which findings matter?", "finding_id": context["finding_ids"]["vulnerability"]},
        headers=other.headers,
    )
    assert cross_finding.status_code == 404


def test_analyst_history_filters_by_scope_and_org(workspace, make_client):
    context = _setup(workspace)
    workspace.client.post(
        "/api/v1/analyst/query",
        json={"question": "Which lodash findings are urgent?"},
        headers=workspace.headers,
    )
    workspace.client.post(
        "/api/v1/analyst/query",
        json={"question": "Explain this finding", "finding_id": context["finding_ids"]["vulnerability"]},
        headers=workspace.headers,
    )

    all_history = workspace.client.get("/api/v1/analyst/history", headers=workspace.headers)
    assert all_history.status_code == 200
    assert len(all_history.json()["data"]) == 2
    assert all("evidence_map" not in row for row in all_history.json()["data"])

    finding_history = workspace.client.get("/api/v1/analyst/history?scope=finding", headers=workspace.headers)
    assert len(finding_history.json()["data"]) == 1
    assert finding_history.json()["data"][0]["scope"] == "finding"

    other = new_workspace(make_client, "analyst-history-other@example.com", org_name="Other Org")
    assert other.client.get("/api/v1/analyst/history", headers=other.headers).json()["data"] == []


def test_gemini_provider_uses_private_key_header_and_parses_response():
    import httpx

    from codeshield_api.analyst import call_llm
    from codeshield_api.config import Settings

    captured = {}

    def handler(request):
        captured["url"] = str(request.url)
        captured["headers"] = request.headers
        captured["body"] = request.read().decode("utf-8")
        return httpx.Response(
            200,
            json={
                "modelVersion": "gemini-test-model",
                "candidates": [{"content": {"parts": [{"text": '{"summary":"ok"}'}]}}],
                "usageMetadata": {"promptTokenCount": 12, "candidatesTokenCount": 5},
            },
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    settings = Settings(
        jwt_secret="x" * 40,
        encryption_key="x" * 40,
        llm_provider="gemini",
        llm_api_key="unit-test-secret",
        llm_model="gemini-test-model",
    )
    result = call_llm(settings, system="system", user="user", client=client)

    assert captured["url"].endswith("/models/gemini-test-model:generateContent")
    assert captured["headers"]["x-goog-api-key"] == "unit-test-secret"
    assert "unit-test-secret" not in captured["url"]
    assert result.text == '{"summary":"ok"}'
    assert result.prompt_tokens == 12
    assert result.completion_tokens == 5
    client.close()


def test_gemini_provider_requires_key_and_model():
    from codeshield_api.config import Settings

    settings = Settings(
        jwt_secret="x" * 40,
        encryption_key="x" * 40,
        llm_provider="gemini",
        llm_api_key=None,
        llm_model="gemini-test-model",
    )
    assert settings.llm_configured is False

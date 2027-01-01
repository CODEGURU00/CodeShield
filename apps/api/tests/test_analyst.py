"""Evidence-grounded analyst status, queries, history and scope validation."""

from __future__ import annotations

import json
import uuid

import pytest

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


def _analyst_settings(**overrides):
    from codeshield_api.config import Settings

    values = {
        "jwt_secret": "x" * 40,
        "encryption_key": "x" * 40,
        "llm_provider": "gemini",
        "llm_api_key": "unit-test-key",
        "llm_model": "gemini-test-model",
        "llm_base_url": "https://llm.example.test",
    }
    values.update(overrides)
    return Settings(**values)


def _sample_evidence():
    from codeshield_api.analyst import EvidenceItem

    return [
        EvidenceItem(
            id="E1",
            kind="advisory",
            title="GHSA-test-lodash",
            content="Advisory ID: GHSA-test-lodash\nAliases: CVE-2021-23337\nSummary: test",
            source="osv.dev",
        )
    ]


def _model_output(**overrides):
    payload = {
        "summary": "CVE-2021-23337 affects the pinned package.",
        "why_flagged": "The deterministic risk score is recorded in the evidence.",
        "exploitability": "No proof of exploitation is present in the evidence.",
        "impact": "The package is referenced by the repository manifest.",
        "recommended_action": "Review the advisory and upgrade or mitigate.",
        "confidence": "high",
        "unknowns": [],
        "citations": [{"evidence_id": "e1", "note": "advisory snapshot"}],
    }
    payload.update(overrides)
    return json.dumps(payload)


def test_validate_analyst_output_accepts_grounded_output_and_normalizes_citations():
    from codeshield_api.analyst import validate_analyst_output

    analysis, citations, issues = validate_analyst_output(_model_output(), _sample_evidence())
    assert analysis["validation"]["valid"] is True
    assert issues == []
    assert citations == [
        {
            "evidence_id": "E1",
            "kind": "advisory",
            "title": "GHSA-test-lodash",
            "source": "osv.dev",
            "url": None,
            "note": "advisory snapshot",
        }
    ]


def test_validate_analyst_output_rejects_citations_to_unknown_evidence():
    from codeshield_api.analyst import AnalystError, validate_analyst_output

    output = _model_output(citations=[{"evidence_id": "E9", "note": "invented"}])
    with pytest.raises(AnalystError) as excinfo:
        validate_analyst_output(output, _sample_evidence())
    assert excinfo.value.code == "AI_CITATIONS_INVALID"
    assert "E9" in excinfo.value.message


def test_validate_analyst_output_rejects_ungrounded_identifiers_and_schema_errors():
    from codeshield_api.analyst import AnalystError, validate_analyst_output

    with pytest.raises(AnalystError) as ungrounded:
        validate_analyst_output(_model_output(summary="CVE-2099-9999 is actively exploited."), _sample_evidence())
    assert ungrounded.value.code == "AI_UNGROUNDED_IDENTIFIERS"

    with pytest.raises(AnalystError) as schema:
        validate_analyst_output(json.dumps({"summary": "only a summary"}), _sample_evidence())
    assert schema.value.code == "AI_SCHEMA_INVALID"


def test_post_json_retries_retryable_errors_then_succeeds(monkeypatch):
    import httpx
    from codeshield_api.analyst import _post_json

    calls = {"count": 0}

    def handler(request):
        calls["count"] += 1
        if calls["count"] < 3:
            return httpx.Response(503, headers={"retry-after": "0"})
        return httpx.Response(200, json={"ok": True})

    sleeps = []
    monkeypatch.setattr("codeshield_api.analyst.time.sleep", lambda seconds: sleeps.append(seconds))
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        payload = _post_json(client, "https://llm.example.test/chat", headers={}, body={})
    assert payload == {"ok": True}
    assert calls["count"] == 3
    assert sleeps == []


def test_post_json_raises_after_retry_budget(monkeypatch):
    import httpx
    from codeshield_api.analyst import AnalystError, _post_json

    calls = {"count": 0}

    def handler(request):
        calls["count"] += 1
        return httpx.Response(429)

    sleeps = []
    monkeypatch.setattr("codeshield_api.analyst.time.sleep", lambda seconds: sleeps.append(seconds))
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(AnalystError) as excinfo:
            _post_json(client, "https://llm.example.test/chat", headers={}, body={})
    assert excinfo.value.code == "LLM_HTTP_ERROR"
    assert calls["count"] == 3
    assert len(sleeps) == 2


def test_post_json_does_not_retry_client_errors():
    import httpx
    from codeshield_api.analyst import AnalystError, _post_json

    calls = {"count": 0}

    def handler(request):
        calls["count"] += 1
        return httpx.Response(400, json={"error": "bad"})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(AnalystError) as excinfo:
            _post_json(client, "https://llm.example.test/chat", headers={}, body={})
    assert excinfo.value.code == "LLM_HTTP_ERROR"
    assert calls["count"] == 1


def test_call_llm_raises_when_provider_config_incomplete():
    from codeshield_api.analyst import AnalystError, call_llm

    with pytest.raises(AnalystError) as excinfo:
        call_llm(_analyst_settings(llm_api_key=None), system="system", user="user")
    assert excinfo.value.code == "LLM_NOT_CONFIGURED"


def test_analyze_finding_accepts_validated_llm_output(workspace, monkeypatch):
    context = _setup(workspace)
    from codeshield_api import analyst
    from codeshield_api.db import SessionLocal
    from codeshield_api.models import Finding

    monkeypatch.setattr(
        analyst,
        "call_llm",
        lambda *args, **kwargs: analyst.LlmResponse(
            text=_model_output(), model="gemini-test-model", prompt_tokens=20, completion_tokens=10
        ),
    )
    session = SessionLocal()
    try:
        finding = session.get(Finding, uuid.UUID(context["finding_ids"]["vulnerability"]))
        assert finding is not None
        record = analyst.analyze_finding(
            session,
            finding,
            repository_name="demo-repo",
            actor_user_id=None,
            settings=_analyst_settings(),
        )
        assert record.mode == "llm"
        assert record.status == "completed"
        assert record.provider == "gemini"
        assert record.model == "gemini-test-model"
        assert record.error_code is None
        assert record.prompt_tokens == 20
        assert record.completion_tokens == 10
        assert [citation["evidence_id"] for citation in record.citations] == ["E1"]
    finally:
        session.close()


def test_analyze_finding_falls_back_when_llm_citations_are_invalid(workspace, monkeypatch):
    context = _setup(workspace)
    from codeshield_api import analyst
    from codeshield_api.db import SessionLocal
    from codeshield_api.models import Finding

    invalid = _model_output(citations=[{"evidence_id": "E99", "note": "invented"}])
    monkeypatch.setattr(
        analyst,
        "call_llm",
        lambda *args, **kwargs: analyst.LlmResponse(text=invalid, model="gemini-test-model"),
    )
    session = SessionLocal()
    try:
        finding = session.get(Finding, uuid.UUID(context["finding_ids"]["vulnerability"]))
        assert finding is not None
        record = analyst.analyze_finding(
            session,
            finding,
            repository_name="demo-repo",
            actor_user_id=None,
            settings=_analyst_settings(),
        )
        assert record.mode == "deterministic_fallback"
        assert record.status == "completed"
        assert record.error_code == "AI_CITATIONS_INVALID"
        assert "E99" in record.error_message
        assert "AI_CITATIONS_INVALID" in record.analysis["notice"]
        assert record.citations, "fallback must return deterministic evidence citations"
    finally:
        session.close()


def test_analyst_query_with_configured_llm_skips_model_when_no_findings_match(workspace, monkeypatch):
    _setup(workspace)
    from codeshield_api import analyst
    from codeshield_api.db import SessionLocal

    calls = {"count": 0}

    def fail_call(*args, **kwargs):
        calls["count"] += 1
        raise AssertionError("LLM must not be called without matched evidence")

    monkeypatch.setattr(analyst, "call_llm", fail_call)
    session = SessionLocal()
    try:
        record, evidence_map = analyst.answer_question(
            session,
            organization_id=uuid.UUID(workspace.org_id),
            question="Tell me about zzzznonexistentpackage",
            actor_user_id=uuid.UUID(workspace.user["id"]),
            settings=_analyst_settings(),
        )
        assert record.mode == "deterministic"
        assert record.provider == "deterministic"
        assert evidence_map == {}
        assert "llm provider was not called" in record.analysis["notice"].lower()
        assert record.analysis["citations"] == []
    finally:
        session.close()
    assert calls["count"] == 0


def test_analyst_query_with_configured_llm_uses_validated_model_output(workspace, monkeypatch):
    context = _setup(workspace)
    from codeshield_api import analyst
    from codeshield_api.db import SessionLocal

    output = json.dumps(
        {
            "summary": "The lodash finding is the highest-priority match in the selected evidence.",
            "why_flagged": "It has the highest deterministic risk score among matched findings.",
            "exploitability": "No proof of exploitation is recorded in the evidence.",
            "impact": "The repository depends on the affected package version.",
            "recommended_action": "Review the matching finding and validate a remediation before approval.",
            "confidence": "medium",
            "unknowns": ["EPSS probability is not included in the query evidence."],
            "citations": [{"evidence_id": "E1", "note": "matched finding"}],
        }
    )
    monkeypatch.setattr(
        analyst,
        "call_llm",
        lambda *args, **kwargs: analyst.LlmResponse(
            text=output, model="gemini-test-model", prompt_tokens=30, completion_tokens=15
        ),
    )
    session = SessionLocal()
    try:
        record, evidence_map = analyst.answer_question(
            session,
            organization_id=uuid.UUID(workspace.org_id),
            question="Which lodash findings are the most urgent?",
            actor_user_id=uuid.UUID(workspace.user["id"]),
            settings=_analyst_settings(),
        )
        assert record.mode == "llm"
        assert record.provider == "gemini"
        assert record.model == "gemini-test-model"
        assert record.status == "completed"
        assert record.prompt_tokens == 30
        assert record.completion_tokens == 15
        assert list(evidence_map.values())[0]["finding_id"] == context["finding_ids"]["vulnerability"]
        assert [citation["evidence_id"] for citation in record.citations] == ["E1"]
    finally:
        session.close()

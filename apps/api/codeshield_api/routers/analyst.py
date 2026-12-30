"""Organization / project evidence-grounded analyst Q&A."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..analyst import answer_question
from ..audit import record_audit
from ..config import get_settings
from ..db import get_db
from ..deps import OrgContext, get_org_context, parse_uuid
from ..errors import ApiError
from ..models import AiAnalysis, Finding, Project
from ..ratelimit import enforce_rate_limit
from ..schemas import AnalystQuery
from ..serializers import ai_analysis_public

router = APIRouter(tags=["analyst"])


@router.get("/analyst/status")
def analyst_status(ctx: OrgContext = Depends(get_org_context)) -> dict:
    settings = get_settings()
    return {
        "data": {
            "llm_configured": settings.llm_configured,
            "provider": settings.llm_provider if settings.llm_configured else "deterministic",
            "configured_provider": settings.llm_provider,
            "model": settings.llm_model if settings.llm_configured else None,
            "mode": "llm" if settings.llm_configured else "deterministic",
            "notice": (
                f"LLM provider '{settings.llm_provider}' is configured. Analyses are grounded in stored evidence and validated."
                if settings.llm_configured
                else "No LLM provider is configured. The analyst returns deterministic evidence summaries and keyword-matched findings only."
            ),
        }
    }


@router.post("/analyst/query", status_code=201)
def analyst_query(
    payload: AnalystQuery,
    request: Request,
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(get_db),
) -> dict:
    enforce_rate_limit("analyst_query", str(ctx.organization_id), limit=60, window_seconds=3600)
    if payload.project_id is not None:
        project = db.execute(
            select(Project).where(Project.id == payload.project_id, Project.organization_id == ctx.organization_id)
        ).scalar_one_or_none()
        if project is None:
            raise ApiError(404, "not_found", "Project not found.")
    if payload.finding_id is not None:
        finding = db.execute(
            select(Finding).where(
                Finding.id == payload.finding_id, Finding.organization_id == ctx.organization_id
            )
        ).scalar_one_or_none()
        if finding is None:
            raise ApiError(404, "not_found", "Finding not found.")
    record, evidence_map = answer_question(
        db,
        organization_id=ctx.organization_id,
        question=payload.question.strip(),
        actor_user_id=ctx.user_id,
        project_id=payload.project_id,
        finding_id=payload.finding_id,
    )
    record_audit(
        db,
        action="analyst.queried",
        target_type="ai_analysis",
        target_id=record.id,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.user.email,
        details={
            "scope": record.scope,
            "provider": record.provider,
            "mode": record.mode,
            "status": record.status,
            "matched_findings": len(evidence_map),
        },
        request=request,
    )
    db.commit()
    return {"data": {**ai_analysis_public(record), "evidence_map": evidence_map}}


@router.get("/analyst/history")
def analyst_history(
    scope: str | None = Query(default=None, max_length=20),
    limit: int = Query(default=20, ge=1, le=100),
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(get_db),
) -> dict:
    query = select(AiAnalysis).where(AiAnalysis.organization_id == ctx.organization_id)
    if scope:
        query = query.where(AiAnalysis.scope == scope)
    rows = db.execute(query.order_by(AiAnalysis.created_at.desc()).limit(limit)).scalars()
    return {"data": [ai_analysis_public(row) for row in rows]}

"""Liveness/readiness style health endpoint checking real dependencies."""

from __future__ import annotations

import redis
from fastapi import APIRouter
from fastapi.responses import JSONResponse
from sqlalchemy import text

from ..config import get_settings
from ..db import engine
from ..db import utcnow

router = APIRouter(tags=["health"])
API_VERSION = "0.1.0"


def _check_database() -> dict:
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        return {"ok": True}
    except Exception as exc:  # noqa: BLE001 - health checks must report, not raise
        return {"ok": False, "error": type(exc).__name__}


def _check_redis() -> dict:
    settings = get_settings()
    try:
        client = redis.Redis.from_url(
            settings.redis_url, socket_connect_timeout=1.5, socket_timeout=1.5
        )
        pong = client.ping()
        return {"ok": bool(pong)}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": type(exc).__name__}


@router.get("/health")
def health() -> JSONResponse:
    settings = get_settings()
    database = _check_database()
    redis_check = _check_redis()
    healthy = bool(database["ok"] and redis_check["ok"])
    body = {
        "data": {
            "status": "ok" if healthy else "degraded",
            "service": "codeshield-api",
            "version": API_VERSION,
            "environment": settings.app_env,
            "time": utcnow().isoformat().replace("+00:00", "Z"),
            "checks": {"database": database, "redis": redis_check},
            "llm_mode": "llm" if settings.llm_configured else "deterministic",
            "github_configured": settings.github_app_configured,
        }
    }
    return JSONResponse(status_code=200 if healthy else 503, content=body)

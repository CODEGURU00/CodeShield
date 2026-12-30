"""CodeShield API application entry point."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from .config import get_settings
from .errors import register_exception_handlers
from .routers import (
    analyst,
    auth,
    dashboard,
    findings,
    health,
    integrations,
    organizations,
    projects,
    remediations,
    reports,
    repositories,
    scans,
    webhooks,
)

logger = logging.getLogger("codeshield.api")
API_VERSION = "0.1.0"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings = get_settings()
    settings.upload_dir.mkdir(parents=True, exist_ok=True)
    settings.report_dir.mkdir(parents=True, exist_ok=True)
    logger.info("CodeShield API starting (env=%s)", settings.app_env)
    yield
    logger.info("CodeShield API stopping")


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="CodeShield API",
        description="AI-assisted software supply-chain security API.",
        version=API_VERSION,
        lifespan=lifespan,
        docs_url="/api/docs",
        redoc_url=None,
        openapi_url="/api/v1/openapi.json",
    )

    register_exception_handlers(app)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Organization-Id", "Accept"],
        expose_headers=["Content-Disposition", "X-Report-SHA256"],
        max_age=600,
    )

    @app.middleware("http")
    async def _security_headers(request: Request, call_next):  # noqa: ANN001, ANN202
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    for router in (
        auth.router,
        organizations.router,
        projects.router,
        repositories.router,
        scans.router,
        findings.router,
        remediations.router,
        reports.router,
        dashboard.router,
        analyst.router,
        integrations.router,
        webhooks.router,
    ):
        app.include_router(router, prefix="/api/v1")

    # Health is exposed both at the root (for container/orchestrator probes) and under /api/v1.
    app.include_router(health.router)
    app.include_router(health.router, prefix="/api/v1")

    @app.get("/", include_in_schema=False)
    def root() -> dict:
        return {
            "data": {
                "service": "CodeShield API",
                "version": API_VERSION,
                "docs": "/api/docs",
                "health": "/health",
            }
        }

    return app


app = create_app()

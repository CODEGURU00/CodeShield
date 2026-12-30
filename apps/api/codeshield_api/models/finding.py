"""Findings, deterministic risk snapshots and AI analyses."""

from __future__ import annotations

import uuid
from datetime import datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, Numeric, String, Text, UniqueConstraint, Uuid
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from .base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class Finding(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("scan_id", "finding_key", name="uq_findings_scan_key"),
        Index("ix_findings_org_current_risk", "organization_id", "is_current", "risk_score"),
        Index("ix_findings_repo_key", "repository_id", "finding_key"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), index=True
    )
    project_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    repository_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("repositories.id", ondelete="CASCADE"), index=True
    )
    scan_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    finding_type: Mapped[str] = mapped_column(String(20), nullable=False)
    finding_key: Mapped[str] = mapped_column(String(300), nullable=False)
    title: Mapped[str] = mapped_column(String(400), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    package_ecosystem: Mapped[str | None] = mapped_column(String(20), nullable=True)
    package_name: Mapped[str | None] = mapped_column(String(200), nullable=True)
    package_version: Mapped[str | None] = mapped_column(String(100), nullable=True)
    purl: Mapped[str | None] = mapped_column(String(300), nullable=True)
    advisory_id: Mapped[str | None] = mapped_column(String(80), nullable=True, index=True)
    aliases: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    advisory: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    severity_label: Mapped[str | None] = mapped_column(String(20), nullable=True)
    cvss_score: Mapped[Decimal | None] = mapped_column(Numeric(3, 1), nullable=True)
    cvss_vector: Mapped[str | None] = mapped_column(String(200), nullable=True)
    risk_score: Mapped[Decimal] = mapped_column(Numeric(4, 1), nullable=False)
    risk_severity: Mapped[str] = mapped_column(String(20), nullable=False)
    risk_factors: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    risk_explanation: Mapped[str] = mapped_column(Text, nullable=False, default="")
    fixed_versions: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    locations: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    secret: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="open")
    is_current: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    status_changed_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )


class AiAnalysis(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "ai_analyses"
    __table_args__ = (Index("ix_ai_analyses_finding_created", "finding_id", "created_at"),)

    organization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), index=True
    )
    finding_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("findings.id", ondelete="CASCADE"), nullable=True, index=True
    )
    scope: Mapped[str] = mapped_column(String(20), nullable=False, default="finding")
    question: Mapped[str | None] = mapped_column(Text, nullable=True)
    provider: Mapped[str] = mapped_column(String(40), nullable=False)
    model: Mapped[str | None] = mapped_column(String(120), nullable=True)
    mode: Mapped[str] = mapped_column(String(30), nullable=False, default="deterministic")
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="completed")
    analysis: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    citations: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, default=list)
    error_code: Mapped[str | None] = mapped_column(String(60), nullable=True)
    error_message: Mapped[str | None] = mapped_column(String(500), nullable=True)
    latency_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    prompt_tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)
    completion_tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

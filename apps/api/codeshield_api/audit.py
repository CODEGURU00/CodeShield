"""Audit log helper with recursive secret redaction."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import Request
from sqlalchemy.orm import Session

from .db import utcnow
from .models import AuditLog

_SENSITIVE_KEY_PARTS = ("password", "token", "secret", "authorization", "api_key", "apikey", "private_key", "cookie")
_MAX_TEXT = 300


def sanitize_details(value: Any) -> Any:
    """Recursively redact sensitive keys and truncate long strings."""
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            key_str = str(key)
            if any(part in key_str.lower() for part in _SENSITIVE_KEY_PARTS):
                cleaned[key_str] = "[redacted]"
            else:
                cleaned[key_str] = sanitize_details(item)
        return cleaned
    if isinstance(value, (list, tuple)):
        return [sanitize_details(item) for item in value[:50]]
    if isinstance(value, str):
        return value if len(value) <= _MAX_TEXT else value[: _MAX_TEXT - 1] + "…"
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return str(value)[:_MAX_TEXT]


def client_ip(request: Request | None) -> str | None:
    if request is None or request.client is None:
        return None
    return request.client.host[:64]


def user_agent(request: Request | None) -> str | None:
    if request is None:
        return None
    agent = request.headers.get("user-agent")
    return agent[:300] if agent else None


def record_audit(
    db: Session,
    *,
    action: str,
    target_type: str,
    target_id: str | uuid.UUID | None = None,
    organization_id: uuid.UUID | None = None,
    actor_user_id: uuid.UUID | None = None,
    actor_email: str | None = None,
    details: dict[str, Any] | None = None,
    request: Request | None = None,
) -> AuditLog:
    entry = AuditLog(
        organization_id=organization_id,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        action=action,
        target_type=target_type,
        target_id=str(target_id) if target_id is not None else None,
        details=sanitize_details(details or {}),
        ip_address=client_ip(request),
        user_agent=user_agent(request),
        created_at=utcnow(),
    )
    db.add(entry)
    return entry

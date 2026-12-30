"""GitHub webhook receiver with HMAC-SHA256 signature verification."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import uuid
from typing import Any

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import get_db, utcnow
from ..errors import ApiError
from ..models import WebhookEvent

router = APIRouter(tags=["webhooks"])

MAX_WEBHOOK_BYTES = 5 * 1024 * 1024
_EVENT_RE = re.compile(r"^[A-Za-z0-9_.-]{1,80}$")
_DELIVERY_RE = re.compile(r"^[A-Za-z0-9-]{1,120}$")
_SHA256_RE = re.compile(r"^(?:sha256=)?([0-9a-fA-F]{64})$")


def verify_github_signature(secret: str, body: bytes, header: str | None) -> bool:
    """Constant-time verification of GitHub's ``X-Hub-Signature-256`` header."""
    if not header:
        return False
    match = _SHA256_RE.fullmatch(header.strip())
    if not match:
        return False
    expected = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, match.group(1).lower())


def _summarize_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Keep only a small, explicit summary of the event payload.

    Storing the complete payload would persist attacker-controlled blobs (and
    possibly repository content) indefinitely. The summary plus the payload
    SHA-256 is enough for audit purposes.
    """
    summary: dict[str, Any] = {}
    for key in ("ref", "before", "after", "action", "zen", "hook_id"):
        value = payload.get(key)
        if isinstance(value, (str, int)):
            summary[key] = str(value)[:200]
    repo = payload.get("repository")
    if isinstance(repo, dict):
        summary["repository"] = {
            "id": repo.get("id"),
            "full_name": str(repo.get("full_name") or "")[:200],
            "default_branch": str(repo.get("default_branch") or "")[:120],
            "private": bool(repo.get("private")),
        }
    installation = payload.get("installation")
    if isinstance(installation, dict):
        summary["installation"] = {"id": installation.get("id")}
    sender = payload.get("sender")
    if isinstance(sender, dict):
        summary["sender"] = {"login": str(sender.get("login") or "")[:120]}
    return summary


@router.post("/webhooks/github", status_code=202)
async def github_webhook(request: Request, db: Session = Depends(get_db)) -> dict:
    settings = get_settings()
    secret = settings.github_webhook_secret
    if not secret:
        raise ApiError(503, "webhook_not_configured", "GitHub webhook verification is not configured.")
    declared_length = request.headers.get("content-length")
    if declared_length and declared_length.isdigit() and int(declared_length) > MAX_WEBHOOK_BYTES:
        raise ApiError(413, "payload_too_large", "Webhook payload exceeds the size limit.")
    body = await request.body()
    if len(body) > MAX_WEBHOOK_BYTES:
        raise ApiError(413, "payload_too_large", "Webhook payload exceeds the size limit.")
    signature = request.headers.get("x-hub-signature-256")
    if not verify_github_signature(secret, body, signature):
        raise ApiError(401, "invalid_signature", "Webhook signature verification failed.")

    event_header = request.headers.get("x-github-event") or "unknown"
    event_type = event_header if _EVENT_RE.fullmatch(event_header) else "invalid_event_name"
    delivery_header = request.headers.get("x-github-delivery") or ""
    delivery_id = delivery_header if _DELIVERY_RE.fullmatch(delivery_header) else None
    digest = hashlib.sha256(body).hexdigest()

    if delivery_id:
        existing = db.execute(
            select(WebhookEvent.id).where(
                WebhookEvent.provider == "github", WebhookEvent.delivery_id == delivery_id
            )
        ).first()
        if existing is not None:
            return {
                "data": {
                    "received": True,
                    "duplicate": True,
                    "event": event_type,
                    "delivery_id": delivery_id,
                    "processed": False,
                    "note": "This delivery was already recorded.",
                }
            }

    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ApiError(400, "invalid_payload", "Webhook payload is not valid JSON.") from exc
    if not isinstance(payload, dict):
        raise ApiError(400, "invalid_payload", "Webhook payload must be a JSON object.")

    event = WebhookEvent(
        provider="github",
        event_type=event_type,
        delivery_id=delivery_id,
        payload_sha256=digest,
        payload=_summarize_payload(payload),
        signature_valid=True,
        processed=False,
        error="automatic_actions_not_enabled_for_this_event",
        received_at=utcnow(),
    )
    db.add(event)
    db.commit()
    return {
        "data": {
            "received": True,
            "duplicate": False,
            "event": event_type,
            "delivery_id": delivery_id,
            "processed": False,
            "note": "Signature verified and event recorded. Automatic webhook-triggered actions are not enabled.",
        }
    }

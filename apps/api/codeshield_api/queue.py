"""Celery application shared by the API (producer) and the worker (consumer)."""

from __future__ import annotations

import uuid

from celery import Celery
from kombu.exceptions import OperationalError

from .config import get_settings
from .errors import ApiError

TASK_EXECUTE_SCAN = "codeshield_worker.tasks.execute_scan"
TASK_VALIDATE_REMEDIATION = "codeshield_worker.tasks.validate_remediation"


def _make_celery() -> Celery:
    settings = get_settings()
    app = Celery("codeshield", broker=settings.broker_url, backend=settings.celery_result_backend or None)
    app.conf.update(
        task_default_queue="codeshield",
        task_serializer="json",
        accept_content=["json"],
        result_serializer="json",
        timezone="UTC",
        enable_utc=True,
        task_ignore_result=True,
        task_acks_late=True,
        task_reject_on_worker_lost=True,
        worker_prefetch_multiplier=1,
        broker_connection_retry_on_startup=True,
        broker_transport_options={"socket_connect_timeout": 3, "socket_timeout": 5, "max_retries": 1},
    )
    return app


celery_app = _make_celery()


def _send(task_name: str, entity_id: uuid.UUID) -> str:
    task_id = uuid.uuid4().hex
    try:
        celery_app.send_task(task_name, args=[str(entity_id)], task_id=task_id)
    except (OperationalError, OSError, ConnectionError) as exc:
        raise QueueUnavailableError(f"Task queue is unavailable: {type(exc).__name__}") from exc
    return task_id


class QueueUnavailableError(Exception):
    """Raised when the Celery broker cannot be reached."""


def enqueue_scan(scan_id: uuid.UUID) -> str:
    return _send(TASK_EXECUTE_SCAN, scan_id)


def enqueue_remediation_validation(remediation_id: uuid.UUID) -> str:
    return _send(TASK_VALIDATE_REMEDIATION, remediation_id)


def queue_error() -> ApiError:
    return ApiError(
        503,
        "queue_unavailable",
        "The scan queue is temporarily unavailable. Please retry shortly.",
    )

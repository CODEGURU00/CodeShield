"""Celery application for the CodeShield worker.

Run on Windows with the solo pool::

    celery -A codeshield_worker.celery_app:celery_app worker --pool=solo -Q codeshield -l info

The task names registered here match the producer constants in
``codeshield_api.queue`` (``codeshield_worker.tasks.execute_scan`` and
``codeshield_worker.tasks.validate_remediation``).
"""

from __future__ import annotations

from celery import Celery

from codeshield_api.config import get_settings

TASK_QUEUE = "codeshield"


def _make_celery() -> Celery:
    settings = get_settings()
    app = Celery(
        "codeshield",
        broker=settings.broker_url,
        backend=settings.celery_result_backend or None,
        include=["codeshield_worker.tasks"],
    )
    app.conf.update(
        task_default_queue=TASK_QUEUE,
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
        # Scans are CPU/IO bound with external timeout guards inside the engine;
        # these limits only catch a wedged worker process.
        task_soft_time_limit=900,
        task_time_limit=960,
    )
    return app


celery_app = _make_celery()

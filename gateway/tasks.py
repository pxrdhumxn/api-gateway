"""Celery tasks for asynchronous usage ingestion and retention maintenance."""

from __future__ import annotations

import logging
from datetime import timedelta

from celery import shared_task
from django.conf import settings
from django.utils import timezone

from .models import UsageRecord
from .usage import persist_usage_event

logger = logging.getLogger(__name__)


@shared_task(name="gateway.tasks.record_usage_event", ignore_result=True, max_retries=0)
def record_usage_event(payload: dict) -> None:
    """Persist a single sanitized usage event idempotently."""
    persist_usage_event(payload)


@shared_task(name="gateway.tasks.prune_old_usage_records", ignore_result=True)
def prune_old_usage_records() -> int:
    """Delete usage records older than USAGE_RETENTION_DAYS."""
    retention_days = max(1, int(getattr(settings, "USAGE_RETENTION_DAYS", 30)))
    cutoff = timezone.now() - timedelta(days=retention_days)
    deleted, _ = UsageRecord.objects.filter(timestamp__lt=cutoff).delete()
    if deleted:
        logger.info("Pruned %d usage records older than %d days.", deleted, retention_days)
    return deleted

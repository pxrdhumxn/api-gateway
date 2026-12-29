"""Sanitized usage-record ingestion and real database-backed analytics."""

from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any

from django.conf import settings
from django.db import IntegrityError, connection
from django.db.models import Avg, Count, F, Q
from django.utils import timezone

from .models import ApiKey, UsageRecord
from .path_safety import sanitize_path_for_log

logger = logging.getLogger(__name__)

WINDOW_DELTAS: dict[str, timedelta | None] = {
    "1h": timedelta(hours=1),
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
    "30d": timedelta(days=30),
    "all": None,
}


def build_usage_payload(
    *,
    request_id: str,
    owner_id: int,
    method: str,
    path: str,
    status_code: int,
    gateway_duration_ms: float,
    upstream_duration_ms: float | None = None,
    api_key_id: int | None = None,
    api_key_prefix: str = "",
    route_id: int | None = None,
    route_slug: str = "",
    service_id: int | None = None,
    service_name: str = "",
    error_category: str = "",
    is_gateway_error: bool = False,
    cache_status: str = "bypass",
    response_bytes: int = 0,
) -> dict[str, Any]:
    """Build a strictly redacted usage event payload (no keys, queries, or bodies)."""
    return {
        "request_id": str(request_id),
        "timestamp": timezone.now().isoformat(),
        "owner_id": int(owner_id),
        "api_key_id": int(api_key_id) if api_key_id is not None else None,
        "api_key_prefix": api_key_prefix[:32],
        "route_id": int(route_id) if route_id is not None else None,
        "route_slug": route_slug[:64],
        "service_id": int(service_id) if service_id is not None else None,
        "service_name": service_name[:120],
        "method": method.upper()[:10],
        "path": sanitize_path_for_log(path),
        "status_code": int(status_code),
        "error_category": error_category[:40],
        "is_gateway_error": bool(is_gateway_error),
        "gateway_duration_ms": round(max(0.0, float(gateway_duration_ms)), 3),
        "upstream_duration_ms": (
            round(max(0.0, float(upstream_duration_ms)), 3)
            if upstream_duration_ms is not None
            else None
        ),
        "cache_status": cache_status if cache_status in {"hit", "miss", "bypass"} else "bypass",
        "response_bytes": max(0, int(response_bytes)),
    }


def persist_usage_event(payload: dict[str, Any]) -> bool:
    """Persist a single usage event idempotently by ``request_id``.

    Returns ``True`` if inserted, ``False`` if it was a duplicate.
    """
    try:
        _, created = UsageRecord.objects.get_or_create(
            request_id=payload["request_id"],
            defaults={
                "timestamp": payload["timestamp"],
                "owner_id": payload["owner_id"],
                "api_key_id": payload["api_key_id"],
                "api_key_prefix": payload["api_key_prefix"],
                "route_id": payload["route_id"],
                "route_slug": payload["route_slug"],
                "service_id": payload["service_id"],
                "service_name": payload["service_name"],
                "method": payload["method"],
                "path": sanitize_path_for_log(payload["path"]),
                "status_code": payload["status_code"],
                "error_category": payload["error_category"],
                "is_gateway_error": payload["is_gateway_error"],
                "gateway_duration_ms": payload["gateway_duration_ms"],
                "upstream_duration_ms": payload["upstream_duration_ms"],
                "cache_status": payload["cache_status"],
                "response_bytes": payload["response_bytes"],
            },
        )
        # Update ApiKey.last_used_at asynchronously when key was authenticated.
        if payload.get("api_key_id"):
            ApiKey.objects.filter(pk=payload["api_key_id"]).update(
                last_used_at=payload["timestamp"]
            )
        return created
    except IntegrityError:
        return False


def dispatch_usage_event(payload: dict[str, Any]) -> None:
    """Enqueue usage event to Celery (non-blocking).

    Overload / broker failure behavior:
    - If publishing fails and ``USAGE_SYNC_FALLBACK`` is False (default), logs a
      warning with request_id only and drops the telemetry event so the gateway
      request still succeeds quickly.
    - If ``USAGE_SYNC_FALLBACK`` is True, persists synchronously in the worker.
    """
    from .tasks import record_usage_event

    try:
        record_usage_event.delay(payload)
    except Exception as exc:
        logger.warning(
            "Failed to enqueue usage event request_id=%s (%s)",
            payload.get("request_id"),
            exc.__class__.__name__,
        )
        if getattr(settings, "USAGE_SYNC_FALLBACK", False):
            try:
                persist_usage_event(payload)
            except Exception as db_exc:
                logger.warning(
                    "Sync fallback failed for request_id=%s (%s)",
                    payload.get("request_id"),
                    db_exc.__class__.__name__,
                )


def _compute_p95_ms(qs) -> float | None:
    """Compute p95 gateway duration using PostgreSQL percentile_cont when available."""
    if not qs.exists():
        return None
    if connection.vendor == "postgresql":
        sql, params = qs.values_list("gateway_duration_ms", flat=True).query.sql_with_params()
        with connection.cursor() as cursor:
            cursor.execute(
                f"SELECT percentile_cont(0.95) WITHIN GROUP (ORDER BY sub.gateway_duration_ms) FROM ({sql}) AS sub",
                params,
            )
            row = cursor.fetchone()
            return round(float(row[0]), 2) if row and row[0] is not None else None

    values = sorted(qs.values_list("gateway_duration_ms", flat=True))
    idx = min(len(values) - 1, max(0, int(round(0.95 * (len(values) - 1)))))
    return round(float(values[idx]), 2)


def get_usage_summary(owner, window: str = "24h") -> dict[str, Any]:
    """Compute owner-scoped analytics purely from real PostgreSQL UsageRecord rows."""
    window_key = window if window in WINDOW_DELTAS else "24h"
    delta = WINDOW_DELTAS[window_key]

    qs = UsageRecord.objects.filter(owner=owner)
    if delta is not None:
        qs = qs.filter(timestamp__gte=timezone.now() - delta)

    agg = qs.aggregate(
        total=Count("id"),
        success_count=Count("id", filter=Q(status_code__lt=400)),
        error_count=Count("id", filter=Q(status_code__gte=400)),
        gateway_error_count=Count("id", filter=Q(is_gateway_error=True)),
        upstream_error_count=Count("id", filter=Q(is_gateway_error=False, status_code__gte=400)),
        rate_limited_count=Count("id", filter=Q(status_code=429)),
        cache_hits=Count("id", filter=Q(cache_status="hit")),
        cache_misses=Count("id", filter=Q(cache_status="miss")),
        cache_bypasses=Count("id", filter=Q(cache_status="bypass")),
        avg_gateway_ms=Avg("gateway_duration_ms"),
        avg_upstream_ms=Avg("upstream_duration_ms"),
    )

    total = agg["total"] or 0
    cache_eligible = (agg["cache_hits"] or 0) + (agg["cache_misses"] or 0)
    p95_ms = _compute_p95_ms(qs) if total > 0 else None

    by_route = list(
        qs.exclude(route_slug="")
        .values("route_slug")
        .annotate(
            count=Count("id"),
            errors=Count("id", filter=Q(status_code__gte=400)),
            avg_ms=Avg("gateway_duration_ms"),
        )
        .order_by("-count", "route_slug")[:10]
    )
    for row in by_route:
        row["avg_ms"] = round(float(row["avg_ms"]), 2) if row["avg_ms"] is not None else None

    by_key = list(
        qs.exclude(api_key_prefix="")
        .values("api_key_prefix", key_name=F("api_key__name"))
        .annotate(
            count=Count("id"),
            errors=Count("id", filter=Q(status_code__gte=400)),
            rate_limited=Count("id", filter=Q(status_code=429)),
        )
        .order_by("-count", "api_key_prefix")[:10]
    )

    # Time-series buckets (purely DB rows, no fabricated zeros unless real buckets exist)
    bucket_rows: list[dict[str, Any]] = []
    if total > 0:
        if connection.vendor == "postgresql":
            trunc_unit = "minute" if window_key == "1h" else ("hour" if window_key == "24h" else "day")
            from django.db.models.functions import Trunc

            raw_buckets = (
                qs.annotate(bucket=Trunc("timestamp", trunc_unit))
                .values("bucket")
                .annotate(
                    total=Count("id"),
                    errors=Count("id", filter=Q(status_code__gte=400)),
                )
                .order_by("bucket")
            )
            bucket_rows = [
                {
                    "label": row["bucket"].strftime("%H:%M" if trunc_unit in {"minute", "hour"} else "%Y-%m-%d"),
                    "total": row["total"],
                    "errors": row["errors"],
                }
                for row in raw_buckets
                if row["bucket"] is not None
            ]
        else:
            raw_buckets = qs.order_by("timestamp").values("timestamp", "status_code")
            grouped: dict[str, dict[str, int]] = {}
            for row in raw_buckets:
                label = row["timestamp"].strftime("%H:%M" if window_key in {"1h", "24h"} else "%Y-%m-%d")
                entry = grouped.setdefault(label, {"total": 0, "errors": 0})
                entry["total"] += 1
                if row["status_code"] >= 400:
                    entry["errors"] += 1
            bucket_rows = [{"label": k, **v} for k, v in grouped.items()]

    return {
        "window": window_key,
        "has_data": total > 0,
        "total_requests": total,
        "success_count": agg["success_count"] or 0,
        "error_count": agg["error_count"] or 0,
        "success_rate": round(((agg["success_count"] or 0) / total) * 100.0, 2) if total > 0 else None,
        "error_rate": round(((agg["error_count"] or 0) / total) * 100.0, 2) if total > 0 else None,
        "gateway_error_count": agg["gateway_error_count"] or 0,
        "upstream_error_count": agg["upstream_error_count"] or 0,
        "rate_limited_count": agg["rate_limited_count"] or 0,
        "cache_hits": agg["cache_hits"] or 0,
        "cache_misses": agg["cache_misses"] or 0,
        "cache_bypasses": agg["cache_bypasses"] or 0,
        "cache_hit_rate": round(((agg["cache_hits"] or 0) / cache_eligible) * 100.0, 2) if cache_eligible > 0 else None,
        "avg_gateway_ms": round(float(agg["avg_gateway_ms"]), 2) if agg["avg_gateway_ms"] is not None else None,
        "avg_upstream_ms": round(float(agg["avg_upstream_ms"]), 2) if agg["avg_upstream_ms"] is not None else None,
        "p95_gateway_ms": p95_ms,
        "by_route": by_route,
        "by_key": by_key,
        "timeseries": bucket_rows,
        "definitions": {
            "success_rate": "Percentage of recorded requests with HTTP status < 400.",
            "error_rate": "Percentage of recorded requests with HTTP status >= 400.",
            "cache_hit_rate": "Percentage of cache-eligible requests (hit + miss) served from cache.",
            "gateway_vs_upstream": "Gateway errors are generated by the gateway itself (401/403/405/429/502/503/504); upstream errors are 4xx/5xx returned by the target service.",
        },
    }

"""Liveness (/healthz) and readiness (/readyz) probe endpoints."""

from __future__ import annotations

from django.db import connection
from django.http import JsonResponse

from .redis_client import get_redis_client


def healthz_view(request):
    """Process liveness probe (does not hit external dependencies)."""
    return JsonResponse({"status": "ok"})


def readyz_view(request):
    """Readiness probe verifying PostgreSQL and Redis connectivity."""
    checks: dict[str, str] = {}
    ready = True

    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
            cursor.fetchone()
        checks["database"] = "ok"
    except Exception:
        checks["database"] = "error"
        ready = False

    try:
        get_redis_client().ping()
        checks["redis"] = "ok"
    except Exception:
        checks["redis"] = "error"
        ready = False

    return JsonResponse(
        {"status": "ready" if ready else "unavailable", "checks": checks},
        status=200 if ready else 503,
    )

"""Concurrency and fail-closed tests for real Redis rate limiting & daily quotas."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from unittest.mock import patch

import pytest
from redis.exceptions import ConnectionError as RedisConnectionError

from gateway.rate_limit import RateLimiterUnavailable, check_and_consume

pytestmark = pytest.mark.django_db


def test_concurrent_rate_limit_never_exceeds_allowance(flush_redis_keys):
    limit = 5
    fixed_now = datetime(2026, 12, 29, 12, 0, 10, tzinfo=timezone.utc)

    def _hit(_):
        return check_and_consume(
            api_key_id=999001,
            rate_limit_per_minute=limit,
            daily_quota=100,
            now=fixed_now,
        )

    with ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(_hit, range(20)))

    allowed = [r for r in results if r.allowed]
    rejected = [r for r in results if not r.allowed]
    assert len(allowed) == limit
    assert len(rejected) == 15
    assert all(r.reason == "rate_limited" for r in rejected)
    assert all(r.retry_after_seconds >= 1 for r in rejected)


def test_daily_quota_enforced_independently_of_minute_limit(flush_redis_keys):
    fixed_now = datetime(2026, 12, 29, 12, 5, 0, tzinfo=timezone.utc)
    r1 = check_and_consume(api_key_id=999002, rate_limit_per_minute=100, daily_quota=3, now=fixed_now)
    r2 = check_and_consume(api_key_id=999002, rate_limit_per_minute=100, daily_quota=3, now=fixed_now)
    r3 = check_and_consume(api_key_id=999002, rate_limit_per_minute=100, daily_quota=3, now=fixed_now)
    r4 = check_and_consume(api_key_id=999002, rate_limit_per_minute=100, daily_quota=3, now=fixed_now)
    assert r1.allowed and r2.allowed and r3.allowed
    assert r4.allowed is False
    assert r4.reason == "quota_exceeded"
    assert "Retry-After" in r4.to_headers()


def test_redis_outage_fails_closed(alice, demo_service, make_route, make_api_key, gw_client, flush_redis_keys):
    route = make_route(alice, demo_service, slug="redis-down-route")
    _, raw_key = make_api_key(alice, routes=[route])

    with patch("gateway.rate_limit.get_redis_client") as mock_redis:
        mock_redis.return_value.eval.side_effect = RedisConnectionError("redis down")
        resp = gw_client.get(f"/gateway/{route.slug}/", HTTP_X_API_KEY=raw_key)
    assert resp.status_code == 503
    assert resp.json()["error"] == "service_unavailable"

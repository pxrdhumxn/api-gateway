"""Tests for usage-record redaction, deduplication, and empty/populated analytics."""

from __future__ import annotations

import uuid

import pytest

from gateway.models import UsageRecord
from gateway.usage import build_usage_payload, get_usage_summary, persist_usage_event

pytestmark = pytest.mark.django_db


def test_usage_redaction_and_deduplication(alice, demo_service, make_route, make_api_key):
    route = make_route(alice, demo_service, slug="usage-route")
    key, _ = make_api_key(alice, routes=[route])
    req_id = str(uuid.uuid4())

    payload = build_usage_payload(
        request_id=req_id,
        owner_id=alice.id,
        method="GET",
        path="/gateway/usage-route/items?secret=topsecret123",
        status_code=200,
        gateway_duration_ms=12.4,
        upstream_duration_ms=9.1,
        api_key_id=key.id,
        api_key_prefix=key.key_prefix,
        route_id=route.id,
        route_slug=route.slug,
        service_id=demo_service.id,
        service_name=demo_service.name,
        cache_status="hit",
        response_bytes=512,
    )
    assert "secret" not in payload["path"]
    assert payload["path"] == "/gateway/usage-route/items"

    assert persist_usage_event(payload) is True
    assert persist_usage_event(payload) is False  # Duplicate request_id ignored
    assert UsageRecord.objects.filter(request_id=req_id).count() == 1


def test_empty_and_populated_analytics(alice, demo_service, make_route, make_api_key):
    empty = get_usage_summary(alice, window="24h")
    assert empty["has_data"] is False
    assert empty["total_requests"] == 0
    assert empty["success_rate"] is None
    assert empty["cache_hit_rate"] is None

    route = make_route(alice, demo_service, slug="analytics-route")
    key, _ = make_api_key(alice, routes=[route])

    events = [
        (200, False, "hit", 10.0),
        (200, False, "miss", 40.0),
        (429, True, "bypass", 2.0),
        (500, False, "bypass", 50.0),
    ]
    for status_code, is_gw, cache, dur in events:
        persist_usage_event(
            build_usage_payload(
                request_id=str(uuid.uuid4()),
                owner_id=alice.id,
                method="GET",
                path="/gateway/analytics-route/",
                status_code=status_code,
                gateway_duration_ms=dur,
                upstream_duration_ms=None if is_gw else dur - 1.0,
                api_key_id=key.id,
                api_key_prefix=key.key_prefix,
                route_id=route.id,
                route_slug=route.slug,
                service_id=demo_service.id,
                service_name=demo_service.name,
                error_category="rate_limited" if status_code == 429 else "",
                is_gateway_error=is_gw,
                cache_status=cache,
                response_bytes=120,
            )
        )

    summary = get_usage_summary(alice, window="24h")
    assert summary["has_data"] is True
    assert summary["total_requests"] == 4
    assert summary["success_count"] == 2
    assert summary["error_count"] == 2
    assert summary["gateway_error_count"] == 1
    assert summary["upstream_error_count"] == 1
    assert summary["rate_limited_count"] == 1
    assert summary["cache_hit_rate"] == 50.0
    assert summary["p95_gateway_ms"] is not None

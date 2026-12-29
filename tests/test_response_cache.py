"""Tests for conservative GET caching rules, partitioning, Vary, and version invalidation."""

from __future__ import annotations

from gateway.response_cache import build_cache_key, compute_cache_ttl


def test_cache_key_partitions_all_inputs():
    base = dict(
        api_key_id=1,
        route_id=2,
        route_config_version=1,
        service_config_version=1,
        path="/items",
        raw_query_string="a=1",
        accept_header="application/json",
        accept_encoding_header="identity",
    )
    k0 = build_cache_key(**base)
    assert k0 != build_cache_key(**{**base, "api_key_id": 2})
    assert k0 != build_cache_key(**{**base, "route_config_version": 2})
    assert k0 != build_cache_key(**{**base, "service_config_version": 2})
    assert k0 != build_cache_key(**{**base, "raw_query_string": "a=2"})
    assert k0 != build_cache_key(**{**base, "accept_header": "text/plain"})
    assert k0 != build_cache_key(**{**base, "accept_encoding_header": "gzip"})


def test_cache_ttl_eligibility_rules():
    ok = compute_cache_ttl(
        method="GET",
        route_cache_enabled=True,
        route_ttl_seconds=60,
        status_code=200,
        raw_response_headers=[("Cache-Control", "public, max-age=20")],
        body_size=100,
    )
    assert ok == 20

    # HEAD never cached
    assert compute_cache_ttl(
        method="HEAD", route_cache_enabled=True, route_ttl_seconds=60,
        status_code=200, raw_response_headers=[], body_size=0,
    ) is None

    # Errors never cached
    assert compute_cache_ttl(
        method="GET", route_cache_enabled=True, route_ttl_seconds=60,
        status_code=500, raw_response_headers=[], body_size=10,
    ) is None

    # private / no-store / no-cache / max-age=0
    for directive in ("private", "no-store", "no-cache", "max-age=0"):
        assert compute_cache_ttl(
            method="GET", route_cache_enabled=True, route_ttl_seconds=60,
            status_code=200, raw_response_headers=[("Cache-Control", directive)], body_size=10,
        ) is None

    # Set-Cookie prevents caching
    assert compute_cache_ttl(
        method="GET", route_cache_enabled=True, route_ttl_seconds=60,
        status_code=200, raw_response_headers=[("Set-Cookie", "a=1")], body_size=10,
    ) is None

    # Vary: Accept allowed; Vary: User-Agent or * rejected
    assert compute_cache_ttl(
        method="GET", route_cache_enabled=True, route_ttl_seconds=60,
        status_code=200, raw_response_headers=[("Vary", "Accept, Accept-Encoding")], body_size=10,
    ) == 60
    assert compute_cache_ttl(
        method="GET", route_cache_enabled=True, route_ttl_seconds=60,
        status_code=200, raw_response_headers=[("Vary", "User-Agent")], body_size=10,
    ) is None
    assert compute_cache_ttl(
        method="GET", route_cache_enabled=True, route_ttl_seconds=60,
        status_code=200, raw_response_headers=[("Vary", "*")], body_size=10,
    ) is None

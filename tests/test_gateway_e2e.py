"""End-to-end tests exercising the real demo-upstream service via the gateway view."""

from __future__ import annotations

import gzip
import json

import pytest
from django.test import Client

from gateway.models import UpstreamService

pytestmark = pytest.mark.django_db


def test_e2e_forwarding_caching_headers_and_revocation(
    alice, demo_service, make_route, make_api_key, gw_client, flush_redis_keys
):
    route_raw = make_route(
        alice, demo_service, slug="e2e-raw", upstream_path_prefix="", cache_enabled=True, cache_ttl_seconds=30
    )
    api_key, raw_key = make_api_key(alice, routes=[route_raw], rate_limit_per_minute=100, daily_quota=500)

    # 1. Healthy echo with credential stripping
    echo = gw_client.post(
        "/gateway/e2e-raw/api/echo?foo=bar",
        data=json.dumps({"hello": "world"}),
        content_type="application/json",
        HTTP_X_API_KEY=raw_key,
        HTTP_AUTHORIZATION="Bearer secret-should-strip",
        HTTP_COOKIE="session=secret-cookie",
        HTTP_X_FORWARDED_FOR="203.0.113.9",
    )
    assert echo.status_code == 200
    body = echo.json()
    assert body["method"] == "POST"
    assert body["query"] == {"foo": ["bar"]}
    lower_hdrs = {k.lower(): v for k, v in body["headers"].items()}
    assert "x-api-key" not in lower_hdrs
    assert "authorization" not in lower_hdrs
    assert "cookie" not in lower_hdrs
    assert "x-forwarded-for" not in lower_hdrs

    # 2. Repeated GET produces cache MISS then HIT
    c1 = gw_client.get("/gateway/e2e-raw/api/cacheable", HTTP_X_API_KEY=raw_key)
    c2 = gw_client.get("/gateway/e2e-raw/api/cacheable", HTTP_X_API_KEY=raw_key)
    assert c1.status_code == 200 and c1["X-Cache"] == "MISS"
    assert c2.status_code == 200 and c2["X-Cache"] == "HIT"
    assert c1.json()["counter"] == c2.json()["counter"]

    # 3. Private no-store endpoint bypasses cache & strips Set-Cookie
    p1 = gw_client.get("/gateway/e2e-raw/api/private", HTTP_X_API_KEY=raw_key)
    assert p1.status_code == 200 and p1["X-Cache"] == "BYPASS"
    assert "Set-Cookie" not in p1.headers

    # 4. Response header sanitization & multi-header preservation
    h1 = gw_client.get("/gateway/e2e-raw/api/headers", HTTP_X_API_KEY=raw_key)
    assert h1.status_code == 200
    assert "Set-Cookie" not in h1.headers
    assert "WWW-Authenticate" not in h1.headers
    assert h1["X-Cache"] == "BYPASS"  # upstream FAKE value stripped
    assert h1["X-Request-ID"] != "spoofed-by-upstream"
    links = [v for k, v in h1.items() if k.lower() == "link"]
    assert len(links) == 2

    # 5. Gzip encoding & Content-Length consistency
    gz = gw_client.get(
        "/gateway/e2e-raw/api/gzip",
        HTTP_X_API_KEY=raw_key,
        HTTP_ACCEPT_ENCODING="gzip",
    )
    assert gz.status_code == 200
    assert gz["Content-Encoding"] == "gzip"
    decoded = json.loads(gzip.decompress(gz.content).decode("utf-8"))
    assert decoded["compressed"] is True

    # 6. Redirect NOT followed
    redir = gw_client.get("/gateway/e2e-raw/api/redirect", HTTP_X_API_KEY=raw_key)
    assert redir.status_code == 302

    # 7. Bodyless 204 & HEAD
    nc = gw_client.get("/gateway/e2e-raw/api/no-content", HTTP_X_API_KEY=raw_key)
    assert nc.status_code == 204 and nc.content == b""
    hd = gw_client.head("/gateway/e2e-raw/api/cacheable", HTTP_X_API_KEY=raw_key)
    assert hd.status_code == 200 and hd.content == b"" and hd["X-Cache"] == "BYPASS"

    # 8. Oversized response (> 2 MiB) rejected with 502
    big = gw_client.get("/gateway/e2e-raw/api/large", HTTP_X_API_KEY=raw_key)
    assert big.status_code == 502

    # 9. Revocation blocks access immediately even when response is cached
    api_key.revoke()
    after_revoke = gw_client.get("/gateway/e2e-raw/api/cacheable", HTTP_X_API_KEY=raw_key)
    assert after_revoke.status_code == 401


def test_e2e_timeout_and_gateway_listener_isolation(alice, settings, make_route, make_api_key, gw_client, flush_redis_keys):
    settings.ALLOWED_INTERNAL_UPSTREAMS = frozenset({"demo-upstream:8022"})
    short_svc = UpstreamService.objects.create(
        owner=alice,
        name="Short Timeout Demo",
        base_url="http://demo-upstream:8022",
        connect_timeout_ms=1000,
        read_timeout_ms=300,
    )
    route_slow = make_route(alice, short_svc, slug="e2e-slow", upstream_path_prefix="/api/slow")
    _, raw_key = make_api_key(alice, routes=[route_slow])

    slow_resp = gw_client.get("/gateway/e2e-slow/?ms=1500", HTTP_X_API_KEY=raw_key)
    assert slow_resp.status_code == 504
    assert slow_resp.json()["error"] == "upstream_timeout"

    # Management routes MUST NOT exist on the public gateway listener
    assert gw_client.get("/admin/").status_code == 404
    assert gw_client.get("/api/v1/services/").status_code == 404
    assert gw_client.get("/login/").status_code == 404

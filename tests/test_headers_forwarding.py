"""Unit tests for hop-by-hop, credential, and unsafe response header stripping."""

from __future__ import annotations

from gateway.headers import GatewayHttpResponse, sanitize_request_headers, sanitize_response_headers


def test_request_header_sanitization():
    inbound = {
        "Host": "evil-spoofed.local",
        "X-API-Key": "agw_secret_should_be_stripped",
        "Authorization": "Bearer secret",
        "Cookie": "sessionid=abc",
        "Forwarded": "for=1.2.3.4",
        "X-Forwarded-For": "1.2.3.4",
        "X-Forwarded-Host": "spoofed",
        "X-Real-IP": "1.2.3.4",
        "Connection": "keep-alive, X-Hop-Custom",
        "X-Hop-Custom": "should-drop",
        "Upgrade": "websocket",
        "Accept": "application/json",
        "X-Safe-Custom": "keep-me",
    }
    cleaned = sanitize_request_headers(inbound, upstream_host_header="api.example.com")
    assert cleaned["Host"] == "api.example.com"
    assert cleaned["Accept"] == "application/json"
    assert cleaned["X-Safe-Custom"] == "keep-me"
    assert cleaned["Accept-Encoding"] == "identity"
    for forbidden in (
        "X-API-Key",
        "Authorization",
        "Cookie",
        "Forwarded",
        "X-Forwarded-For",
        "X-Forwarded-Host",
        "X-Real-IP",
        "Connection",
        "X-Hop-Custom",
        "Upgrade",
    ):
        assert forbidden not in cleaned


def test_response_header_sanitization_and_multi_headers():
    raw_pairs = [
        ("Content-Type", "application/json"),
        ("Set-Cookie", "upstream=secret"),
        ("WWW-Authenticate", 'Basic realm="x"'),
        ("X-Cache", "FAKE"),
        ("X-Request-ID", "spoof"),
        ("X-RateLimit-Remaining", "999"),
        ("X-Quota-Limit", "999"),
        ("Connection", "X-Resp-Hop"),
        ("X-Resp-Hop", "drop"),
        ("Link", '<https://a>; rel="next"'),
        ("Link", '<https://b>; rel="prev"'),
        ("X-Multi", "one"),
        ("X-Multi", "two"),
    ]
    cleaned = sanitize_response_headers(raw_pairs)
    names = [k.lower() for k, _ in cleaned]
    assert "set-cookie" not in names
    assert "www-authenticate" not in names
    assert "x-cache" not in names
    assert "x-request-id" not in names
    assert "x-ratelimit-remaining" not in names
    assert "x-quota-limit" not in names
    assert "x-resp-hop" not in names
    assert names.count("link") == 2
    assert names.count("x-multi") == 2

    resp = GatewayHttpResponse(b"{}", status=200, multi_headers=cleaned)
    emitted = list(resp.items())
    link_values = [v for k, v in emitted if k.lower() == "link"]
    assert len(link_values) == 2

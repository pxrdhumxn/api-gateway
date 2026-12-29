"""Unit tests for SSRF validation, DNS pinning, and dev allowlist isolation."""

from __future__ import annotations

import socket
from unittest.mock import patch

import pytest

from gateway.ssrf import (
    SSRFError,
    build_host_header,
    is_ip_blocked,
    validate_and_resolve_upstream,
)


@pytest.mark.parametrize(
    "bad_url",
    [
        "ftp://example.com",
        "file:///etc/passwd",
        "http://user:pass@example.com",
        "http://example.com/path?query=1",
        "http://example.com/path#fragment",
        "http://example.com:99999",
        "http://127.0.0.1:8020",
        "http://localhost:8020",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://10.0.0.5:8080",
        "http://172.16.0.1:8000",
        "http://192.168.1.10",
        "http://[::1]:8020",
        "http://[::ffff:127.0.0.1]:8000",
        "http://[::ffff:169.254.169.254]",
        "http://0.0.0.0:8020",
    ],
)
def test_ssrf_blocks_dangerous_urls(bad_url):
    with pytest.raises(SSRFError):
        validate_and_resolve_upstream(bad_url, allowed_internal=[])


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "10.1.2.3",
        "172.20.0.5",
        "192.168.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "::1",
        "fe80::1",
        "fd00:ec2::254",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
    ],
)
def test_is_ip_blocked(ip):
    blocked, _ = is_ip_blocked(ip)
    assert blocked is True


def test_public_ip_allowed_and_pinned():
    fake_addrinfo = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
    with patch("gateway.ssrf.socket.getaddrinfo", return_value=fake_addrinfo):
        result = validate_and_resolve_upstream("https://example.com/api", allowed_internal=[])
    assert result.pinned_ip == "93.184.216.34"
    assert result.host_header == "example.com"
    assert result.scheme == "https"
    assert result.port == 443
    assert result.base_path == "/api"


def test_dns_rebinding_mixed_results_rejected():
    # If ANY resolved IP is private/metadata, the entire upstream is blocked.
    fake_addrinfo = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 80)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 80)),
    ]
    with patch("gateway.ssrf.socket.getaddrinfo", return_value=fake_addrinfo):
        with pytest.raises(SSRFError):
            validate_and_resolve_upstream("http://evil-rebind.example", allowed_internal=[])


def test_dev_allowlist_exact_host_port_only():
    fake_addrinfo = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("172.18.0.5", 8022))]
    with patch("gateway.ssrf.socket.getaddrinfo", return_value=fake_addrinfo):
        ok = validate_and_resolve_upstream(
            "http://demo-upstream:8022",
            allowed_internal=["demo-upstream:8022"],
        )
        assert ok.allowlisted is True
        assert ok.pinned_ip == "172.18.0.5"

    # Different port on same host MUST be rejected!
    with patch("gateway.ssrf.socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("172.18.0.5", 9999))]):
        with pytest.raises(SSRFError):
            validate_and_resolve_upstream(
                "http://demo-upstream:9999",
                allowed_internal=["demo-upstream:8022"],
            )


def test_host_header_ipv6_and_ports():
    assert build_host_header("http", "example.com", 80) == "example.com"
    assert build_host_header("https", "example.com", 443) == "example.com"
    assert build_host_header("http", "example.com", 8080) == "example.com:8080"
    assert build_host_header("http", "::1", 8022) == "[::1]:8022"

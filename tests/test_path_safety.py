"""Tests for path traversal, encoded bypass, and authority escape prevention."""

from __future__ import annotations

import pytest

from gateway.path_safety import (
    UnsafePathError,
    assert_same_origin,
    build_upstream_target_path,
    extract_raw_remaining_path,
    normalize_upstream_prefix,
    sanitize_path_for_log,
    validate_remaining_path,
)


@pytest.mark.parametrize(
    "bad_path",
    [
        "../admin",
        "a/../../etc/passwd",
        ".",
        "a/./b",
        "%2e%2e/secret",
        "%252e%252e/secret",
        "foo%2fbar",
        "foo%5cbar",
        "foo\\bar",
        "foo//bar",
        "foo%00bar",
        "foo\x00bar",
        "/leading-slash",
        "foo#frag",
        "foo?query=1",
    ],
)
def test_unsafe_paths_rejected(bad_path):
    with pytest.raises(UnsafePathError):
        validate_remaining_path(bad_path)


def test_safe_paths_and_query_preservation():
    target = build_upstream_target_path("/v1", "/api", "users/42", "active=true&sort=asc")
    assert target == "/v1/api/users/42?active=true&sort=asc"
    assert_same_origin("https://example.com/v1", f"https://example.com{target}")


def test_authority_escape_blocked():
    with pytest.raises(UnsafePathError):
        assert_same_origin("https://example.com", "https://evil.com/path")
    with pytest.raises(UnsafePathError):
        assert_same_origin("https://example.com", "http://example.com/path")


def test_raw_uri_preserves_encoded_traversal():
    meta = {"RAW_URI": "/gateway/demo-raw/%2e%2e/secret?x=1", "PATH_INFO": "/gateway/demo-raw/../secret"}
    rem = extract_raw_remaining_path(meta, "demo-raw")
    assert rem == "%2e%2e/secret"
    with pytest.raises(UnsafePathError):
        validate_remaining_path(rem)


def test_prefix_normalization_and_log_sanitization():
    assert normalize_upstream_prefix("api/v1/") == "/api/v1"
    assert normalize_upstream_prefix("/") == ""
    with pytest.raises(UnsafePathError):
        normalize_upstream_prefix("http://evil.com/x")
    assert sanitize_path_for_log("/gateway/demo/items?token=secret123#hash") == "/gateway/demo/items"

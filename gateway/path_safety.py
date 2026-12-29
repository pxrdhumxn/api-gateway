"""Safe path validation and URL joining for gateway forwarding.

Prevents path traversal, percent-encoded separator bypasses, double encoding,
backslashes, null bytes, and scheme/authority escape.
"""

from __future__ import annotations

from urllib.parse import unquote, urlsplit, urlunsplit


class UnsafePathError(ValueError):
    """Raised when a route prefix or incoming request path fails safety checks."""


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _validate_segment(segment: str) -> None:
    if "\\" in segment:
        raise UnsafePathError("Backslashes are not allowed in gateway paths.")
    if _has_control_chars(segment):
        raise UnsafePathError("Control characters are not allowed in gateway paths.")

    # Reject raw encoded separators and null bytes immediately.
    lower = segment.lower()
    if "%2f" in lower or "%5c" in lower or "%00" in lower:
        raise UnsafePathError("Encoded path separators or null bytes are not allowed.")

    # Iteratively decode (up to 3 rounds) to catch single/double/triple encoded traversal.
    candidate = segment
    for _ in range(3):
        decoded = unquote(candidate)
        if _has_control_chars(decoded):
            raise UnsafePathError("Encoded control characters are not allowed.")
        if "/" in decoded or "\\" in decoded or "\x00" in decoded:
            raise UnsafePathError("Encoded path separators are not allowed.")
        if decoded in {".", ".."}:
            raise UnsafePathError("Path traversal segments are not allowed.")
        if decoded == candidate:
            break
        candidate = decoded


def validate_remaining_path(raw_path: str) -> str:
    """Validate an incoming remaining path string (without leading slash or query).

    Returns a normalized safe path string (empty string or no leading slash).
    """
    if raw_path == "":
        return ""
    if raw_path.startswith("/") or "#" in raw_path or "?" in raw_path:
        raise UnsafePathError("Ambiguous or malformed remaining path.")
    if "\\" in raw_path or _has_control_chars(raw_path):
        raise UnsafePathError("Invalid characters in remaining path.")
    if "//" in raw_path:
        raise UnsafePathError("Empty path segments ('//') are not allowed.")

    parts = raw_path.split("/")
    for idx, part in enumerate(parts):
        if part == "":
            # Allow only a single trailing slash.
            if idx == len(parts) - 1:
                continue
            raise UnsafePathError("Empty path segments are not allowed.")
        _validate_segment(part)

    return raw_path


def normalize_upstream_prefix(prefix: str) -> str:
    """Validate and normalize an optional route ``upstream_path_prefix``.

    Returns either ``""`` or a normalized string starting with ``/`` and without
    a trailing slash (e.g. ``"/api/v1"``).
    """
    if not prefix:
        return ""
    raw = prefix.strip()
    if raw == "/":
        return ""
    if "://" in raw or raw.startswith("//") or "?" in raw or "#" in raw or "@" in raw:
        raise UnsafePathError("Upstream path prefix must be a relative path, not a URL.")
    if "\\" in raw or _has_control_chars(raw):
        raise UnsafePathError("Upstream path prefix contains invalid characters.")

    stripped = raw.strip("/")
    if not stripped:
        return ""
    validate_remaining_path(stripped)
    return "/" + stripped


def extract_raw_remaining_path(meta: dict, slug: str) -> str:
    """Extract the raw percent-encoded remaining path from WSGI META.

    Inspects ``RAW_URI`` when provided by Gunicorn so percent-encoded traversal
    sequences like ``%2e%2e`` and ``%2f`` are preserved for validation instead of
    being silently normalized by Django's URL resolver.
    """
    raw_uri = meta.get("RAW_URI") or meta.get("REQUEST_URI")
    if raw_uri:
        # Strip scheme/host if an absolute-form request target was sent.
        if raw_uri.startswith(("http://", "https://")):
            raise UnsafePathError("Absolute-form request targets are not permitted.")
        if "#" in raw_uri:
            raise UnsafePathError("Fragments are not allowed in request target.")
        raw_path = raw_uri.split("?", 1)[0]
    else:
        raw_path = meta.get("PATH_INFO", "")

    prefix = f"/gateway/{slug}"
    if raw_path == prefix:
        return ""
    if raw_path.startswith(prefix + "/"):
        return raw_path[len(prefix) + 1 :]
    raise UnsafePathError("Request path does not match gateway route prefix.")


def build_upstream_target_path(
    base_path: str,
    upstream_prefix: str,
    remaining_path: str,
    raw_query_string: str = "",
) -> str:
    """Safely join base path, fixed prefix, remaining path, and optional query."""
    safe_base = base_path.rstrip("/")
    safe_prefix = normalize_upstream_prefix(upstream_prefix)
    safe_remaining = validate_remaining_path(remaining_path)

    joined = f"{safe_base}{safe_prefix}"
    if safe_remaining:
        joined = f"{joined}/{safe_remaining}" if joined else f"/{safe_remaining}"
    elif not joined:
        joined = "/"

    if not joined.startswith("/"):
        joined = "/" + joined

    if raw_query_string:
        if "\r" in raw_query_string or "\n" in raw_query_string or "\x00" in raw_query_string:
            raise UnsafePathError("Invalid characters in query string.")
        return f"{joined}?{raw_query_string}"
    return joined


def assert_same_origin(base_url: str, final_url: str) -> None:
    """Verify combined URL never escapes the configured upstream scheme or authority."""
    base = urlsplit(base_url)
    final = urlsplit(final_url)
    if (
        base.scheme.lower() != final.scheme.lower()
        or base.netloc.lower() != final.netloc.lower()
    ):
        raise UnsafePathError("Combined upstream URL escaped configured scheme or authority.")
    if final.username is not None or final.password is not None:
        raise UnsafePathError("Combined upstream URL unexpectedly contains credentials.")
    # Rebuild sanity check
    _ = urlunsplit((base.scheme, base.netloc, final.path, final.query, ""))


def sanitize_path_for_log(path: str) -> str:
    """Return a bounded, query-free path suitable for UsageRecord storage."""
    clean = path.split("?", 1)[0].split("#", 1)[0]
    if len(clean) > 255:
        clean = clean[:255]
    return clean

"""Safe HTTP upstream forwarding using a bounded, DNS-pinned urllib3 pool.

Design notes:
- Uses a per-process bounded ``PoolManager`` (no unbounded sockets).
- Redirects are disabled (``redirect=False``).
- Automatic retries are disabled (``retries=False``) so non-idempotent requests
  are never replayed accidentally.
- Responses are read incrementally with a strict byte cap (``MAX_RESPONSE_BODY_BYTES``).
- ``decode_content=False`` preserves upstream ``Content-Encoding`` verbatim and
  avoids decompression-bomb or ``Content-Length`` mismatch bugs.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass

from django.conf import settings
from urllib3.exceptions import (
    HTTPError,
    MaxRetryError,
    NewConnectionError,
    ProtocolError,
    ReadTimeoutError,
    SSLError,
    TimeoutError as Urllib3TimeoutError,
)
from urllib3.util import Timeout

from .headers import BODYLESS_STATUS_CODES, sanitize_request_headers, sanitize_response_headers
from .ssrf import (
    SSRFError,
    create_pinned_pool_manager,
    reset_pinned_ip,
    set_pinned_ip,
    validate_and_resolve_upstream,
)

_pool_lock = threading.Lock()
_pool_manager = None


def get_pool_manager():
    global _pool_manager
    if _pool_manager is not None:
        return _pool_manager
    with _pool_lock:
        if _pool_manager is None:
            _pool_manager = create_pinned_pool_manager(
                num_pools=int(getattr(settings, "GATEWAY_POOL_NUM_POOLS", 32)),
                maxsize=int(getattr(settings, "GATEWAY_POOL_MAXSIZE", 16)),
            )
        return _pool_manager


class UpstreamFailure(Exception):
    """Structured upstream forwarding failure mapped directly to HTTP status."""

    def __init__(self, message: str, *, status_code: int, error_category: str, upstream_duration_ms: float):
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.error_category = error_category
        self.upstream_duration_ms = upstream_duration_ms


@dataclass(frozen=True)
class UpstreamResult:
    status_code: int
    raw_headers: list[tuple[str, str]]
    sanitized_headers: list[tuple[str, str]]
    body: bytes
    content_length_override: str | None
    upstream_duration_ms: float


def _read_bounded_body(response, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    chunk_size = 32_768
    while True:
        chunk = response.read(chunk_size, decode_content=False)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ValueError("Response body exceeded configured limit.")
        chunks.append(chunk)
    return b"".join(chunks)


def _extract_raw_header_pairs(headers) -> list[tuple[str, str]]:
    """Preserve every distinct repeated header emitted by the upstream server."""
    if hasattr(headers, "iteritems"):
        return [(str(k), str(v)) for k, v in headers.iteritems()]
    if hasattr(headers, "getlist"):
        pairs: list[tuple[str, str]] = []
        seen: set[str] = set()
        for key in headers.keys():
            lk = key.lower()
            if lk in seen:
                continue
            seen.add(lk)
            for val in headers.getlist(key):
                pairs.append((str(key), str(val)))
        return pairs
    return [(str(k), str(v)) for k, v in headers.items()]


def forward_request(
    *,
    method: str,
    base_url: str,
    target_path: str,
    inbound_headers: dict[str, str],
    body: bytes,
    connect_timeout_ms: int,
    read_timeout_ms: int,
) -> UpstreamResult:
    """Validate upstream via SSRF policy and forward a single bounded HTTP request."""
    started = time.perf_counter()

    try:
        validated = validate_and_resolve_upstream(base_url, check_dns=True)
    except SSRFError as exc:
        elapsed = (time.perf_counter() - started) * 1000.0
        raise UpstreamFailure(
            f"Upstream destination blocked by security policy: {exc}",
            status_code=502,
            error_category="ssrf_blocked",
            upstream_duration_ms=elapsed,
        ) from exc

    full_url = f"{validated.scheme}://{validated.host_header}{target_path}"
    outbound_headers = sanitize_request_headers(
        inbound_headers,
        upstream_host_header=validated.host_header,
    )

    timeout = Timeout(
        connect=max(0.1, connect_timeout_ms / 1000.0),
        read=max(0.1, read_timeout_ms / 1000.0),
    )

    max_response_bytes = int(getattr(settings, "MAX_RESPONSE_BODY_BYTES", 2_097_152))
    request_body = body if body and method not in {"GET", "HEAD"} else None

    token = set_pinned_ip(validated.pinned_ip)
    response = None
    try:
        pool = get_pool_manager()
        response = pool.request(
            method=method,
            url=full_url,
            body=request_body,
            headers=outbound_headers,
            redirect=False,
            retries=False,
            timeout=timeout,
            preload_content=False,
        )
        raw_pairs = _extract_raw_header_pairs(response.headers)
        sanitized_pairs = sanitize_response_headers(raw_pairs)
        status_code = int(response.status)

        upstream_content_length = response.headers.get("Content-Length")
        if method == "HEAD" or status_code in BODYLESS_STATUS_CODES:
            resp_body = b""
            content_length_override = upstream_content_length if method == "HEAD" else None
        else:
            # Fast reject if declared Content-Length already exceeds our cap.
            if upstream_content_length:
                try:
                    if int(upstream_content_length) > max_response_bytes:
                        raise UpstreamFailure(
                            "Upstream response exceeds maximum allowed size.",
                            status_code=502,
                            error_category="response_too_large",
                            upstream_duration_ms=(time.perf_counter() - started) * 1000.0,
                        )
                except ValueError:
                    pass
            try:
                resp_body = _read_bounded_body(response, max_response_bytes)
            except ValueError as exc:
                raise UpstreamFailure(
                    "Upstream response exceeds maximum allowed size.",
                    status_code=502,
                    error_category="response_too_large",
                    upstream_duration_ms=(time.perf_counter() - started) * 1000.0,
                ) from exc
            content_length_override = str(len(resp_body))

        elapsed = (time.perf_counter() - started) * 1000.0
        return UpstreamResult(
            status_code=status_code,
            raw_headers=raw_pairs,
            sanitized_headers=sanitized_pairs,
            body=resp_body,
            content_length_override=content_length_override,
            upstream_duration_ms=elapsed,
        )

    except UpstreamFailure:
        raise
    except (ReadTimeoutError, Urllib3TimeoutError, TimeoutError) as exc:
        elapsed = (time.perf_counter() - started) * 1000.0
        raise UpstreamFailure(
            "Upstream service timed out.",
            status_code=504,
            error_category="upstream_timeout",
            upstream_duration_ms=elapsed,
        ) from exc
    except (SSLError, NewConnectionError, ProtocolError, MaxRetryError, HTTPError, OSError) as exc:
        elapsed = (time.perf_counter() - started) * 1000.0
        # Map underlying timeout wrapped by urllib3.
        if "timed out" in str(exc).lower() or isinstance(getattr(exc, "reason", None), (TimeoutError, ReadTimeoutError)):
            raise UpstreamFailure(
                "Upstream service timed out.",
                status_code=504,
                error_category="upstream_timeout",
                upstream_duration_ms=elapsed,
            ) from exc
        raise UpstreamFailure(
            "Upstream connection or protocol error.",
            status_code=502,
            error_category="upstream_error",
            upstream_duration_ms=elapsed,
        ) from exc
    finally:
        if response is not None:
            try:
                response.release_conn()
            except Exception:
                pass
        reset_pinned_ip(token)

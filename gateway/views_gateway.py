"""Public HTTP gateway listener view (mounted exclusively on port 8021).

Request execution order:
1. Request ID generation (always server-side UUIDv4).
2. Route lookup by globally unique slug (404 if unknown or disabled).
3. API key authentication via ``X-API-Key`` header (401 if missing/invalid/revoked/expired).
4. Route permission & HTTP method checks (403 if unauthorized route; 405 with Allow if disallowed method).
5. Path safety & request body size validation (400 if unsafe path; 413 if body exceeds cap).
6. Atomic Redis rate-limit & daily UTC quota check (429 if exceeded; 503 fail-closed if Redis down).
7. Optional eligible GET response cache lookup (X-Cache: HIT on hit).
8. Safe SSRF-validated, DNS-pinned upstream forwarding (502/504 on failure/timeout).
9. Header sanitization, bodyless/HEAD handling, optional eligible cache write.
10. Asynchronous sanitized usage record dispatch (deduped by request_id).
"""

from __future__ import annotations

import json
import time
import uuid

from django.conf import settings
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.views.decorators.csrf import csrf_exempt

from .config_cache import get_api_key_snapshot, get_route_snapshot
from .headers import BODYLESS_STATUS_CODES, GatewayHttpResponse
from .path_safety import (
    UnsafePathError,
    assert_same_origin,
    build_upstream_target_path,
    extract_raw_remaining_path,
    sanitize_path_for_log,
)
from .proxy import UpstreamFailure, forward_request
from .rate_limit import RateLimiterUnavailable, check_and_consume
from .response_cache import (
    build_cache_key,
    compute_cache_ttl,
    get_cached_response,
    set_cached_response,
)
from .security import KEY_HEADER_NAME, parse_key_prefix, verify_api_key
from .ssrf import SSRFError, validate_base_url_syntax
from .usage import build_usage_payload, dispatch_usage_event


def _json_error(
    message: str,
    *,
    status: int,
    request_id: str,
    error_code: str,
    extra_headers: dict[str, str] | None = None,
) -> JsonResponse:
    response = JsonResponse(
        {
            "error": error_code,
            "message": message,
            "request_id": request_id,
        },
        status=status,
    )
    response["X-Request-ID"] = request_id
    response["Cache-Control"] = "no-store"
    if extra_headers:
        for k, v in extra_headers.items():
            response[k] = v
    return response


def _read_bounded_request_body(request: HttpRequest, max_bytes: int) -> tuple[bytes, bool]:
    """Read request body up to ``max_bytes``. Returns ``(body, exceeded)``."""
    raw_cl = request.META.get("CONTENT_LENGTH")
    declared_length: int | None = None
    if raw_cl not in (None, ""):
        try:
            declared_length = int(raw_cl)
        except ValueError:
            declared_length = None
        if declared_length is not None and declared_length > max_bytes:
            return b"", True
        if declared_length == 0:
            return b"", False

    transfer_encoding = request.META.get("HTTP_TRANSFER_ENCODING", "").lower()
    is_chunked = "chunked" in transfer_encoding

    # Per RFC 9112 §6.3, requests without Content-Length and without chunked
    # Transfer-Encoding carry no body (also avoids reading past Django FakePayload).
    if declared_length is None and not is_chunked:
        return b"", False

    stream = request.META.get("wsgi.input")
    if stream is None:
        raw = request.body
        if len(raw) > max_bytes:
            return b"", True
        return raw, False

    if declared_length is not None and declared_length > 0:
        data = stream.read(declared_length)
        if len(data) > max_bytes:
            return b"", True
        return data, False

    # Chunked transfer encoding: read bounded chunks incrementally.
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = stream.read(min(65_536, max_bytes - total + 1))
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            return b"", True
        chunks.append(chunk)
    return b"".join(chunks), False


def _record(
    *,
    request_id: str,
    started: float,
    owner_id: int,
    method: str,
    path: str,
    status_code: int,
    upstream_duration_ms: float | None = None,
    api_key_id: int | None = None,
    api_key_prefix: str = "",
    route_id: int | None = None,
    route_slug: str = "",
    service_id: int | None = None,
    service_name: str = "",
    error_category: str = "",
    is_gateway_error: bool = False,
    cache_status: str = "bypass",
    response_bytes: int = 0,
) -> None:
    gateway_ms = (time.perf_counter() - started) * 1000.0
    payload = build_usage_payload(
        request_id=request_id,
        owner_id=owner_id,
        method=method,
        path=sanitize_path_for_log(path),
        status_code=status_code,
        gateway_duration_ms=gateway_ms,
        upstream_duration_ms=upstream_duration_ms,
        api_key_id=api_key_id,
        api_key_prefix=api_key_prefix,
        route_id=route_id,
        route_slug=route_slug,
        service_id=service_id,
        service_name=service_name,
        error_category=error_category,
        is_gateway_error=is_gateway_error,
        cache_status=cache_status,
        response_bytes=response_bytes,
    )
    dispatch_usage_event(payload)


def _extract_inbound_headers(request: HttpRequest) -> dict[str, str]:
    headers: dict[str, str] = {}
    for key, value in request.headers.items():
        headers[key] = value
    return headers


@csrf_exempt
def gateway_proxy_view(request: HttpRequest, slug: str, remaining_path: str = "") -> HttpResponse:
    """Handle all public requests routed through ``/gateway/<slug>/<remaining-path>``."""
    # Step 1: Request ID generation
    started = time.perf_counter()
    request_id = str(uuid.uuid4())
    method = request.method.upper()
    safe_log_path = sanitize_path_for_log(request.path)

    # Step 2: Route lookup
    route = get_route_snapshot(slug.strip().lower())
    if route is None or not route.is_enabled or not route.service_is_enabled:
        if route is not None:
            _record(
                request_id=request_id,
                started=started,
                owner_id=route.owner_id,
                method=method,
                path=safe_log_path,
                status_code=404,
                route_id=route.id,
                route_slug=route.slug,
                service_id=route.service_id,
                service_name=route.service_name,
                error_category="route_disabled",
                is_gateway_error=True,
            )
        return _json_error(
            "Gateway route not found.",
            status=404,
            request_id=request_id,
            error_code="route_not_found",
        )

    # Step 3: API key authentication (header ONLY; query-string credentials ignored)
    raw_key = request.headers.get(KEY_HEADER_NAME, "").strip()
    if not raw_key:
        _record(
            request_id=request_id,
            started=started,
            owner_id=route.owner_id,
            method=method,
            path=safe_log_path,
            status_code=401,
            route_id=route.id,
            route_slug=route.slug,
            service_id=route.service_id,
            service_name=route.service_name,
            error_category="missing_key",
            is_gateway_error=True,
        )
        return _json_error(
            f"Missing API key in {KEY_HEADER_NAME} header.",
            status=401,
            request_id=request_id,
            error_code="missing_api_key",
        )

    key_prefix = parse_key_prefix(raw_key)
    api_key = get_api_key_snapshot(key_prefix) if key_prefix else None
    if api_key is None or not verify_api_key(raw_key, api_key.key_hash):
        _record(
            request_id=request_id,
            started=started,
            owner_id=route.owner_id,
            method=method,
            path=safe_log_path,
            status_code=401,
            api_key_prefix=key_prefix or "",
            route_id=route.id,
            route_slug=route.slug,
            service_id=route.service_id,
            service_name=route.service_name,
            error_category="invalid_key",
            is_gateway_error=True,
        )
        return _json_error(
            "Invalid API key.",
            status=401,
            request_id=request_id,
            error_code="invalid_api_key",
        )

    if api_key.is_revoked:
        _record(
            request_id=request_id,
            started=started,
            owner_id=api_key.owner_id,
            method=method,
            path=safe_log_path,
            status_code=401,
            api_key_id=api_key.id,
            api_key_prefix=api_key.key_prefix,
            route_id=route.id,
            route_slug=route.slug,
            service_id=route.service_id,
            service_name=route.service_name,
            error_category="revoked_key",
            is_gateway_error=True,
        )
        return _json_error(
            "API key has been revoked.",
            status=401,
            request_id=request_id,
            error_code="api_key_revoked",
        )

    if api_key.is_expired_now():
        _record(
            request_id=request_id,
            started=started,
            owner_id=api_key.owner_id,
            method=method,
            path=safe_log_path,
            status_code=401,
            api_key_id=api_key.id,
            api_key_prefix=api_key.key_prefix,
            route_id=route.id,
            route_slug=route.slug,
            service_id=route.service_id,
            service_name=route.service_name,
            error_category="expired_key",
            is_gateway_error=True,
        )
        return _json_error(
            "API key has expired.",
            status=401,
            request_id=request_id,
            error_code="api_key_expired",
        )

    # Step 4: Route permission & HTTP method checks
    if api_key.owner_id != route.owner_id or route.id not in api_key.allowed_route_ids:
        _record(
            request_id=request_id,
            started=started,
            owner_id=api_key.owner_id,
            method=method,
            path=safe_log_path,
            status_code=403,
            api_key_id=api_key.id,
            api_key_prefix=api_key.key_prefix,
            route_id=route.id,
            route_slug=route.slug,
            service_id=route.service_id,
            service_name=route.service_name,
            error_category="forbidden_route",
            is_gateway_error=True,
        )
        return _json_error(
            "API key does not have access to this route.",
            status=403,
            request_id=request_id,
            error_code="forbidden_route",
        )

    if method not in route.allowed_methods:
        allow_header = ", ".join(route.allowed_methods)
        _record(
            request_id=request_id,
            started=started,
            owner_id=route.owner_id,
            method=method,
            path=safe_log_path,
            status_code=405,
            api_key_id=api_key.id,
            api_key_prefix=api_key.key_prefix,
            route_id=route.id,
            route_slug=route.slug,
            service_id=route.service_id,
            service_name=route.service_name,
            error_category="method_not_allowed",
            is_gateway_error=True,
        )
        return _json_error(
            f"HTTP method {method} is not allowed on this route.",
            status=405,
            request_id=request_id,
            error_code="method_not_allowed",
            extra_headers={"Allow": allow_header},
        )

    # Step 5: Path safety & bounded request body check
    try:
        raw_remaining = extract_raw_remaining_path(request.META, slug)
        scheme, hostname, port, base_path = validate_base_url_syntax(route.service_base_url)
        from .ssrf import build_host_header

        host_header = build_host_header(scheme, hostname, port)
        raw_query = request.META.get("QUERY_STRING", "")
        target_path = build_upstream_target_path(
            base_path,
            route.upstream_path_prefix,
            raw_remaining,
            raw_query,
        )
        # Ensure final combined URL never escapes configured scheme/authority.
        assert_same_origin(
            route.service_base_url,
            f"{scheme}://{host_header}{target_path}",
        )
    except (UnsafePathError, SSRFError) as exc:
        _record(
            request_id=request_id,
            started=started,
            owner_id=route.owner_id,
            method=method,
            path=safe_log_path,
            status_code=400,
            api_key_id=api_key.id,
            api_key_prefix=api_key.key_prefix,
            route_id=route.id,
            route_slug=route.slug,
            service_id=route.service_id,
            service_name=route.service_name,
            error_category="invalid_path",
            is_gateway_error=True,
        )
        return _json_error(
            str(exc),
            status=400,
            request_id=request_id,
            error_code="invalid_path",
        )

    max_req_bytes = int(getattr(settings, "MAX_REQUEST_BODY_BYTES", 1_048_576))
    request_body, body_too_large = _read_bounded_request_body(request, max_req_bytes)
    if body_too_large:
        _record(
            request_id=request_id,
            started=started,
            owner_id=route.owner_id,
            method=method,
            path=safe_log_path,
            status_code=413,
            api_key_id=api_key.id,
            api_key_prefix=api_key.key_prefix,
            route_id=route.id,
            route_slug=route.slug,
            service_id=route.service_id,
            service_name=route.service_name,
            error_category="payload_too_large",
            is_gateway_error=True,
        )
        return _json_error(
            f"Request body exceeds maximum allowed size ({max_req_bytes} bytes).",
            status=413,
            request_id=request_id,
            error_code="payload_too_large",
        )

    # Step 6: Rate limit & daily UTC quota enforcement (fail closed if Redis is down)
    try:
        rl = check_and_consume(
            api_key_id=api_key.id,
            rate_limit_per_minute=api_key.rate_limit_per_minute,
            daily_quota=api_key.daily_quota,
        )
    except RateLimiterUnavailable:
        _record(
            request_id=request_id,
            started=started,
            owner_id=route.owner_id,
            method=method,
            path=safe_log_path,
            status_code=503,
            api_key_id=api_key.id,
            api_key_prefix=api_key.key_prefix,
            route_id=route.id,
            route_slug=route.slug,
            service_id=route.service_id,
            service_name=route.service_name,
            error_category="redis_unavailable",
            is_gateway_error=True,
        )
        return _json_error(
            "Rate limiting service is temporarily unavailable.",
            status=503,
            request_id=request_id,
            error_code="service_unavailable",
        )

    rl_headers = rl.to_headers()
    if not rl.allowed:
        msg = (
            "Per-minute rate limit exceeded."
            if rl.reason == "rate_limited"
            else "Daily UTC request quota exceeded."
        )
        _record(
            request_id=request_id,
            started=started,
            owner_id=route.owner_id,
            method=method,
            path=safe_log_path,
            status_code=429,
            api_key_id=api_key.id,
            api_key_prefix=api_key.key_prefix,
            route_id=route.id,
            route_slug=route.slug,
            service_id=route.service_id,
            service_name=route.service_name,
            error_category=rl.reason,
            is_gateway_error=True,
        )
        return _json_error(
            msg,
            status=429,
            request_id=request_id,
            error_code=rl.reason,
            extra_headers=rl_headers,
        )

    # Step 7: Optional eligible GET response cache lookup
    inbound_headers = _extract_inbound_headers(request)
    normalized_accept = request.headers.get("Accept", "")
    normalized_accept_encoding = request.headers.get("Accept-Encoding", "identity")
    cache_eligible_request = route.cache_enabled and method == "GET"
    cache_key: str | None = None

    if cache_eligible_request:
        cache_key = build_cache_key(
            api_key_id=api_key.id,
            route_id=route.id,
            route_config_version=route.config_version,
            service_config_version=route.service_config_version,
            path=target_path.split("?", 1)[0],
            raw_query_string=raw_query,
            accept_header=normalized_accept,
            accept_encoding_header=normalized_accept_encoding,
        )
        cached = get_cached_response(cache_key)
        if cached is not None:
            response = GatewayHttpResponse(
                content=cached.body,
                status=cached.status_code,
                multi_headers=cached.headers,
            )
            response["Content-Length"] = str(len(cached.body))
            response["X-Request-ID"] = request_id
            response["X-Cache"] = "HIT"
            for hk, hv in rl_headers.items():
                response[hk] = hv

            _record(
                request_id=request_id,
                started=started,
                owner_id=route.owner_id,
                method=method,
                path=safe_log_path,
                status_code=cached.status_code,
                upstream_duration_ms=0.0,
                api_key_id=api_key.id,
                api_key_prefix=api_key.key_prefix,
                route_id=route.id,
                route_slug=route.slug,
                service_id=route.service_id,
                service_name=route.service_name,
                cache_status="hit",
                response_bytes=len(cached.body),
            )
            return response

    # Step 8: Safe upstream forwarding
    try:
        upstream = forward_request(
            method=method,
            base_url=route.service_base_url,
            target_path=target_path,
            inbound_headers=inbound_headers,
            body=request_body,
            connect_timeout_ms=route.connect_timeout_ms,
            read_timeout_ms=route.read_timeout_ms,
        )
    except UpstreamFailure as exc:
        _record(
            request_id=request_id,
            started=started,
            owner_id=route.owner_id,
            method=method,
            path=safe_log_path,
            status_code=exc.status_code,
            upstream_duration_ms=exc.upstream_duration_ms,
            api_key_id=api_key.id,
            api_key_prefix=api_key.key_prefix,
            route_id=route.id,
            route_slug=route.slug,
            service_id=route.service_id,
            service_name=route.service_name,
            error_category=exc.error_category,
            is_gateway_error=True,
            cache_status="miss" if cache_eligible_request else "bypass",
        )
        return _json_error(
            exc.message,
            status=exc.status_code,
            request_id=request_id,
            error_code=exc.error_category,
            extra_headers={**rl_headers, "X-Cache": "BYPASS"},
        )

    # Step 9: Bounded response handling & optional cache write
    cache_status = "bypass"
    if cache_eligible_request and cache_key is not None:
        ttl = compute_cache_ttl(
            method=method,
            route_cache_enabled=route.cache_enabled,
            route_ttl_seconds=route.cache_ttl_seconds,
            status_code=upstream.status_code,
            raw_response_headers=upstream.raw_headers,
            body_size=len(upstream.body),
        )
        if ttl is not None:
            set_cached_response(
                cache_key,
                status_code=upstream.status_code,
                body=upstream.body,
                headers=upstream.sanitized_headers,
                ttl_seconds=ttl,
            )
            cache_status = "miss"
        else:
            cache_status = "bypass"

    response = GatewayHttpResponse(
        content=upstream.body,
        status=upstream.status_code,
        multi_headers=upstream.sanitized_headers,
    )
    if upstream.status_code in BODYLESS_STATUS_CODES:
        response.content = b""
        if "Content-Length" in response.headers:
            del response.headers["Content-Length"]
    elif upstream.content_length_override is not None:
        response["Content-Length"] = upstream.content_length_override

    response["X-Request-ID"] = request_id
    response["X-Cache"] = cache_status.upper()
    for hk, hv in rl_headers.items():
        response[hk] = hv

    # Step 10: Asynchronous usage recording
    _record(
        request_id=request_id,
        started=started,
        owner_id=route.owner_id,
        method=method,
        path=safe_log_path,
        status_code=upstream.status_code,
        upstream_duration_ms=upstream.upstream_duration_ms,
        api_key_id=api_key.id,
        api_key_prefix=api_key.key_prefix,
        route_id=route.id,
        route_slug=route.slug,
        service_id=route.service_id,
        service_name=route.service_name,
        cache_status=cache_status,
        response_bytes=len(upstream.body),
    )
    return response


def gateway_json_404(request: HttpRequest, exception=None) -> HttpResponse:
    request_id = str(uuid.uuid4())
    response = HttpResponse(
        json.dumps(
            {
                "error": "not_found",
                "message": "Resource not available on the public gateway listener.",
                "request_id": request_id,
            }
        ),
        status=404,
        content_type="application/json",
    )
    response["X-Request-ID"] = request_id
    return response


def gateway_json_500(request: HttpRequest) -> HttpResponse:
    request_id = str(uuid.uuid4())
    response = HttpResponse(
        json.dumps(
            {
                "error": "internal_error",
                "message": "An unexpected gateway error occurred.",
                "request_id": request_id,
            }
        ),
        status=500,
        content_type="application/json",
    )
    response["X-Request-ID"] = request_id
    return response

"""Conservative, opt-in Redis response caching for eligible GET requests.

Key guarantees:
- Cache lookup happens ONLY after auth, permission, method, and rate-limit checks.
- Entries are partitioned by API key ID, route ID, route config_version,
  service config_version, normalized path, raw query string, Accept, and
  Accept-Encoding.
- Only HTTP 200 GET responses without ``no-store``, ``private``, ``no-cache``,
  or ``Set-Cookie`` are cached.
- ``Vary`` is respected: ``*`` or any header other than ``Accept`` /
  ``Accept-Encoding`` bypasses caching.
- ``HEAD`` never reads or overwrites ``GET`` cache entries.
- Bounded body size and short TTL (min of route TTL and upstream ``max-age``).
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
from dataclasses import dataclass
from typing import Iterable

from django.conf import settings
from redis.exceptions import RedisError

from .redis_client import get_redis_client

logger = logging.getLogger(__name__)

SUPPORTED_VARY_HEADERS: frozenset[str] = frozenset({"accept", "accept-encoding"})
RESPONSE_CACHE_PREFIX = "gwresp:v1:"
_MAX_AGE_RE = re.compile(r"(?:^|,)\s*max-age\s*=\s*\"?(\d+)\"?", re.IGNORECASE)


@dataclass(frozen=True)
class CachedResponse:
    status_code: int
    body: bytes
    headers: list[tuple[str, str]]


def build_cache_key(
    *,
    api_key_id: int,
    route_id: int,
    route_config_version: int,
    service_config_version: int,
    path: str,
    raw_query_string: str,
    accept_header: str,
    accept_encoding_header: str,
) -> str:
    """Build a deterministic SHA-256 cache key partitioned across all variant inputs."""
    canonical = json.dumps(
        [
            "v1",
            api_key_id,
            route_id,
            route_config_version,
            service_config_version,
            path,
            raw_query_string,
            accept_header.strip().lower(),
            accept_encoding_header.strip().lower(),
        ],
        separators=(",", ":"),
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return f"{RESPONSE_CACHE_PREFIX}{digest}"


def compute_cache_ttl(
    *,
    method: str,
    route_cache_enabled: bool,
    route_ttl_seconds: int,
    status_code: int,
    raw_response_headers: Iterable[tuple[str, str]],
    body_size: int,
) -> int | None:
    """Return effective TTL in seconds if response is cacheable, else ``None``."""
    if not route_cache_enabled:
        return None
    if method.upper() != "GET":
        return None
    if status_code != 200:
        return None

    max_cacheable_bytes = int(getattr(settings, "MAX_CACHEABLE_BODY_BYTES", 524_288))
    if body_size > max_cacheable_bytes:
        return None

    cache_controls: list[str] = []
    vary_values: list[str] = []
    for name, value in raw_response_headers:
        lower = name.lower()
        if lower == "set-cookie":
            return None
        if lower == "cache-control":
            cache_controls.append(value)
        elif lower == "vary":
            vary_values.append(value)

    # Reject unsupported Vary headers (or wildcard *).
    for vary_header in vary_values:
        for token in vary_header.split(","):
            cleaned = token.strip().lower()
            if not cleaned:
                continue
            if cleaned == "*" or cleaned not in SUPPORTED_VARY_HEADERS:
                return None

    # Parse Cache-Control directives conservatively.
    max_age_override: int | None = None
    for cc in cache_controls:
        directives = [part.strip().lower() for part in cc.split(",") if part.strip()]
        for directive in directives:
            directive_name = directive.split("=", 1)[0].strip()
            if directive_name in {"no-store", "private", "no-cache"}:
                return None
        match = _MAX_AGE_RE.search(cc)
        if match:
            age = int(match.group(1))
            if age <= 0:
                return None
            max_age_override = age if max_age_override is None else min(max_age_override, age)

    max_allowed = int(getattr(settings, "MAX_CACHE_TTL_SECONDS", 300))
    ttl = min(int(route_ttl_seconds), max_allowed)
    if max_age_override is not None:
        ttl = min(ttl, max_age_override)
    return ttl if ttl > 0 else None


def get_cached_response(cache_key: str) -> CachedResponse | None:
    try:
        raw = get_redis_client().get(cache_key)
        if raw is None:
            return None
        data = json.loads(raw.decode("utf-8"))
        return CachedResponse(
            status_code=int(data["status_code"]),
            body=base64.b64decode(data["body_b64"].encode("ascii")),
            headers=[(str(k), str(v)) for k, v in data["headers"]],
        )
    except (RedisError, ValueError, KeyError) as exc:
        logger.warning("Response cache read error: %s", exc.__class__.__name__)
        return None


def set_cached_response(
    cache_key: str,
    *,
    status_code: int,
    body: bytes,
    headers: list[tuple[str, str]],
    ttl_seconds: int,
) -> None:
    if ttl_seconds <= 0:
        return
    payload = json.dumps(
        {
            "status_code": status_code,
            "body_b64": base64.b64encode(body).decode("ascii"),
            "headers": [[k, v] for k, v in headers],
        },
        separators=(",", ":"),
    )
    try:
        get_redis_client().setex(cache_key, ttl_seconds, payload)
    except RedisError as exc:
        logger.warning("Response cache write error: %s", exc.__class__.__name__)

"""Short-TTL Redis cache for gateway route and API key configuration.

Invalidation strategy:
- Every ``GatewayRoute``, ``UpstreamService``, and ``ApiKey`` save/delete and
  ``ApiKey.allowed_routes`` M2M change immediately deletes the corresponding
  Redis cache key via Django signals (``gateway/signals.py``).
- Additionally, entries carry a short TTL (default 60s) as defense in depth.
- ``ApiKey.expires_at`` is ALWAYS re-checked against current UTC time on every
  request even on a config-cache hit.
- Because auth runs BEFORE response cache lookup, revocation and expiry take
  effect immediately even for cached GET responses.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from datetime import datetime, timezone as dt_timezone

from django.conf import settings
from django.utils import timezone
from redis.exceptions import RedisError

from .models import ApiKey, GatewayRoute
from .redis_client import get_redis_client

logger = logging.getLogger(__name__)

ROUTE_KEY_PREFIX = "gwcfg:route:"
APIKEY_KEY_PREFIX = "gwcfg:key:"


@dataclass(frozen=True)
class RouteSnapshot:
    id: int
    owner_id: int
    slug: str
    is_enabled: bool
    allowed_methods: tuple[str, ...]
    upstream_path_prefix: str
    cache_enabled: bool
    cache_ttl_seconds: int
    config_version: int
    service_id: int
    service_name: str
    service_base_url: str
    service_is_enabled: bool
    connect_timeout_ms: int
    read_timeout_ms: int
    service_config_version: int


@dataclass(frozen=True)
class ApiKeySnapshot:
    id: int
    owner_id: int
    key_prefix: str
    key_hash: str
    allowed_route_ids: frozenset[int]
    expires_at_iso: str | None
    rate_limit_per_minute: int
    daily_quota: int
    is_revoked: bool
    config_version: int

    def is_expired_now(self) -> bool:
        if not self.expires_at_iso:
            return False
        expires_at = datetime.fromisoformat(self.expires_at_iso)
        if timezone.is_naive(expires_at):
            expires_at = timezone.make_aware(expires_at, timezone=dt_timezone.utc)
        return expires_at <= timezone.now()


def _route_to_snapshot(route: GatewayRoute) -> RouteSnapshot:
    svc = route.service
    return RouteSnapshot(
        id=route.id,
        owner_id=route.owner_id,
        slug=route.slug,
        is_enabled=route.is_enabled,
        allowed_methods=tuple(route.allowed_methods or ()),
        upstream_path_prefix=route.upstream_path_prefix or "",
        cache_enabled=route.cache_enabled,
        cache_ttl_seconds=route.cache_ttl_seconds,
        config_version=route.config_version,
        service_id=svc.id,
        service_name=svc.name,
        service_base_url=svc.base_url,
        service_is_enabled=svc.is_enabled,
        connect_timeout_ms=svc.connect_timeout_ms,
        read_timeout_ms=svc.read_timeout_ms,
        service_config_version=svc.config_version,
    )


def _apikey_to_snapshot(api_key: ApiKey) -> ApiKeySnapshot:
    route_ids = frozenset(api_key.allowed_routes.values_list("id", flat=True))
    return ApiKeySnapshot(
        id=api_key.id,
        owner_id=api_key.owner_id,
        key_prefix=api_key.key_prefix,
        key_hash=api_key.key_hash,
        allowed_route_ids=route_ids,
        expires_at_iso=api_key.expires_at.isoformat() if api_key.expires_at else None,
        rate_limit_per_minute=api_key.rate_limit_per_minute,
        daily_quota=api_key.daily_quota,
        is_revoked=api_key.is_revoked,
        config_version=api_key.config_version,
    )


def _cache_ttl() -> int:
    return max(5, int(getattr(settings, "GATEWAY_CONFIG_CACHE_TTL_SECONDS", 60)))


def get_route_snapshot(slug: str) -> RouteSnapshot | None:
    """Load a route snapshot by slug via Redis cache, falling back to PostgreSQL."""
    redis_key = f"{ROUTE_KEY_PREFIX}{slug}"
    try:
        cached = get_redis_client().get(redis_key)
        if cached is not None:
            data = json.loads(cached.decode("utf-8"))
            if data.get("missing"):
                return None
            return RouteSnapshot(
                id=data["id"],
                owner_id=data["owner_id"],
                slug=data["slug"],
                is_enabled=data["is_enabled"],
                allowed_methods=tuple(data["allowed_methods"]),
                upstream_path_prefix=data["upstream_path_prefix"],
                cache_enabled=data["cache_enabled"],
                cache_ttl_seconds=data["cache_ttl_seconds"],
                config_version=data["config_version"],
                service_id=data["service_id"],
                service_name=data["service_name"],
                service_base_url=data["service_base_url"],
                service_is_enabled=data["service_is_enabled"],
                connect_timeout_ms=data["connect_timeout_ms"],
                read_timeout_ms=data["read_timeout_ms"],
                service_config_version=data["service_config_version"],
            )
    except (RedisError, ValueError, KeyError) as exc:
        logger.warning("Route config cache read error for slug=%s: %s", slug, exc.__class__.__name__)

    route = GatewayRoute.objects.select_related("service").filter(slug=slug).first()
    if route is None:
        # Short negative cache to reduce DB hits from unknown-route scans.
        try:
            get_redis_client().setex(redis_key, 15, json.dumps({"missing": True}))
        except RedisError:
            pass
        return None

    snap = _route_to_snapshot(route)
    payload = {
        "id": snap.id,
        "owner_id": snap.owner_id,
        "slug": snap.slug,
        "is_enabled": snap.is_enabled,
        "allowed_methods": list(snap.allowed_methods),
        "upstream_path_prefix": snap.upstream_path_prefix,
        "cache_enabled": snap.cache_enabled,
        "cache_ttl_seconds": snap.cache_ttl_seconds,
        "config_version": snap.config_version,
        "service_id": snap.service_id,
        "service_name": snap.service_name,
        "service_base_url": snap.service_base_url,
        "service_is_enabled": snap.service_is_enabled,
        "connect_timeout_ms": snap.connect_timeout_ms,
        "read_timeout_ms": snap.read_timeout_ms,
        "service_config_version": snap.service_config_version,
    }
    try:
        get_redis_client().setex(redis_key, _cache_ttl(), json.dumps(payload))
    except RedisError as exc:
        logger.warning("Route config cache write error for slug=%s: %s", slug, exc.__class__.__name__)
    return snap


def get_api_key_snapshot(key_prefix: str) -> ApiKeySnapshot | None:
    """Load an API key snapshot by prefix via Redis cache, falling back to PostgreSQL."""
    redis_key = f"{APIKEY_KEY_PREFIX}{key_prefix}"
    try:
        cached = get_redis_client().get(redis_key)
        if cached is not None:
            data = json.loads(cached.decode("utf-8"))
            if data.get("missing"):
                return None
            return ApiKeySnapshot(
                id=data["id"],
                owner_id=data["owner_id"],
                key_prefix=data["key_prefix"],
                key_hash=data["key_hash"],
                allowed_route_ids=frozenset(data["allowed_route_ids"]),
                expires_at_iso=data["expires_at_iso"],
                rate_limit_per_minute=data["rate_limit_per_minute"],
                daily_quota=data["daily_quota"],
                is_revoked=data["is_revoked"],
                config_version=data["config_version"],
            )
    except (RedisError, ValueError, KeyError) as exc:
        logger.warning("API key config cache read error for prefix=%s: %s", key_prefix, exc.__class__.__name__)

    api_key = ApiKey.objects.filter(key_prefix=key_prefix).first()
    if api_key is None:
        try:
            get_redis_client().setex(redis_key, 10, json.dumps({"missing": True}))
        except RedisError:
            pass
        return None

    snap = _apikey_to_snapshot(api_key)
    payload = {
        "id": snap.id,
        "owner_id": snap.owner_id,
        "key_prefix": snap.key_prefix,
        "key_hash": snap.key_hash,
        "allowed_route_ids": sorted(snap.allowed_route_ids),
        "expires_at_iso": snap.expires_at_iso,
        "rate_limit_per_minute": snap.rate_limit_per_minute,
        "daily_quota": snap.daily_quota,
        "is_revoked": snap.is_revoked,
        "config_version": snap.config_version,
    }
    try:
        get_redis_client().setex(redis_key, _cache_ttl(), json.dumps(payload))
    except RedisError as exc:
        logger.warning("API key config cache write error for prefix=%s: %s", key_prefix, exc.__class__.__name__)
    return snap


def invalidate_route_cache(*slugs: str) -> None:
    keys = [f"{ROUTE_KEY_PREFIX}{slug}" for slug in slugs if slug]
    if not keys:
        return
    try:
        get_redis_client().delete(*keys)
    except RedisError as exc:
        logger.warning("Failed to invalidate route cache keys=%s: %s", keys, exc.__class__.__name__)


def invalidate_api_key_cache(*prefixes: str) -> None:
    keys = [f"{APIKEY_KEY_PREFIX}{prefix}" for prefix in prefixes if prefix]
    if not keys:
        return
    try:
        get_redis_client().delete(*keys)
    except RedisError as exc:
        logger.warning("Failed to invalidate API key cache prefixes=%s: %s", prefixes, exc.__class__.__name__)

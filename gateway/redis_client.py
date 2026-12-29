"""Shared Redis client factory with bounded socket timeouts."""

from __future__ import annotations

import threading

import redis
from django.conf import settings

_lock = threading.Lock()
_client: redis.Redis | None = None
_client_url: str | None = None


def get_redis_client() -> redis.Redis:
    """Return a thread-safe pooled Redis client configured with short timeouts."""
    global _client, _client_url
    url = settings.REDIS_URL
    if _client is not None and _client_url == url:
        return _client
    with _lock:
        if _client is None or _client_url != url:
            timeout = float(getattr(settings, "REDIS_SOCKET_TIMEOUT_SECONDS", 1.5))
            _client = redis.Redis.from_url(
                url,
                decode_responses=False,
                socket_timeout=timeout,
                socket_connect_timeout=timeout,
                health_check_interval=30,
                retry_on_timeout=False,
            )
            _client_url = url
        return _client


def reset_redis_client() -> None:
    """Close and clear the cached Redis client (useful in tests)."""
    global _client, _client_url
    with _lock:
        if _client is not None:
            try:
                _client.close()
            except Exception:
                pass
        _client = None
        _client_url = None

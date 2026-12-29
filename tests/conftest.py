"""Shared pytest fixtures."""

from __future__ import annotations

import uuid
import pytest
from django.contrib.auth import get_user_model
from django.test import Client

from gateway.models import ApiKey, GatewayRoute, UpstreamService
from gateway.redis_client import get_redis_client
from gateway.security import generate_api_key


@pytest.fixture
def user_factory(db):
    def _create(username: str | None = None, password: str = "StrongPass!123"):
        user_model = get_user_model()
        uname = username or f"user_{uuid.uuid4().hex[:8]}"
        return user_model.objects.create_user(username=uname, email=f"{uname}@example.local", password=password)
    return _create


@pytest.fixture
def alice(user_factory):
    return user_factory("alice")


@pytest.fixture
def bob(user_factory):
    return user_factory("bob")


@pytest.fixture
def demo_service(alice, settings):
    settings.ALLOWED_INTERNAL_UPSTREAMS = frozenset({"demo-upstream:8022"})
    return UpstreamService.objects.create(
        owner=alice,
        name="Test Demo Service",
        base_url="http://demo-upstream:8022",
        is_enabled=True,
        connect_timeout_ms=2000,
        read_timeout_ms=3000,
    )


@pytest.fixture
def make_route(db):
    def _create(owner, service, slug: str | None = None, **kwargs):
        return GatewayRoute.objects.create(
            owner=owner,
            service=service,
            name=kwargs.pop("name", f"Route {slug or 'test'}"),
            slug=slug or f"route-{uuid.uuid4().hex[:6]}",
            allowed_methods=kwargs.pop("allowed_methods", ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]),
            **kwargs,
        )
    return _create


@pytest.fixture
def make_api_key(db):
    def _create(owner, routes=(), **kwargs):
        gen = generate_api_key()
        key = ApiKey.objects.create(
            owner=owner,
            name=kwargs.pop("name", "Test Key"),
            key_prefix=gen.key_prefix,
            key_hash=gen.key_hash,
            rate_limit_per_minute=kwargs.pop("rate_limit_per_minute", 60),
            daily_quota=kwargs.pop("daily_quota", 1000),
            **kwargs,
        )
        if routes:
            key.allowed_routes.set(routes)
        return key, gen.plaintext_key
    return _create


@pytest.fixture
def flush_redis_keys():
    """Clean up test keys in Redis DB 0 without wiping unrelated services."""
    client = get_redis_client()
    yield client
    for pattern in ("rl:*", "gwcfg:*", "gwresp:*"):
        keys = client.keys(pattern)
        if keys:
            client.delete(*keys)


@pytest.fixture
def gw_client(settings):
    settings.ROOT_URLCONF = "config.urls_gateway"
    settings.APPEND_SLASH = False
    from django.urls import clear_url_caches

    clear_url_caches()
    yield Client()
    clear_url_caches()

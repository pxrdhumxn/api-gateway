"""Tests for API key hashing, one-time reveal, expiry, revocation, and permissions."""

from __future__ import annotations

from datetime import timedelta

import pytest
from django.test import Client
from django.utils import timezone

from gateway.models import ApiKey
from gateway.security import generate_api_key, parse_key_prefix, verify_api_key

pytestmark = pytest.mark.django_db


def test_key_generation_and_verification():
    gen = generate_api_key()
    assert gen.plaintext_key.startswith("agw_")
    assert parse_key_prefix(gen.plaintext_key) == gen.key_prefix
    assert gen.plaintext_key != gen.key_hash
    assert verify_api_key(gen.plaintext_key, gen.key_hash) is True
    assert verify_api_key(gen.plaintext_key + "x", gen.key_hash) is False
    assert parse_key_prefix("invalid_key") is None


def test_one_time_reveal_in_api_and_dashboard(alice, demo_service, make_route):
    route = make_route(alice, demo_service, slug="key-reveal-route")
    client = Client()
    client.force_login(alice)

    # API returns plaintext_key once on create, never on GET
    create_resp = client.post(
        "/api/v1/keys/",
        data={"name": "API Once Key", "allowed_routes": [route.id]},
        content_type="application/json",
    )
    assert create_resp.status_code == 201
    payload = create_resp.json()
    assert payload["plaintext_key"].startswith("agw_")
    key_id = payload["id"]

    list_resp = client.get(f"/api/v1/keys/{key_id}/")
    assert list_resp.status_code == 200
    assert "plaintext_key" not in list_resp.json()
    assert "key_hash" not in list_resp.json()

    # Dashboard stores revealed key once in session and pops it on first read
    dash_post = client.post(
        "/keys/new/",
        data={
            "name": "UI Once Key",
            "rate_limit_per_minute": 30,
            "daily_quota": 500,
            "allowed_routes": [route.id],
        },
        follow=True,
    )
    assert dash_post.status_code == 200
    assert b"Copy your new API key now" in dash_post.content

    second_get = client.get("/keys/")
    assert b"Copy your new API key now" not in second_get.content


def test_revoked_expired_and_query_string_key_rejected(
    alice, demo_service, make_route, make_api_key, gw_client, flush_redis_keys
):
    route = make_route(alice, demo_service, slug="auth-check-route")
    allowed_key, allowed_raw = make_api_key(alice, routes=[route])
    revoked_key, revoked_raw = make_api_key(alice, routes=[route])
    revoked_key.revoke()
    expired_key, expired_raw = make_api_key(
        alice, routes=[route], expires_at=timezone.now() - timedelta(minutes=1)
    )
    other_route = make_route(alice, demo_service, slug="other-route")
    unauth_key, unauth_raw = make_api_key(alice, routes=[other_route])

    # Query-string credential must NOT be accepted
    assert gw_client.get(f"/gateway/{route.slug}/?api_key={allowed_raw}").status_code == 401
    assert gw_client.get(f"/gateway/{route.slug}/").status_code == 401
    assert gw_client.get(f"/gateway/{route.slug}/", HTTP_X_API_KEY="agw_deadbeef0000_wrong").status_code == 401
    assert gw_client.get(f"/gateway/{route.slug}/", HTTP_X_API_KEY=revoked_raw).status_code == 401
    assert gw_client.get(f"/gateway/{route.slug}/", HTTP_X_API_KEY=expired_raw).status_code == 401
    assert gw_client.get(f"/gateway/{route.slug}/", HTTP_X_API_KEY=unauth_raw).status_code == 403

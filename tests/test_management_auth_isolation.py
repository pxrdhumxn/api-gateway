"""Tests for management auth, CSRF/logout, and strict cross-user isolation."""

from __future__ import annotations

import pytest
from django.test import Client

from gateway.models import ApiKey, GatewayRoute, UpstreamService

pytestmark = pytest.mark.django_db


def test_unauthenticated_management_blocked():
    client = Client()
    assert client.get("/").status_code == 302
    assert client.get("/services/").status_code == 302
    assert client.get("/api/v1/services/").status_code == 403
    assert client.get("/api/v1/routes/").status_code == 403
    assert client.get("/api/v1/keys/").status_code == 403
    assert client.get("/api/v1/logs/").status_code == 403
    assert client.get("/api/v1/usage/summary/").status_code == 403


def test_logout_is_post_only(alice):
    client = Client()
    client.force_login(alice)
    assert client.get("/logout/").status_code == 405
    resp = client.post("/logout/")
    assert resp.status_code == 302
    assert client.get("/api/v1/services/").status_code == 403


def test_cross_user_isolation_api_and_dashboard(alice, bob, demo_service, make_route, make_api_key):
    route_a = make_route(alice, demo_service, slug="alice-svc")
    key_a, _ = make_api_key(alice, routes=[route_a])

    bob_client = Client()
    bob_client.force_login(bob)

    # Bob sees empty lists
    assert bob_client.get("/api/v1/services/").json()["count"] == 0
    assert bob_client.get("/api/v1/routes/").json()["count"] == 0
    assert bob_client.get("/api/v1/keys/").json()["count"] == 0

    # Bob cannot read/edit/delete Alice's objects via API
    assert bob_client.get(f"/api/v1/services/{demo_service.id}/").status_code == 404
    assert bob_client.delete(f"/api/v1/services/{demo_service.id}/").status_code == 404
    assert bob_client.get(f"/api/v1/routes/{route_a.id}/").status_code == 404
    assert bob_client.post(f"/api/v1/keys/{key_a.id}/revoke/").status_code == 404

    # Bob cannot access Alice's objects via Dashboard views
    assert bob_client.get(f"/services/{demo_service.id}/edit/").status_code == 404
    assert bob_client.get(f"/routes/{route_a.id}/edit/").status_code == 404
    assert bob_client.post(f"/keys/{key_a.id}/revoke/").status_code == 404

    # Bob cannot assign Alice's service to his route
    resp = bob_client.post(
        "/api/v1/routes/",
        data={
            "name": "Hijack",
            "slug": "bob-hijack",
            "service": demo_service.id,
            "allowed_methods": ["GET"],
        },
        content_type="application/json",
    )
    assert resp.status_code == 400

    # Bob cannot assign Alice's route to his API key
    resp_key = bob_client.post(
        "/api/v1/keys/",
        data={"name": "Bob Key", "allowed_routes": [route_a.id]},
        content_type="application/json",
    )
    assert resp_key.status_code == 400

    # Confirm Alice's key was NOT revoked
    key_a.refresh_from_db()
    assert key_a.is_revoked is False


def test_playground_blocks_cross_user_route(alice, bob, demo_service, make_route):
    route_a = make_route(alice, demo_service, slug="alice-pg")
    bob_client = Client()
    bob_client.force_login(bob)
    resp = bob_client.post(
        "/api/v1/playground/execute/",
        data={"route_id": route_a.id, "method": "GET"},
        content_type="application/json",
    )
    assert resp.status_code == 404

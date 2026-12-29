"""Idempotent local demo setup command.

Creates:
- Local demo admin user (``admin`` / ``admin`` by default, ONLY if missing;
  never overwrites an existing user's password).
- Sample upstream service pointing to ``http://demo-upstream:8022`` (requires
  explicit allowlist in ``ALLOWED_INTERNAL_UPSTREAMS``).
- Sample gateway routes covering health, echo, cacheable, private, slow, and
  headers demo endpoints.

Does NOT seed fake usage records or store plaintext API keys.
Pass ``--create-key`` to generate one demo API key and print it ONCE.
"""

from __future__ import annotations

import os

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand

from gateway.models import ApiKey, GatewayRoute, UpstreamService
from gateway.security import generate_api_key
from gateway.ssrf import is_allowlisted_host_port

SAMPLE_ROUTES = [
    {
        "slug": "demo-health",
        "name": "Demo Health",
        "description": "Healthy JSON endpoint from the isolated demo upstream.",
        "upstream_path_prefix": "/health",
        "allowed_methods": ["GET", "HEAD"],
        "cache_enabled": False,
        "cache_ttl_seconds": 30,
    },
    {
        "slug": "demo-echo",
        "name": "Demo Echo",
        "description": "Echoes method, path, query, sanitized headers, and bounded request body.",
        "upstream_path_prefix": "/api/echo",
        "allowed_methods": ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        "cache_enabled": False,
        "cache_ttl_seconds": 30,
    },
    {
        "slug": "demo-cache",
        "name": "Demo Cacheable",
        "description": "Returns incrementing counter & timestamp with public max-age=60 (GET cached 30s).",
        "upstream_path_prefix": "/api/cacheable",
        "allowed_methods": ["GET", "HEAD"],
        "cache_enabled": True,
        "cache_ttl_seconds": 30,
    },
    {
        "slug": "demo-private",
        "name": "Demo Private (No-Store)",
        "description": "Returns private, no-store and Set-Cookie (verifies cache bypass & cookie stripping).",
        "upstream_path_prefix": "/api/private",
        "allowed_methods": ["GET"],
        "cache_enabled": True,
        "cache_ttl_seconds": 30,
    },
    {
        "slug": "demo-slow",
        "name": "Demo Slow",
        "description": "Configurable delay endpoint (?ms=1500) for timeout verification.",
        "upstream_path_prefix": "/api/slow",
        "allowed_methods": ["GET"],
        "cache_enabled": False,
        "cache_ttl_seconds": 30,
    },
    {
        "slug": "demo-headers",
        "name": "Demo Headers & Forwarding",
        "description": "Exposes repeated headers, WWW-Authenticate, Set-Cookie, and spoofed gateway headers.",
        "upstream_path_prefix": "/api/headers",
        "allowed_methods": ["GET", "HEAD"],
        "cache_enabled": False,
        "cache_ttl_seconds": 30,
    },
    {
        "slug": "demo-unstable",
        "name": "Demo Unstable",
        "description": "Controlled via demo_upstream/cli.py for 5xx/drop/delay testing.",
        "upstream_path_prefix": "/api/unstable",
        "allowed_methods": ["GET", "POST"],
        "cache_enabled": False,
        "cache_ttl_seconds": 30,
    },
    {
        "slug": "demo-raw",
        "name": "Demo Full Upstream",
        "description": "Maps directly to the demo upstream root for testing /api/gzip, /api/redirect, /api/no-content, /api/large, and Vary endpoints.",
        "upstream_path_prefix": "",
        "allowed_methods": ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        "cache_enabled": True,
        "cache_ttl_seconds": 30,
    },
]


class Command(BaseCommand):
    help = "Idempotently create the local demo admin account, sample service, and sample routes."

    def add_arguments(self, parser) -> None:
        parser.add_argument(
            "--create-key",
            action="store_true",
            help="Generate a new demo API key bound to all sample routes and print it once.",
        )

    def handle(self, *args, **options) -> None:
        user_model = get_user_model()
        username = os.environ.get("DEMO_ADMIN_USERNAME", "admin").strip() or "admin"
        password = os.environ.get("DEMO_ADMIN_PASSWORD", "admin")

        user, created_user = user_model.objects.get_or_create(
            username=username,
            defaults={
                "email": f"{username}@example.local",
                "is_staff": True,
                "is_superuser": True,
            },
        )
        if created_user:
            # Explicit local demo setup using Django's password hasher.
            # Does NOT weaken global AUTH_PASSWORD_VALIDATORS or overwrite existing passwords.
            user.set_password(password)
            user.save(update_fields=["password"])
            self.stdout.write(self.style.SUCCESS(f"Created local demo admin user: {username}"))
        else:
            self.stdout.write(f"User '{username}' already exists (password left unchanged).")

        # Create demo upstream service only if explicitly allowlisted.
        if not is_allowlisted_host_port("demo-upstream", 8022):
            self.stdout.write(
                self.style.WARNING(
                    "Skipping demo-upstream service: 'demo-upstream:8022' is not in ALLOWED_INTERNAL_UPSTREAMS."
                )
            )
            return

        service, created_svc = UpstreamService.objects.get_or_create(
            owner=user,
            name="Demo Upstream",
            defaults={
                "description": "Isolated local demo backend service for testing forwarding, caching, timeouts, and failures.",
                "base_url": "http://demo-upstream:8022",
                "is_enabled": True,
                "connect_timeout_ms": 2000,
                "read_timeout_ms": 4000,
            },
        )
        if created_svc:
            self.stdout.write(self.style.SUCCESS(f"Created upstream service: {service.name} ({service.base_url})"))
        else:
            self.stdout.write(f"Upstream service '{service.name}' already exists.")

        created_routes: list[GatewayRoute] = []
        all_demo_routes: list[GatewayRoute] = []
        for spec in SAMPLE_ROUTES:
            route, r_created = GatewayRoute.objects.get_or_create(
                slug=spec["slug"],
                defaults={
                    "owner": user,
                    "service": service,
                    "name": spec["name"],
                    "description": spec["description"],
                    "upstream_path_prefix": spec["upstream_path_prefix"],
                    "allowed_methods": spec["allowed_methods"],
                    "is_enabled": True,
                    "cache_enabled": spec["cache_enabled"],
                    "cache_ttl_seconds": spec["cache_ttl_seconds"],
                },
            )
            if route.owner_id == user.id:
                all_demo_routes.append(route)
            if r_created:
                created_routes.append(route)
                self.stdout.write(
                    self.style.SUCCESS(
                        f"  + Route /{route.slug} -> {settings.PUBLIC_GATEWAY_BASE_URL}/gateway/{route.slug}/"
                    )
                )
            else:
                self.stdout.write(f"  = Route /{route.slug} already exists.")

        if options["create_key"]:
            gen = generate_api_key()
            api_key = ApiKey.objects.create(
                owner=user,
                name="Demo CLI Key",
                key_prefix=gen.key_prefix,
                key_hash=gen.key_hash,
                rate_limit_per_minute=60,
                daily_quota=5000,
            )
            api_key.allowed_routes.set(all_demo_routes)
            self.stdout.write("")
            self.stdout.write(self.style.SUCCESS("Generated new demo API key (shown ONCE — store it safely):"))
            self.stdout.write(f"  Prefix: {api_key.key_prefix}")
            self.stdout.write(f"  Key:    {gen.plaintext_key}")
            self.stdout.write("")
        else:
            self.stdout.write(
                "\nTip: Create a demo API key in the dashboard at http://localhost:8020/keys/ "
                "or run: python manage.py create_api_key --username admin --name \"Demo Key\" --all-routes"
            )

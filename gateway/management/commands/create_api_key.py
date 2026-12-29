"""Explicit command to generate a new API key and print it once."""

from __future__ import annotations

from datetime import timedelta

from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

from gateway.models import ApiKey, GatewayRoute
from gateway.security import generate_api_key


class Command(BaseCommand):
    help = "Create an API key for a user and print its plaintext value once."

    def add_arguments(self, parser) -> None:
        parser.add_argument("--username", required=True, help="Owner username.")
        parser.add_argument("--name", default="CLI Generated Key", help="Human-readable key name.")
        parser.add_argument(
            "--routes",
            default="",
            help="Comma-separated route slugs owned by the user.",
        )
        parser.add_argument(
            "--all-routes",
            action="store_true",
            help="Assign all routes owned by the user.",
        )
        parser.add_argument("--rate-limit", type=int, default=60, help="Per-minute rate limit.")
        parser.add_argument("--daily-quota", type=int, default=1000, help="Daily UTC request quota.")
        parser.add_argument("--expires-hours", type=float, default=None, help="Optional expiry in hours from now.")

    def handle(self, *args, **options) -> None:
        user_model = get_user_model()
        try:
            owner = user_model.objects.get(username=options["username"])
        except user_model.DoesNotExist as exc:
            raise CommandError(f"User {options['username']!r} not found.") from exc

        if options["all_routes"]:
            routes = list(GatewayRoute.objects.filter(owner=owner))
        elif options["routes"]:
            slugs = [s.strip().lower() for s in options["routes"].split(",") if s.strip()]
            routes = list(GatewayRoute.objects.filter(owner=owner, slug__in=slugs))
            found = {r.slug for r in routes}
            missing = [s for s in slugs if s not in found]
            if missing:
                raise CommandError(f"Routes not found for user {owner.username}: {', '.join(missing)}")
        else:
            routes = []

        expires_at = None
        if options["expires_hours"] is not None:
            expires_at = timezone.now() + timedelta(hours=float(options["expires_hours"]))

        gen = generate_api_key()
        api_key = ApiKey.objects.create(
            owner=owner,
            name=options["name"],
            key_prefix=gen.key_prefix,
            key_hash=gen.key_hash,
            rate_limit_per_minute=max(1, int(options["rate_limit"])),
            daily_quota=max(1, int(options["daily_quota"])),
            expires_at=expires_at,
        )
        if routes:
            api_key.allowed_routes.set(routes)

        self.stdout.write(self.style.SUCCESS("API key created (shown ONCE — plaintext is not stored):"))
        self.stdout.write(f"  ID:     {api_key.id}")
        self.stdout.write(f"  Prefix: {api_key.key_prefix}")
        self.stdout.write(f"  Routes: {', '.join(r.slug for r in routes) or '(none)'}")
        self.stdout.write(f"  Key:    {gen.plaintext_key}")

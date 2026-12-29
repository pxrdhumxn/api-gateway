"""Generate real HTTP traffic through the running gateway listener."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    help = "Send real HTTP requests through the live gateway listener using an API key."

    def add_arguments(self, parser) -> None:
        parser.add_argument(
            "--gateway-url",
            default=os.environ.get("GATEWAY_INTERNAL_URL", settings.PUBLIC_GATEWAY_BASE_URL),
            help="Base URL of the running gateway listener.",
        )
        parser.add_argument(
            "--api-key",
            default="",
            help="API key value (prefer --env-var to avoid shell history).",
        )
        parser.add_argument(
            "--env-var",
            default="API_GATEWAY_KEY",
            help="Environment variable holding the API key if --api-key is omitted.",
        )

    def _call(self, base_url: str, method: str, path: str, api_key: str | None, body: bytes | None = None) -> tuple[int, str]:
        url = f"{base_url.rstrip('/')}{path}"
        headers = {"Accept": "application/json"}
        if api_key:
            headers["X-API-Key"] = api_key
        if body is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, resp.headers.get("X-Cache", "-")
        except urllib.error.HTTPError as exc:
            return exc.code, exc.headers.get("X-Cache", "-")

    def handle(self, *args, **options) -> None:
        api_key = options["api_key"].strip() or os.environ.get(options["env_var"], "").strip()
        if not api_key:
            raise CommandError(
                f"Provide --api-key or set the {options['env_var']} environment variable."
            )
        base_url = options["gateway_url"].rstrip("/")

        requests_plan = [
            ("GET", "/gateway/demo-health/", api_key, None),
            ("GET", "/gateway/demo-health/", api_key, None),
            ("POST", "/gateway/demo-echo/", api_key, json.dumps({"hello": "gateway", "source": "demo"}).encode()),
            ("GET", "/gateway/demo-cache/", api_key, None),
            ("GET", "/gateway/demo-cache/", api_key, None),
            ("GET", "/gateway/demo-cache/", api_key, None),
            ("GET", "/gateway/demo-private/", api_key, None),
            ("GET", "/gateway/demo-headers/", api_key, None),
            ("DELETE", "/gateway/demo-health/", api_key, None),  # 405 method not allowed
            ("GET", "/gateway/demo-health/", None, None),        # 401 missing key
        ]

        self.stdout.write(f"Sending {len(requests_plan)} real requests to {base_url}...")
        for method, path, key, body in requests_plan:
            status, cache_hdr = self._call(base_url, method, path, key, body)
            self.stdout.write(f"  {method:6s} {path:28s} -> {status}  (X-Cache: {cache_hdr})")

        self.stdout.write(self.style.SUCCESS("Done. Refresh the dashboard to inspect real usage logs and analytics."))

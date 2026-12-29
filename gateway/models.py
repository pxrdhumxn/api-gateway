"""Core domain models for API Gateway / Developer Platform."""

from __future__ import annotations

import uuid

from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.validators import MaxValueValidator, MinValueValidator, RegexValidator
from django.db import models
from django.utils import timezone

from .path_safety import UnsafePathError, normalize_upstream_prefix
from .ssrf import SSRFError, validate_and_resolve_upstream

ALLOWED_HTTP_METHODS: tuple[str, ...] = (
    "GET",
    "HEAD",
    "POST",
    "PUT",
    "PATCH",
    "DELETE",
    "OPTIONS",
)

slug_validator = RegexValidator(
    regex=r"^[a-z0-9][a-z0-9_-]{1,62}[a-z0-9]$",
    message="Slug must be 3-64 lowercase letters, numbers, hyphens, or underscores, starting and ending with a letter or number.",
)


def default_allowed_methods() -> list[str]:
    return ["GET"]


class UpstreamService(models.Model):
    """Registered backend HTTP(S) service owned by a single user."""

    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="upstream_services",
    )
    name = models.CharField(max_length=120)
    description = models.TextField(blank=True, default="")
    base_url = models.CharField(
        max_length=500,
        help_text="Validated HTTP or HTTPS origin (e.g. https://api.example.com). No credentials, query, or fragment.",
    )
    is_enabled = models.BooleanField(default=True)
    connect_timeout_ms = models.PositiveIntegerField(
        default=3000,
        validators=[MinValueValidator(100), MaxValueValidator(10000)],
    )
    read_timeout_ms = models.PositiveIntegerField(
        default=10000,
        validators=[MinValueValidator(100), MaxValueValidator(30000)],
    )
    config_version = models.PositiveIntegerField(default=1)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["name", "id"]
        constraints = [
            models.UniqueConstraint(
                fields=["owner", "name"],
                name="unique_service_name_per_owner",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.name} ({self.base_url})"

    def clean(self) -> None:
        super().clean()
        try:
            validated = validate_and_resolve_upstream(self.base_url, check_dns=True)
        except SSRFError as exc:
            raise ValidationError({"base_url": str(exc)}) from exc
        # Store normalized scheme/host/port/base_path.
        self.base_url = f"{validated.scheme}://{validated.host_header}{validated.base_path}"

    def save(self, *args, **kwargs) -> None:
        if self.pk is not None:
            self.config_version = (self.config_version or 1) + 1
        super().save(*args, **kwargs)


class GatewayRoute(models.Model):
    """Publicly addressable route on the shared gateway listener.

    Route slugs are globally unique across all users because the public gateway
    uses a single shared path namespace: ``/gateway/<slug>/<remaining-path>``.
    """

    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="gateway_routes",
    )
    service = models.ForeignKey(
        UpstreamService,
        on_delete=models.CASCADE,
        related_name="routes",
    )
    name = models.CharField(max_length=120)
    slug = models.CharField(
        max_length=64,
        unique=True,
        validators=[slug_validator],
        help_text="Globally unique public route identifier used in /gateway/<slug>/...",
    )
    description = models.TextField(blank=True, default="")
    allowed_methods = models.JSONField(default=default_allowed_methods)
    upstream_path_prefix = models.CharField(
        max_length=255,
        blank=True,
        default="",
        help_text="Optional fixed path prefix joined safely to the upstream base URL (e.g. /api/v1).",
    )
    is_enabled = models.BooleanField(default=True)
    cache_enabled = models.BooleanField(default=False)
    cache_ttl_seconds = models.PositiveIntegerField(
        default=30,
        validators=[MinValueValidator(5), MaxValueValidator(300)],
    )
    config_version = models.PositiveIntegerField(default=1)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["slug"]

    def __str__(self) -> str:
        return f"/{self.slug} -> {self.service.name}"

    @property
    def public_url(self) -> str:
        return f"{settings.PUBLIC_GATEWAY_BASE_URL}/gateway/{self.slug}/"

    def clean(self) -> None:
        super().clean()
        if self.slug:
            self.slug = self.slug.strip().lower()

        if self.service_id and self.owner_id and self.service.owner_id != self.owner_id:
            raise ValidationError({"service": "Route and upstream service must belong to the same user."})

        # Validate HTTP methods list.
        if not isinstance(self.allowed_methods, list) or not self.allowed_methods:
            raise ValidationError({"allowed_methods": "Select at least one HTTP method."})
        normalized: list[str] = []
        seen: set[str] = set()
        for m in self.allowed_methods:
            if not isinstance(m, str):
                raise ValidationError({"allowed_methods": "HTTP methods must be strings."})
            upper = m.strip().upper()
            if upper not in ALLOWED_HTTP_METHODS:
                raise ValidationError({"allowed_methods": f"Unsupported HTTP method: {upper}."})
            if upper not in seen:
                seen.add(upper)
                normalized.append(upper)
        self.allowed_methods = normalized

        # Validate and normalize fixed upstream path prefix.
        try:
            self.upstream_path_prefix = normalize_upstream_prefix(self.upstream_path_prefix)
        except UnsafePathError as exc:
            raise ValidationError({"upstream_path_prefix": str(exc)}) from exc

    def save(self, *args, **kwargs) -> None:
        if self.slug:
            self.slug = self.slug.strip().lower()
        if self.pk is not None:
            self.config_version = (self.config_version or 1) + 1
        super().save(*args, **kwargs)


class ApiKey(models.Model):
    """Hashed API credential granting scoped, rate-limited access to routes."""

    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="api_keys",
    )
    name = models.CharField(max_length=120)
    key_prefix = models.CharField(max_length=32, unique=True, db_index=True)
    key_hash = models.CharField(max_length=64)
    allowed_routes = models.ManyToManyField(
        GatewayRoute,
        blank=True,
        related_name="api_keys",
    )
    expires_at = models.DateTimeField(null=True, blank=True)
    rate_limit_per_minute = models.PositiveIntegerField(
        default=60,
        validators=[MinValueValidator(1), MaxValueValidator(100000)],
    )
    daily_quota = models.PositiveIntegerField(
        default=1000,
        validators=[MinValueValidator(1), MaxValueValidator(10_000_000)],
    )
    is_revoked = models.BooleanField(default=False, db_index=True)
    revoked_at = models.DateTimeField(null=True, blank=True)
    last_used_at = models.DateTimeField(null=True, blank=True)
    replaced_by = models.OneToOneField(
        "self",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="replaces",
    )
    config_version = models.PositiveIntegerField(default=1)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at", "-id"]

    def __str__(self) -> str:
        status = "revoked" if self.is_revoked else "active"
        return f"{self.name} [{self.key_prefix}…] ({status})"

    @property
    def is_expired(self) -> bool:
        return self.expires_at is not None and self.expires_at <= timezone.now()

    @property
    def status_label(self) -> str:
        if self.is_revoked:
            return "Revoked"
        if self.is_expired:
            return "Expired"
        return "Active"

    def revoke(self, replaced_by: ApiKey | None = None) -> None:
        self.is_revoked = True
        self.revoked_at = timezone.now()
        if replaced_by is not None:
            self.replaced_by = replaced_by
        self.save()

    def save(self, *args, **kwargs) -> None:
        if self.pk is not None:
            self.config_version = (self.config_version or 1) + 1
        super().save(*args, **kwargs)


class UsageRecord(models.Model):
    """Sanitized telemetry record for a single gateway request.

    Never stores raw API keys, query strings, cookies, request bodies, or
    response bodies. Deduplicated via unique ``request_id``.
    """

    class CacheStatus(models.TextChoices):
        HIT = "hit", "Hit"
        MISS = "miss", "Miss"
        BYPASS = "bypass", "Bypass"

    request_id = models.UUIDField(default=uuid.uuid4, unique=True, db_index=True)
    timestamp = models.DateTimeField(default=timezone.now, db_index=True)
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="usage_records",
    )
    api_key = models.ForeignKey(
        ApiKey,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="usage_records",
    )
    api_key_prefix = models.CharField(max_length=32, blank=True, default="")
    route = models.ForeignKey(
        GatewayRoute,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="usage_records",
    )
    route_slug = models.CharField(max_length=64, blank=True, default="", db_index=True)
    service = models.ForeignKey(
        UpstreamService,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="usage_records",
    )
    service_name = models.CharField(max_length=120, blank=True, default="")
    method = models.CharField(max_length=10)
    path = models.CharField(max_length=255)
    status_code = models.PositiveSmallIntegerField(db_index=True)
    error_category = models.CharField(max_length=40, blank=True, default="", db_index=True)
    is_gateway_error = models.BooleanField(default=False, db_index=True)
    gateway_duration_ms = models.FloatField(default=0.0)
    upstream_duration_ms = models.FloatField(null=True, blank=True)
    cache_status = models.CharField(
        max_length=10,
        choices=CacheStatus.choices,
        default=CacheStatus.BYPASS,
    )
    response_bytes = models.PositiveIntegerField(default=0)

    class Meta:
        ordering = ["-timestamp", "-id"]
        indexes = [
            models.Index(fields=["owner", "-timestamp"], name="usage_owner_ts_idx"),
            models.Index(fields=["owner", "route_slug", "-timestamp"], name="usage_owner_route_ts_idx"),
            models.Index(fields=["owner", "status_code", "-timestamp"], name="usage_owner_status_ts_idx"),
        ]

    def __str__(self) -> str:
        return f"{self.method} {self.path} -> {self.status_code} ({self.request_id})"

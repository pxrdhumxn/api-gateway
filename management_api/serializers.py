"""Serializers for the owner-scoped Management API."""

from __future__ import annotations

from rest_framework import serializers

from gateway.models import (
    ALLOWED_HTTP_METHODS,
    ApiKey,
    GatewayRoute,
    UpstreamService,
    UsageRecord,
)
from gateway.path_safety import UnsafePathError, normalize_upstream_prefix
from gateway.ssrf import SSRFError, validate_and_resolve_upstream


class UpstreamServiceSerializer(serializers.ModelSerializer):
    route_count = serializers.IntegerField(source="routes.count", read_only=True)

    class Meta:
        model = UpstreamService
        fields = [
            "id",
            "name",
            "description",
            "base_url",
            "is_enabled",
            "connect_timeout_ms",
            "read_timeout_ms",
            "config_version",
            "route_count",
            "created_at",
            "updated_at",
        ]
        read_only_fields = ["id", "config_version", "route_count", "created_at", "updated_at"]

    def validate_base_url(self, value: str) -> str:
        try:
            validated = validate_and_resolve_upstream(value, check_dns=True)
        except SSRFError as exc:
            raise serializers.ValidationError(str(exc)) from exc
        return f"{validated.scheme}://{validated.host_header}{validated.base_path}"

    def validate_name(self, value: str) -> str:
        user = self.context["request"].user
        qs = UpstreamService.objects.filter(owner=user, name=value.strip())
        if self.instance is not None:
            qs = qs.exclude(pk=self.instance.pk)
        if qs.exists():
            raise serializers.ValidationError("You already have a service with this name.")
        return value.strip()


class GatewayRouteSerializer(serializers.ModelSerializer):
    service_name = serializers.CharField(source="service.name", read_only=True)
    public_url = serializers.CharField(read_only=True)
    allowed_methods = serializers.ListField(
        child=serializers.ChoiceField(choices=ALLOWED_HTTP_METHODS),
        allow_empty=False,
    )

    class Meta:
        model = GatewayRoute
        fields = [
            "id",
            "name",
            "slug",
            "description",
            "service",
            "service_name",
            "allowed_methods",
            "upstream_path_prefix",
            "is_enabled",
            "cache_enabled",
            "cache_ttl_seconds",
            "config_version",
            "public_url",
            "created_at",
            "updated_at",
        ]
        read_only_fields = ["id", "service_name", "config_version", "public_url", "created_at", "updated_at"]

    def validate_slug(self, value: str) -> str:
        return value.strip().lower()

    def validate_service(self, value: UpstreamService) -> UpstreamService:
        user = self.context["request"].user
        if value.owner_id != user.id:
            raise serializers.ValidationError("Selected upstream service does not belong to your account.")
        return value

    def validate_allowed_methods(self, value: list[str]) -> list[str]:
        seen: set[str] = set()
        normalized: list[str] = []
        for method in value:
            upper = method.strip().upper()
            if upper not in seen:
                seen.add(upper)
                normalized.append(upper)
        return normalized

    def validate_upstream_path_prefix(self, value: str) -> str:
        try:
            return normalize_upstream_prefix(value)
        except UnsafePathError as exc:
            raise serializers.ValidationError(str(exc)) from exc


class ApiKeyReadSerializer(serializers.ModelSerializer):
    status = serializers.CharField(source="status_label", read_only=True)
    allowed_route_slugs = serializers.SerializerMethodField()

    class Meta:
        model = ApiKey
        fields = [
            "id",
            "name",
            "key_prefix",
            "allowed_routes",
            "allowed_route_slugs",
            "expires_at",
            "rate_limit_per_minute",
            "daily_quota",
            "is_revoked",
            "revoked_at",
            "last_used_at",
            "status",
            "replaced_by",
            "created_at",
            "updated_at",
        ]
        read_only_fields = [
            "id",
            "key_prefix",
            "allowed_route_slugs",
            "is_revoked",
            "revoked_at",
            "last_used_at",
            "status",
            "replaced_by",
            "created_at",
            "updated_at",
        ]

    def get_allowed_route_slugs(self, obj: ApiKey) -> list[str]:
        return sorted(r.slug for r in obj.allowed_routes.all())


class ApiKeyWriteSerializer(serializers.ModelSerializer):
    allowed_routes = serializers.PrimaryKeyRelatedField(
        queryset=GatewayRoute.objects.all(),
        many=True,
        required=False,
    )

    class Meta:
        model = ApiKey
        fields = [
            "name",
            "allowed_routes",
            "expires_at",
            "rate_limit_per_minute",
            "daily_quota",
        ]

    def validate_allowed_routes(self, routes: list[GatewayRoute]) -> list[GatewayRoute]:
        user = self.context["request"].user
        for route in routes:
            if route.owner_id != user.id:
                raise serializers.ValidationError(
                    f"Route '{route.slug}' does not belong to your account."
                )
        return routes


class UsageRecordSerializer(serializers.ModelSerializer):
    class Meta:
        model = UsageRecord
        fields = [
            "id",
            "request_id",
            "timestamp",
            "api_key",
            "api_key_prefix",
            "route",
            "route_slug",
            "service",
            "service_name",
            "method",
            "path",
            "status_code",
            "error_category",
            "is_gateway_error",
            "gateway_duration_ms",
            "upstream_duration_ms",
            "cache_status",
            "response_bytes",
        ]
        read_only_fields = fields


class PlaygroundRequestSerializer(serializers.Serializer):
    """Validates requests for the owner-scoped dashboard playground."""

    route_id = serializers.IntegerField()
    method = serializers.ChoiceField(choices=ALLOWED_HTTP_METHODS)
    remaining_path = serializers.CharField(required=False, allow_blank=True, default="")
    query_string = serializers.CharField(required=False, allow_blank=True, default="", max_length=1000)
    api_key = serializers.CharField(required=False, allow_blank=True, default="", max_length=256, write_only=True)
    headers = serializers.DictField(
        child=serializers.CharField(max_length=1000),
        required=False,
        default=dict,
    )
    body = serializers.CharField(required=False, allow_blank=True, default="", max_length=262144)

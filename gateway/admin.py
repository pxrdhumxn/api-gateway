"""Django Admin integration for API Gateway models."""

from __future__ import annotations

from django.contrib import admin

from .models import ApiKey, GatewayRoute, UpstreamService, UsageRecord


@admin.register(UpstreamService)
class UpstreamServiceAdmin(admin.ModelAdmin):
    list_display = ("name", "owner", "base_url", "is_enabled", "connect_timeout_ms", "read_timeout_ms", "config_version")
    list_filter = ("is_enabled", "owner")
    search_fields = ("name", "base_url", "owner__username")
    readonly_fields = ("config_version", "created_at", "updated_at")


@admin.register(GatewayRoute)
class GatewayRouteAdmin(admin.ModelAdmin):
    list_display = ("slug", "name", "owner", "service", "is_enabled", "cache_enabled", "cache_ttl_seconds", "config_version")
    list_filter = ("is_enabled", "cache_enabled", "owner")
    search_fields = ("slug", "name", "service__name", "owner__username")
    readonly_fields = ("config_version", "created_at", "updated_at")


@admin.register(ApiKey)
class ApiKeyAdmin(admin.ModelAdmin):
    list_display = ("name", "key_prefix", "owner", "is_revoked", "expires_at", "rate_limit_per_minute", "daily_quota", "last_used_at")
    list_filter = ("is_revoked", "owner")
    search_fields = ("name", "key_prefix", "owner__username")
    # Never expose key_hash editing or suggest plaintext retrieval in admin.
    exclude = ("key_hash",)
    readonly_fields = ("key_prefix", "config_version", "revoked_at", "last_used_at", "created_at", "updated_at")
    filter_horizontal = ("allowed_routes",)


@admin.register(UsageRecord)
class UsageRecordAdmin(admin.ModelAdmin):
    list_display = ("timestamp", "request_id", "owner", "route_slug", "api_key_prefix", "method", "path", "status_code", "is_gateway_error", "cache_status", "gateway_duration_ms")
    list_filter = ("status_code", "is_gateway_error", "cache_status", "method", "error_category")
    search_fields = ("request_id", "route_slug", "api_key_prefix", "path", "owner__username")
    date_hierarchy = "timestamp"
    readonly_fields = [f.name for f in UsageRecord._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

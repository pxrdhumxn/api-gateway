"""Dashboard views — all management screens strictly scoped to request.user."""

from __future__ import annotations

import json
from datetime import timezone as dt_timezone

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import login
from django.contrib.auth.decorators import login_required
from django.contrib.auth.views import LoginView, LogoutView
from django.core.paginator import Paginator
from django.db.models import Q
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST

from gateway.models import ALLOWED_HTTP_METHODS, ApiKey, GatewayRoute, UpstreamService, UsageRecord
from gateway.security import generate_api_key
from gateway.usage import WINDOW_DELTAS, get_usage_summary

from .forms import (
    ApiKeyForm,
    GatewayRouteForm,
    RegistrationForm,
    StyledAuthenticationForm,
    UpstreamServiceForm,
)


class DashboardLoginView(LoginView):
    template_name = "dashboard/auth/login.html"
    authentication_form = StyledAuthenticationForm
    redirect_authenticated_user = True


class DashboardLogoutView(LogoutView):
    http_method_names = ["post"]


def register_view(request):
    if request.user.is_authenticated:
        return redirect("dashboard:overview")
    if request.method == "POST":
        form = RegistrationForm(request.POST)
        if form.is_valid():
            user = form.save()
            login(request, user)
            messages.success(request, "Account created. Welcome to API Gateway.")
            return redirect("dashboard:overview")
    else:
        form = RegistrationForm()
    return render(request, "dashboard/auth/register.html", {"form": form})


@login_required
def overview_view(request):
    window = request.GET.get("window", "24h").strip().lower()
    if window not in WINDOW_DELTAS:
        window = "24h"
    summary = get_usage_summary(request.user, window=window)
    recent_logs = UsageRecord.objects.filter(owner=request.user)[:8]
    counts = {
        "services": UpstreamService.objects.filter(owner=request.user).count(),
        "routes": GatewayRoute.objects.filter(owner=request.user).count(),
        "active_keys": ApiKey.objects.filter(owner=request.user, is_revoked=False)
        .filter(Q(expires_at__isnull=True) | Q(expires_at__gt=timezone.now()))
        .count(),
    }
    return render(
        request,
        "dashboard/overview.html",
        {
            "nav": "overview",
            "window": window,
            "windows": list(WINDOW_DELTAS.keys()),
            "summary": summary,
            "summary_json": json.dumps(summary),
            "counts": counts,
            "recent_logs": recent_logs,
        },
    )


# ---------------------------------------------------------------------------
# Upstream Services
# ---------------------------------------------------------------------------

@login_required
def services_list_view(request):
    services = UpstreamService.objects.filter(owner=request.user).prefetch_related("routes")
    return render(request, "dashboard/services.html", {"nav": "services", "services": services})


@login_required
def service_create_view(request):
    instance = UpstreamService(owner=request.user)
    if request.method == "POST":
        form = UpstreamServiceForm(request.POST, instance=instance)
        if form.is_valid():
            svc = form.save(commit=False)
            svc.owner = request.user
            svc.save()
            messages.success(request, f"Upstream service '{svc.name}' created.")
            return redirect("dashboard:services")
    else:
        form = UpstreamServiceForm(instance=instance)
    return render(
        request,
        "dashboard/service_form.html",
        {
            "nav": "services",
            "form": form,
            "title": "New Upstream Service",
            "allowed_internal": sorted(settings.ALLOWED_INTERNAL_UPSTREAMS),
        },
    )


@login_required
def service_edit_view(request, pk: int):
    service = get_object_or_404(UpstreamService, pk=pk, owner=request.user)
    if request.method == "POST":
        form = UpstreamServiceForm(request.POST, instance=service)
        if form.is_valid():
            svc = form.save()
            messages.success(request, f"Upstream service '{svc.name}' updated.")
            return redirect("dashboard:services")
    else:
        form = UpstreamServiceForm(instance=service)
    return render(
        request,
        "dashboard/service_form.html",
        {
            "nav": "services",
            "form": form,
            "service": service,
            "title": f"Edit Service: {service.name}",
            "allowed_internal": sorted(settings.ALLOWED_INTERNAL_UPSTREAMS),
        },
    )


@login_required
@require_POST
def service_toggle_view(request, pk: int):
    service = get_object_or_404(UpstreamService, pk=pk, owner=request.user)
    service.is_enabled = not service.is_enabled
    service.save()
    state = "enabled" if service.is_enabled else "disabled"
    messages.success(request, f"Service '{service.name}' {state}.")
    return redirect("dashboard:services")


@login_required
@require_POST
def service_delete_view(request, pk: int):
    service = get_object_or_404(UpstreamService, pk=pk, owner=request.user)
    name = service.name
    service.delete()
    messages.success(request, f"Service '{name}' deleted.")
    return redirect("dashboard:services")


# ---------------------------------------------------------------------------
# Gateway Routes
# ---------------------------------------------------------------------------

@login_required
def routes_list_view(request):
    routes = GatewayRoute.objects.filter(owner=request.user).select_related("service")
    return render(request, "dashboard/routes.html", {"nav": "routes", "routes": routes})


@login_required
def route_create_view(request):
    instance = GatewayRoute(owner=request.user)
    if request.method == "POST":
        form = GatewayRouteForm(request.POST, instance=instance, owner=request.user)
        if form.is_valid():
            route = form.save(commit=False)
            route.owner = request.user
            route.save()
            messages.success(request, f"Route '/{route.slug}' created.")
            return redirect("dashboard:routes")
    else:
        form = GatewayRouteForm(instance=instance, owner=request.user)
    has_services = UpstreamService.objects.filter(owner=request.user).exists()
    return render(
        request,
        "dashboard/route_form.html",
        {"nav": "routes", "form": form, "title": "New Gateway Route", "has_services": has_services},
    )


@login_required
def route_edit_view(request, pk: int):
    route = get_object_or_404(GatewayRoute, pk=pk, owner=request.user)
    if request.method == "POST":
        form = GatewayRouteForm(request.POST, instance=route, owner=request.user)
        if form.is_valid():
            saved = form.save()
            messages.success(request, f"Route '/{saved.slug}' updated (config v{saved.config_version}).")
            return redirect("dashboard:routes")
    else:
        form = GatewayRouteForm(instance=route, owner=request.user)
    return render(
        request,
        "dashboard/route_form.html",
        {
            "nav": "routes",
            "form": form,
            "route": route,
            "title": f"Edit Route: /{route.slug}",
            "has_services": True,
        },
    )


@login_required
@require_POST
def route_toggle_view(request, pk: int):
    route = get_object_or_404(GatewayRoute, pk=pk, owner=request.user)
    route.is_enabled = not route.is_enabled
    route.save()
    state = "enabled" if route.is_enabled else "disabled"
    messages.success(request, f"Route '/{route.slug}' {state}.")
    return redirect("dashboard:routes")


@login_required
@require_POST
def route_delete_view(request, pk: int):
    route = get_object_or_404(GatewayRoute, pk=pk, owner=request.user)
    slug = route.slug
    route.delete()
    messages.success(request, f"Route '/{slug}' deleted.")
    return redirect("dashboard:routes")


# ---------------------------------------------------------------------------
# API Keys (one-time reveal stored strictly via session pop-on-read)
# ---------------------------------------------------------------------------

@login_required
def keys_list_view(request):
    keys = ApiKey.objects.filter(owner=request.user).prefetch_related("allowed_routes")
    # Pop any one-time newly created/replaced key immediately so refreshing never shows it again.
    revealed = request.session.pop("revealed_api_key", None)
    return render(
        request,
        "dashboard/keys.html",
        {"nav": "keys", "keys": keys, "revealed": revealed},
    )


@login_required
def key_create_view(request):
    if request.method == "POST":
        form = ApiKeyForm(request.POST, owner=request.user)
        if form.is_valid():
            expires_at = form.cleaned_data["expires_at"]
            if expires_at is not None and timezone.is_naive(expires_at):
                expires_at = timezone.make_aware(expires_at, timezone=dt_timezone.utc)
            gen = generate_api_key()
            api_key = ApiKey.objects.create(
                owner=request.user,
                name=form.cleaned_data["name"].strip(),
                key_prefix=gen.key_prefix,
                key_hash=gen.key_hash,
                expires_at=expires_at,
                rate_limit_per_minute=form.cleaned_data["rate_limit_per_minute"],
                daily_quota=form.cleaned_data["daily_quota"],
            )
            routes = form.cleaned_data["allowed_routes"]
            if routes:
                api_key.allowed_routes.set(routes)
            request.session["revealed_api_key"] = {
                "name": api_key.name,
                "prefix": api_key.key_prefix,
                "plaintext": gen.plaintext_key,
            }
            return redirect("dashboard:keys")
    else:
        form = ApiKeyForm(owner=request.user)
    return render(
        request,
        "dashboard/key_form.html",
        {"nav": "keys", "form": form, "title": "Create API Key"},
    )


@login_required
def key_edit_view(request, pk: int):
    api_key = get_object_or_404(ApiKey, pk=pk, owner=request.user)
    if request.method == "POST":
        form = ApiKeyForm(request.POST, instance=api_key, owner=request.user)
        if form.is_valid():
            saved = form.save(commit=False)
            expires_at = form.cleaned_data["expires_at"]
            if expires_at is not None and timezone.is_naive(expires_at):
                expires_at = timezone.make_aware(expires_at, timezone=dt_timezone.utc)
            saved.expires_at = expires_at
            saved.save()
            saved.allowed_routes.set(form.cleaned_data["allowed_routes"])
            messages.success(request, f"API key '{saved.name}' updated.")
            return redirect("dashboard:keys")
    else:
        form = ApiKeyForm(instance=api_key, owner=request.user)
    return render(
        request,
        "dashboard/key_form.html",
        {"nav": "keys", "form": form, "api_key": api_key, "title": f"Edit API Key: {api_key.name}"},
    )


@login_required
@require_POST
def key_revoke_view(request, pk: int):
    api_key = get_object_or_404(ApiKey, pk=pk, owner=request.user)
    if not api_key.is_revoked:
        api_key.revoke()
        messages.success(request, f"API key '{api_key.name}' revoked immediately.")
    return redirect("dashboard:keys")


@login_required
@require_POST
def key_replace_view(request, pk: int):
    old_key = get_object_or_404(ApiKey, pk=pk, owner=request.user)
    if old_key.is_revoked:
        messages.error(request, "Cannot replace an already revoked key.")
        return redirect("dashboard:keys")
    gen = generate_api_key()
    new_key = ApiKey.objects.create(
        owner=request.user,
        name=f"{old_key.name} (Replacement)",
        key_prefix=gen.key_prefix,
        key_hash=gen.key_hash,
        expires_at=old_key.expires_at,
        rate_limit_per_minute=old_key.rate_limit_per_minute,
        daily_quota=old_key.daily_quota,
    )
    new_key.allowed_routes.set(old_key.allowed_routes.all())
    old_key.revoke(replaced_by=new_key)
    request.session["revealed_api_key"] = {
        "name": new_key.name,
        "prefix": new_key.key_prefix,
        "plaintext": gen.plaintext_key,
    }
    messages.success(request, f"Replaced '{old_key.name}'. Old key is now revoked.")
    return redirect("dashboard:keys")


@login_required
@require_POST
def key_delete_view(request, pk: int):
    api_key = get_object_or_404(ApiKey, pk=pk, owner=request.user)
    name = api_key.name
    api_key.delete()
    messages.success(request, f"API key '{name}' deleted.")
    return redirect("dashboard:keys")


# ---------------------------------------------------------------------------
# Request Logs
# ---------------------------------------------------------------------------

@login_required
def logs_list_view(request):
    qs = UsageRecord.objects.filter(owner=request.user)

    selected_route = request.GET.get("route", "").strip().lower()
    selected_key = request.GET.get("api_key", "").strip()
    selected_method = request.GET.get("method", "").strip().upper()
    selected_status = request.GET.get("status_class", "").strip()
    selected_cache = request.GET.get("cache_status", "").strip().lower()
    selected_gw_error = request.GET.get("is_gateway_error", "").strip().lower()
    selected_window = request.GET.get("window", "24h").strip().lower()
    search = request.GET.get("search", "").strip()

    if selected_window in WINDOW_DELTAS and WINDOW_DELTAS[selected_window] is not None:
        qs = qs.filter(timestamp__gte=timezone.now() - WINDOW_DELTAS[selected_window])
    if selected_route:
        qs = qs.filter(route_slug=selected_route)
    if selected_key:
        qs = qs.filter(api_key_prefix=selected_key)
    if selected_method:
        qs = qs.filter(method=selected_method)
    if selected_cache in {"hit", "miss", "bypass"}:
        qs = qs.filter(cache_status=selected_cache)
    if selected_gw_error in {"true", "false"}:
        qs = qs.filter(is_gateway_error=(selected_gw_error == "true"))
    if selected_status == "2xx":
        qs = qs.filter(status_code__gte=200, status_code__lt=300)
    elif selected_status == "3xx":
        qs = qs.filter(status_code__gte=300, status_code__lt=400)
    elif selected_status == "4xx":
        qs = qs.filter(status_code__gte=400, status_code__lt=500)
    elif selected_status == "5xx":
        qs = qs.filter(status_code__gte=500, status_code__lt=600)
    if search:
        qs = qs.filter(
            Q(path__icontains=search)
            | Q(route_slug__icontains=search)
            | Q(error_category__icontains=search)
        )

    paginator = Paginator(qs, 25)
    page_obj = paginator.get_page(request.GET.get("page", 1))

    routes = GatewayRoute.objects.filter(owner=request.user).values_list("slug", flat=True).order_by("slug")
    keys = ApiKey.objects.filter(owner=request.user).values("key_prefix", "name").order_by("-created_at")

    return render(
        request,
        "dashboard/logs.html",
        {
            "nav": "logs",
            "page_obj": page_obj,
            "routes": routes,
            "keys": keys,
            "methods": ALLOWED_HTTP_METHODS,
            "windows": list(WINDOW_DELTAS.keys()),
            "filters": {
                "route": selected_route,
                "api_key": selected_key,
                "method": selected_method,
                "status_class": selected_status,
                "cache_status": selected_cache,
                "is_gateway_error": selected_gw_error,
                "window": selected_window,
                "search": search,
            },
        },
    )


@login_required
def log_detail_view(request, request_id):
    record = get_object_or_404(UsageRecord, request_id=request_id, owner=request.user)
    gw_total = max(record.gateway_duration_ms, 0.01)
    upstream_ms = record.upstream_duration_ms or 0.0
    upstream_pct = min(100.0, max(0.0, (upstream_ms / gw_total) * 100.0)) if record.upstream_duration_ms is not None else 0.0
    overhead_ms = max(0.0, record.gateway_duration_ms - upstream_ms) if record.upstream_duration_ms is not None else record.gateway_duration_ms
    overhead_pct = max(0.0, 100.0 - upstream_pct)

    return render(
        request,
        "dashboard/log_detail.html",
        {
            "nav": "logs",
            "record": record,
            "upstream_pct": round(upstream_pct, 1),
            "overhead_pct": round(overhead_pct, 1),
            "overhead_ms": round(overhead_ms, 2),
        },
    )


# ---------------------------------------------------------------------------
# Interactive Playground & Docs
# ---------------------------------------------------------------------------

@login_required
def playground_view(request):
    routes = list(
        GatewayRoute.objects.filter(owner=request.user, is_enabled=True)
        .select_related("service")
        .order_by("slug")
    )
    keys = list(
        ApiKey.objects.filter(owner=request.user, is_revoked=False)
        .prefetch_related("allowed_routes")
        .order_by("-created_at")
    )
    routes_meta = [
        {
            "id": r.id,
            "slug": r.slug,
            "name": r.name,
            "methods": r.allowed_methods,
            "public_url": r.public_url,
            "cache_enabled": r.cache_enabled,
            "service_name": r.service.name,
        }
        for r in routes
    ]
    return render(
        request,
        "dashboard/playground.html",
        {
            "nav": "playground",
            "routes": routes,
            "keys": keys,
            "routes_meta_json": json.dumps(routes_meta),
        },
    )


@login_required
def docs_view(request):
    return render(
        request,
        "dashboard/docs.html",
        {
            "nav": "docs",
            "settings_summary": {
                "public_gateway_base_url": settings.PUBLIC_GATEWAY_BASE_URL,
                "max_request_body_kb": settings.MAX_REQUEST_BODY_BYTES // 1024,
                "max_response_body_kb": settings.MAX_RESPONSE_BODY_BYTES // 1024,
                "max_cacheable_body_kb": settings.MAX_CACHEABLE_BODY_BYTES // 1024,
                "config_cache_ttl": settings.GATEWAY_CONFIG_CACHE_TTL_SECONDS,
                "max_cache_ttl": settings.MAX_CACHE_TTL_SECONDS,
                "pool_num_pools": settings.GATEWAY_POOL_NUM_POOLS,
                "pool_maxsize": settings.GATEWAY_POOL_MAXSIZE,
                "usage_retention_days": settings.USAGE_RETENTION_DAYS,
                "allowed_internal_upstreams": sorted(settings.ALLOWED_INTERNAL_UPSTREAMS),
            },
        },
    )

"""Owner-scoped Management API views (/api/v1/)."""

from __future__ import annotations

import time
import urllib3
from django.conf import settings
from django.db.models import Q
from django.utils import timezone
from drf_spectacular.utils import OpenApiParameter, extend_schema
from rest_framework import status, viewsets
from rest_framework.decorators import action
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from gateway.models import ApiKey, GatewayRoute, UpstreamService, UsageRecord
from gateway.path_safety import UnsafePathError, validate_remaining_path
from gateway.security import KEY_HEADER_NAME, generate_api_key
from gateway.usage import WINDOW_DELTAS, get_usage_summary

from .permissions import IsOwner
from .serializers import (
    ApiKeyReadSerializer,
    ApiKeyWriteSerializer,
    GatewayRouteSerializer,
    PlaygroundRequestSerializer,
    UpstreamServiceSerializer,
    UsageRecordSerializer,
)

# Dedicated tiny client for the playground -> internal gateway listener only.
_playground_pool = urllib3.PoolManager(num_pools=4, maxsize=8, block=False)


class UpstreamServiceViewSet(viewsets.ModelViewSet):
    """CRUD management for upstream services owned by the current user."""

    serializer_class = UpstreamServiceSerializer
    permission_classes = [IsAuthenticated, IsOwner]

    def get_queryset(self):
        qs = UpstreamService.objects.filter(owner=self.request.user)
        enabled = self.request.query_params.get("is_enabled")
        if enabled in {"true", "false"}:
            qs = qs.filter(is_enabled=(enabled == "true"))
        search = self.request.query_params.get("search", "").strip()
        if search:
            qs = qs.filter(Q(name__icontains=search) | Q(base_url__icontains=search))
        return qs

    def perform_create(self, serializer):
        serializer.save(owner=self.request.user)


class GatewayRouteViewSet(viewsets.ModelViewSet):
    """CRUD management for public gateway routes owned by the current user."""

    serializer_class = GatewayRouteSerializer
    permission_classes = [IsAuthenticated, IsOwner]

    def get_queryset(self):
        qs = GatewayRoute.objects.filter(owner=self.request.user).select_related("service")
        enabled = self.request.query_params.get("is_enabled")
        if enabled in {"true", "false"}:
            qs = qs.filter(is_enabled=(enabled == "true"))
        cache_enabled = self.request.query_params.get("cache_enabled")
        if cache_enabled in {"true", "false"}:
            qs = qs.filter(cache_enabled=(cache_enabled == "true"))
        service_id = self.request.query_params.get("service")
        if service_id and service_id.isdigit():
            qs = qs.filter(service_id=int(service_id))
        search = self.request.query_params.get("search", "").strip()
        if search:
            qs = qs.filter(Q(slug__icontains=search) | Q(name__icontains=search))
        return qs

    def perform_create(self, serializer):
        serializer.save(owner=self.request.user)


class ApiKeyViewSet(viewsets.ModelViewSet):
    """Create, inspect, update permissions, revoke, and replace API keys."""

    permission_classes = [IsAuthenticated, IsOwner]
    http_method_names = ["get", "post", "patch", "delete", "head", "options"]

    def get_queryset(self):
        qs = ApiKey.objects.filter(owner=self.request.user).prefetch_related("allowed_routes")
        state = self.request.query_params.get("status", "").strip().lower()
        now = timezone.now()
        if state == "revoked":
            qs = qs.filter(is_revoked=True)
        elif state == "expired":
            qs = qs.filter(is_revoked=False, expires_at__isnull=False, expires_at__lte=now)
        elif state == "active":
            qs = qs.filter(is_revoked=False).filter(Q(expires_at__isnull=True) | Q(expires_at__gt=now))
        search = self.request.query_params.get("search", "").strip()
        if search:
            qs = qs.filter(Q(name__icontains=search) | Q(key_prefix__icontains=search))
        return qs

    def get_serializer_class(self):
        if self.action in {"create", "partial_update", "update"}:
            return ApiKeyWriteSerializer
        return ApiKeyReadSerializer

    def create(self, request, *args, **kwargs):
        serializer = ApiKeyWriteSerializer(data=request.data, context={"request": request})
        serializer.is_valid(raise_exception=True)
        routes = serializer.validated_data.pop("allowed_routes", [])
        gen = generate_api_key()
        api_key = ApiKey.objects.create(
            owner=request.user,
            key_prefix=gen.key_prefix,
            key_hash=gen.key_hash,
            **serializer.validated_data,
        )
        if routes:
            api_key.allowed_routes.set(routes)

        out = ApiKeyReadSerializer(api_key).data
        # Returned ONCE on creation; never stored in plaintext.
        out["plaintext_key"] = gen.plaintext_key
        out["header_name"] = KEY_HEADER_NAME
        return Response(out, status=status.HTTP_201_CREATED)

    def partial_update(self, request, *args, **kwargs):
        instance = self.get_object()
        serializer = ApiKeyWriteSerializer(
            instance, data=request.data, partial=True, context={"request": request}
        )
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return Response(ApiKeyReadSerializer(instance).data)

    @extend_schema(request=None, responses={200: ApiKeyReadSerializer})
    @action(detail=True, methods=["post"])
    def revoke(self, request, pk=None):
        """Immediately revoke this API key and invalidate its Redis config entry."""
        api_key = self.get_object()
        if not api_key.is_revoked:
            api_key.revoke()
        return Response(ApiKeyReadSerializer(api_key).data)

    @extend_schema(request=None, responses={201: ApiKeyReadSerializer})
    @action(detail=True, methods=["post"])
    def replace(self, request, pk=None):
        """Revoke this key and issue a new key with identical permissions and limits."""
        old_key = self.get_object()
        if old_key.is_revoked:
            return Response(
                {"detail": "Cannot replace an already revoked key."},
                status=status.HTTP_400_BAD_REQUEST,
            )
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

        out = ApiKeyReadSerializer(new_key).data
        out["plaintext_key"] = gen.plaintext_key
        out["header_name"] = KEY_HEADER_NAME
        out["replaced_key_id"] = old_key.id
        return Response(out, status=status.HTTP_201_CREATED)


class UsageSummaryView(APIView):
    """Owner-scoped analytics computed purely from persisted UsageRecord rows."""

    permission_classes = [IsAuthenticated]

    @extend_schema(
        parameters=[
            OpenApiParameter(
                name="window",
                description="Reporting window: 1h, 24h, 7d, 30d, or all",
                required=False,
                type=str,
            )
        ]
    )
    def get(self, request):
        window = request.query_params.get("window", "24h").strip().lower()
        if window not in WINDOW_DELTAS:
            return Response(
                {"detail": f"Invalid window. Choose one of: {', '.join(WINDOW_DELTAS.keys())}."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        return Response(get_usage_summary(request.user, window=window))


class UsageLogViewSet(viewsets.ReadOnlyModelViewSet):
    """Read-only, filtered, owner-scoped sanitized request logs."""

    serializer_class = UsageRecordSerializer
    permission_classes = [IsAuthenticated, IsOwner]

    def get_queryset(self):
        qs = UsageRecord.objects.filter(owner=self.request.user)
        params = self.request.query_params

        window = params.get("window", "").strip().lower()
        if window in WINDOW_DELTAS and WINDOW_DELTAS[window] is not None:
            qs = qs.filter(timestamp__gte=timezone.now() - WINDOW_DELTAS[window])

        route_slug = params.get("route", "").strip().lower()
        if route_slug:
            qs = qs.filter(route_slug=route_slug)

        key_prefix = params.get("api_key_prefix", "").strip()
        if key_prefix:
            qs = qs.filter(api_key_prefix=key_prefix)

        method = params.get("method", "").strip().upper()
        if method:
            qs = qs.filter(method=method)

        cache_status = params.get("cache_status", "").strip().lower()
        if cache_status in {"hit", "miss", "bypass"}:
            qs = qs.filter(cache_status=cache_status)

        gw_err = params.get("is_gateway_error", "").strip().lower()
        if gw_err in {"true", "false"}:
            qs = qs.filter(is_gateway_error=(gw_err == "true"))

        status_class = params.get("status_class", "").strip()
        if status_class == "2xx":
            qs = qs.filter(status_code__gte=200, status_code__lt=300)
        elif status_class == "3xx":
            qs = qs.filter(status_code__gte=300, status_code__lt=400)
        elif status_class == "4xx":
            qs = qs.filter(status_code__gte=400, status_code__lt=500)
        elif status_class == "5xx":
            qs = qs.filter(status_code__gte=500, status_code__lt=600)
        elif status_class.isdigit():
            qs = qs.filter(status_code=int(status_class))

        search = params.get("search", "").strip()
        if search:
            qs = qs.filter(
                Q(path__icontains=search)
                | Q(route_slug__icontains=search)
                | Q(error_category__icontains=search)
            )
        return qs


class PlaygroundExecuteView(APIView):
    """Execute a request strictly against an owned route on the gateway listener.

    Does NOT allow arbitrary URL fetching and NEVER persists or logs the API key.
    Proxying server-side to ``settings.GATEWAY_INTERNAL_URL`` avoids exposing
    permissive CORS headers on the public gateway listener while exercising the
    real gateway pipeline end-to-end.
    """

    permission_classes = [IsAuthenticated]

    @extend_schema(request=PlaygroundRequestSerializer)
    def post(self, request):
        serializer = PlaygroundRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data

        route = GatewayRoute.objects.filter(
            pk=data["route_id"], owner=request.user
        ).first()
        if route is None:
            return Response(
                {"detail": "Route not found for your account."},
                status=status.HTTP_404_NOT_FOUND,
            )

        remaining = data["remaining_path"].lstrip("/")
        if remaining:
            try:
                remaining = validate_remaining_path(remaining)
            except UnsafePathError as exc:
                return Response({"detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)

        # Build target strictly on the configured internal gateway origin.
        base = settings.GATEWAY_INTERNAL_URL.rstrip("/")
        path = f"/gateway/{route.slug}/{remaining}" if remaining else f"/gateway/{route.slug}/"
        query = data["query_string"].lstrip("?")
        target_url = f"{base}{path}?{query}" if query else f"{base}{path}"

        # Safe caller-provided headers only (never override Host).
        outbound_headers: dict[str, str] = {}
        for k, v in (data.get("headers") or {}).items():
            kl = str(k).strip().lower()
            if kl in {"host", "content-length", "connection"}:
                continue
            if "\r" in str(k) or "\n" in str(k) or "\r" in str(v) or "\n" in str(v):
                continue
            outbound_headers[str(k).strip()] = str(v)

        api_key_val = data.get("api_key", "").strip()
        if api_key_val:
            outbound_headers[KEY_HEADER_NAME] = api_key_val

        method = data["method"]
        body_bytes = (
            data["body"].encode("utf-8")
            if data.get("body") and method not in {"GET", "HEAD"}
            else None
        )
        if body_bytes and not any(k.lower() == "content-type" for k in outbound_headers):
            outbound_headers["Content-Type"] = "application/json"

        started = time.perf_counter()
        try:
            resp = _playground_pool.request(
                method=method,
                url=target_url,
                headers=outbound_headers,
                body=body_bytes,
                redirect=False,
                retries=False,
                timeout=urllib3.Timeout(connect=3.0, read=15.0),
                preload_content=False,
            )
            max_preview = 262_144  # 256 KiB preview cap
            chunks: list[bytes] = []
            total = 0
            truncated = False
            while True:
                chunk = resp.read(16_384, decode_content=True)
                if not chunk:
                    break
                if total + len(chunk) > max_preview:
                    chunks.append(chunk[: max_preview - total])
                    truncated = True
                    break
                chunks.append(chunk)
                total += len(chunk)
            raw_body = b"".join(chunks)
            status_code = int(resp.status)
            resp_headers = [[str(k), str(v)] for k, v in resp.headers.iteritems()]
            resp.release_conn()
        except Exception as exc:
            return Response(
                {
                    "error": f"Failed to reach gateway listener: {exc.__class__.__name__}",
                    "status_code": 502,
                    "duration_ms": round((time.perf_counter() - started) * 1000.0, 2),
                },
                status=status.HTTP_200_OK,
            )

        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
        try:
            body_text = raw_body.decode("utf-8")
        except UnicodeDecodeError:
            body_text = f"<binary content, {len(raw_body)} bytes>"

        return Response(
            {
                "request_url": f"{settings.PUBLIC_GATEWAY_BASE_URL}{path}" + (f"?{query}" if query else ""),
                "method": method,
                "status_code": status_code,
                "duration_ms": elapsed_ms,
                "headers": resp_headers,
                "body": body_text,
                "body_truncated": truncated,
                "byte_count": len(raw_body),
            }
        )

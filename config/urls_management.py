"""URL configuration for the management listener (localhost:8020).

Serves the developer dashboard, authenticated Management API (/api/v1/),
OpenAPI schema/docs, Django admin, and health/readiness endpoints.
"""

from django.contrib import admin
from django.urls import include, path

from gateway.health import healthz_view, readyz_view

admin.site.site_header = "API Gateway Admin"
admin.site.site_title = "API Gateway"
admin.site.index_title = "Developer Platform Administration"

urlpatterns = [
    path("healthz", healthz_view, name="healthz"),
    path("readyz", readyz_view, name="readyz"),
    path("admin/", admin.site.urls),
    path("api/v1/", include("management_api.urls")),
    path("", include("dashboard.urls")),
]

from django.urls import include, path
from drf_spectacular.views import SpectacularAPIView, SpectacularSwaggerView
from rest_framework.routers import DefaultRouter

from .views import (
    ApiKeyViewSet,
    GatewayRouteViewSet,
    PlaygroundExecuteView,
    UpstreamServiceViewSet,
    UsageLogViewSet,
    UsageSummaryView,
)

router = DefaultRouter()
router.register("services", UpstreamServiceViewSet, basename="api-service")
router.register("routes", GatewayRouteViewSet, basename="api-route")
router.register("keys", ApiKeyViewSet, basename="api-key")
router.register("logs", UsageLogViewSet, basename="api-log")

urlpatterns = [
    path("usage/summary/", UsageSummaryView.as_view(), name="api-usage-summary"),
    path("playground/execute/", PlaygroundExecuteView.as_view(), name="api-playground-execute"),
    path("schema/", SpectacularAPIView.as_view(), name="api-schema"),
    path("docs/", SpectacularSwaggerView.as_view(url_name="api-schema"), name="api-docs"),
    path("", include(router.urls)),
]

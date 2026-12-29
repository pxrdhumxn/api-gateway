"""URL configuration for the public gateway listener (localhost:8021).

Intentionally exposes ONLY gateway traffic routes and minimal health probes.
Dashboard, /admin/, and /api/v1/ are completely absent from this URLConf.
"""

from django.urls import path, re_path

from gateway.health import healthz_view, readyz_view
from gateway.views_gateway import gateway_json_404, gateway_json_500, gateway_proxy_view

urlpatterns = [
    path("healthz", healthz_view, name="gateway-healthz"),
    path("readyz", readyz_view, name="gateway-readyz"),
    # Capture slug strictly; remaining path is validated raw in gateway/path_safety.py
    re_path(r"^gateway/(?P<slug>[^/]+)(?:/(?P<remaining_path>.*))?$", gateway_proxy_view, name="gateway-proxy"),
]

handler404 = gateway_json_404
handler500 = gateway_json_500

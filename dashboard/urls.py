from django.urls import path

from . import views

app_name = "dashboard"

urlpatterns = [
    path("login/", views.DashboardLoginView.as_view(), name="login"),
    path("logout/", views.DashboardLogoutView.as_view(), name="logout"),
    path("register/", views.register_view, name="register"),
    path("", views.overview_view, name="overview"),
    # Services
    path("services/", views.services_list_view, name="services"),
    path("services/new/", views.service_create_view, name="service-new"),
    path("services/<int:pk>/edit/", views.service_edit_view, name="service-edit"),
    path("services/<int:pk>/toggle/", views.service_toggle_view, name="service-toggle"),
    path("services/<int:pk>/delete/", views.service_delete_view, name="service-delete"),
    # Routes
    path("routes/", views.routes_list_view, name="routes"),
    path("routes/new/", views.route_create_view, name="route-new"),
    path("routes/<int:pk>/edit/", views.route_edit_view, name="route-edit"),
    path("routes/<int:pk>/toggle/", views.route_toggle_view, name="route-toggle"),
    path("routes/<int:pk>/delete/", views.route_delete_view, name="route-delete"),
    # API Keys
    path("keys/", views.keys_list_view, name="keys"),
    path("keys/new/", views.key_create_view, name="key-new"),
    path("keys/<int:pk>/edit/", views.key_edit_view, name="key-edit"),
    path("keys/<int:pk>/revoke/", views.key_revoke_view, name="key-revoke"),
    path("keys/<int:pk>/replace/", views.key_replace_view, name="key-replace"),
    path("keys/<int:pk>/delete/", views.key_delete_view, name="key-delete"),
    # Logs
    path("logs/", views.logs_list_view, name="logs"),
    path("logs/<uuid:request_id>/", views.log_detail_view, name="log-detail"),
    # Playground & Docs
    path("playground/", views.playground_view, name="playground"),
    path("docs/", views.docs_view, name="docs"),
]

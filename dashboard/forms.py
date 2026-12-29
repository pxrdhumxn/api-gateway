"""Django forms for dashboard authentication and owner-scoped resource CRUD."""

from __future__ import annotations

from django import forms
from django.contrib.auth.forms import AuthenticationForm, UserCreationForm
from django.contrib.auth.models import User

from gateway.models import ALLOWED_HTTP_METHODS, ApiKey, GatewayRoute, UpstreamService
from gateway.path_safety import UnsafePathError, normalize_upstream_prefix
from gateway.ssrf import SSRFError, validate_and_resolve_upstream


class StyledAuthenticationForm(AuthenticationForm):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["username"].widget.attrs.update({"placeholder": "Enter username", "autocomplete": "username"})
        self.fields["password"].widget.attrs.update({"placeholder": "Enter password", "autocomplete": "current-password"})


class RegistrationForm(UserCreationForm):
    email = forms.EmailField(required=False, widget=forms.EmailInput(attrs={"placeholder": "you@example.com"}))

    class Meta:
        model = User
        fields = ("username", "email")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["username"].widget.attrs.update({"placeholder": "Choose a username", "autocomplete": "username"})
        self.fields["password1"].widget.attrs.update({"placeholder": "Minimum 8 characters", "autocomplete": "new-password"})
        self.fields["password2"].widget.attrs.update({"placeholder": "Confirm password", "autocomplete": "new-password"})


class UpstreamServiceForm(forms.ModelForm):
    class Meta:
        model = UpstreamService
        fields = ("name", "description", "base_url", "is_enabled", "connect_timeout_ms", "read_timeout_ms")
        widgets = {
            "name": forms.TextInput(attrs={"placeholder": "e.g. Orders API"}),
            "description": forms.Textarea(attrs={"rows": 2, "placeholder": "Optional description of this upstream service"}),
            "base_url": forms.TextInput(attrs={"placeholder": "https://api.example.com"}),
        }

    def clean_name(self):
        name = self.cleaned_data["name"].strip()
        if self.instance.owner_id:
            qs = UpstreamService.objects.filter(owner_id=self.instance.owner_id, name=name)
            if self.instance.pk:
                qs = qs.exclude(pk=self.instance.pk)
            if qs.exists():
                raise forms.ValidationError("You already have a service with this name.")
        return name

    def clean_base_url(self):
        url = self.cleaned_data["base_url"].strip()
        try:
            validated = validate_and_resolve_upstream(url, check_dns=True)
        except SSRFError as exc:
            raise forms.ValidationError(str(exc)) from exc
        return f"{validated.scheme}://{validated.host_header}{validated.base_path}"


class GatewayRouteForm(forms.ModelForm):
    allowed_methods = forms.MultipleChoiceField(
        choices=[(m, m) for m in ALLOWED_HTTP_METHODS],
        widget=forms.CheckboxSelectMultiple,
        initial=["GET"],
    )

    class Meta:
        model = GatewayRoute
        fields = (
            "name",
            "slug",
            "description",
            "service",
            "upstream_path_prefix",
            "allowed_methods",
            "is_enabled",
            "cache_enabled",
            "cache_ttl_seconds",
        )
        widgets = {
            "name": forms.TextInput(attrs={"placeholder": "e.g. Public Orders Route"}),
            "slug": forms.TextInput(attrs={"placeholder": "e.g. orders-v1"}),
            "description": forms.Textarea(attrs={"rows": 2, "placeholder": "Optional description"}),
            "upstream_path_prefix": forms.TextInput(attrs={"placeholder": "e.g. /api/v1 (optional)"}),
        }

    def __init__(self, *args, owner=None, **kwargs):
        super().__init__(*args, **kwargs)
        self._owner = owner
        if owner is not None:
            self.fields["service"].queryset = UpstreamService.objects.filter(owner=owner)
        if self.instance and self.instance.pk and self.instance.allowed_methods:
            self.initial["allowed_methods"] = list(self.instance.allowed_methods)

    def clean_slug(self):
        return self.cleaned_data["slug"].strip().lower()

    def clean_service(self):
        service = self.cleaned_data["service"]
        if self._owner is not None and service.owner_id != self._owner.id:
            raise forms.ValidationError("Selected service does not belong to your account.")
        return service

    def clean_upstream_path_prefix(self):
        raw = self.cleaned_data.get("upstream_path_prefix", "")
        try:
            return normalize_upstream_prefix(raw)
        except UnsafePathError as exc:
            raise forms.ValidationError(str(exc)) from exc

    def clean_allowed_methods(self):
        methods = self.cleaned_data["allowed_methods"]
        if not methods:
            raise forms.ValidationError("Select at least one HTTP method.")
        return [m.upper() for m in methods]


class ApiKeyForm(forms.ModelForm):
    allowed_routes = forms.ModelMultipleChoiceField(
        queryset=GatewayRoute.objects.none(),
        widget=forms.CheckboxSelectMultiple,
        required=False,
    )
    expires_at = forms.DateTimeField(
        required=False,
        widget=forms.DateTimeInput(attrs={"type": "datetime-local"}),
        help_text="Optional UTC expiration timestamp.",
    )

    class Meta:
        model = ApiKey
        fields = ("name", "allowed_routes", "expires_at", "rate_limit_per_minute", "daily_quota")
        widgets = {
            "name": forms.TextInput(attrs={"placeholder": "e.g. Mobile App Production"}),
        }

    def __init__(self, *args, owner=None, **kwargs):
        super().__init__(*args, **kwargs)
        self._owner = owner
        if owner is not None:
            self.fields["allowed_routes"].queryset = GatewayRoute.objects.filter(owner=owner).order_by("slug")

    def clean_allowed_routes(self):
        routes = self.cleaned_data["allowed_routes"]
        if self._owner is not None:
            for route in routes:
                if route.owner_id != self._owner.id:
                    raise forms.ValidationError(f"Route '{route.slug}' does not belong to your account.")
        return routes

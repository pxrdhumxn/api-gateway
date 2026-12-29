"""Django settings for API Gateway / Developer Platform.

Both the management server (port 8020) and the public gateway listener
(port 8021) share this domain configuration while running under separate
WSGI entrypoints and URL configurations selected by ``DJANGO_PROCESS_ROLE``.
"""

from __future__ import annotations

import os
from pathlib import Path
from urllib.parse import unquote, urlsplit

from celery.schedules import crontab

BASE_DIR = Path(__file__).resolve().parent.parent


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return int(raw.strip())


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return float(raw.strip())


def _env_list(name: str, default: str = "") -> list[str]:
    raw = os.environ.get(name, default)
    return [item.strip() for item in raw.split(",") if item.strip()]


def _parse_database_url(url: str) -> dict:
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme in {"postgres", "postgresql"}:
        return {
            "ENGINE": "django.db.backends.postgresql",
            "NAME": unquote(parsed.path.lstrip("/")),
            "USER": unquote(parsed.username or ""),
            "PASSWORD": unquote(parsed.password or ""),
            "HOST": parsed.hostname or "localhost",
            "PORT": str(parsed.port or 5432),
            "CONN_MAX_AGE": _env_int("DB_CONN_MAX_AGE", 60),
            "CONN_HEALTH_CHECKS": True,
        }
    if scheme == "sqlite":
        path = parsed.path or ":memory:"
        if path != ":memory:" and path.startswith("/") and len(path) > 3 and path[2] == ":":
            path = path[1:]
        return {
            "ENGINE": "django.db.backends.sqlite3",
            "NAME": path,
        }
    raise ValueError(f"Unsupported DATABASE_URL scheme: {scheme!r}")


# Core security settings
SECRET_KEY = os.environ.get(
    "DJANGO_SECRET_KEY",
    "unsafe-dev-only-key-set-DJANGO_SECRET_KEY-in-env",
)
API_KEY_PEPPER = os.environ.get(
    "API_KEY_PEPPER",
    "unsafe-dev-only-pepper-set-API_KEY_PEPPER-in-env",
)
DEBUG = _env_bool("DJANGO_DEBUG", False)
ALLOWED_HOSTS = _env_list("DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1,web,gateway")
CSRF_TRUSTED_ORIGINS = _env_list(
    "DJANGO_CSRF_TRUSTED_ORIGINS",
    "http://localhost:8020,http://127.0.0.1:8020",
)

DJANGO_PROCESS_ROLE = os.environ.get("DJANGO_PROCESS_ROLE", "management").strip().lower()

# Application definition
INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    # Third-party
    "rest_framework",
    "drf_spectacular",
    # Local domain apps
    "gateway.apps.GatewayConfig",
    "management_api.apps.ManagementApiConfig",
    "dashboard.apps.DashboardConfig",
]

if DJANGO_PROCESS_ROLE == "gateway":
    # Keep middleware minimal on the public gateway listener (no sessions/CSRF/messages).
    MIDDLEWARE = [
        "django.middleware.security.SecurityMiddleware",
        "django.middleware.common.CommonMiddleware",
    ]
    ROOT_URLCONF = "config.urls_gateway"
    WSGI_APPLICATION = "config.wsgi_gateway.application"
else:
    MIDDLEWARE = [
        "django.middleware.security.SecurityMiddleware",
        "whitenoise.middleware.WhiteNoiseMiddleware",
        "django.contrib.sessions.middleware.SessionMiddleware",
        "django.middleware.common.CommonMiddleware",
        "django.middleware.csrf.CsrfViewMiddleware",
        "django.contrib.auth.middleware.AuthenticationMiddleware",
        "django.contrib.messages.middleware.MessageMiddleware",
        "django.middleware.clickjacking.XFrameOptionsMiddleware",
    ]
    ROOT_URLCONF = "config.urls_management"
    WSGI_APPLICATION = "config.wsgi_management.application"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.debug",
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
                "dashboard.context_processors.platform_meta",
            ],
        },
    },
]

# Database
DATABASE_URL = os.environ.get(
    "DATABASE_URL",
    "postgresql://api_gateway:localdev-pg-pass-change-me@db:5432/api_gateway",
)
DATABASES = {"default": _parse_database_url(DATABASE_URL)}

# Password validation (never weakened for demo credentials)
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator", "OPTIONS": {"min_length": 8}},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

# Internationalization
LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

# Static files
STATIC_URL = "/static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
STORAGES = {
    "default": {"BACKEND": "django.core.files.storage.FileSystemStorage"},
    "staticfiles": {"BACKEND": "whitenoise.storage.CompressedStaticFilesStorage"},
}

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# Authentication redirects & session/CSRF cookie hardening
LOGIN_URL = "/login/"
LOGIN_REDIRECT_URL = "/"
LOGOUT_REDIRECT_URL = "/login/"

SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_SECURE = _env_bool("SESSION_COOKIE_SECURE", False)
CSRF_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_SECURE = _env_bool("CSRF_COOKIE_SECURE", False)
X_FRAME_OPTIONS = "DENY"
SECURE_CONTENT_TYPE_NOSNIFF = True

# Do not automatically redirect trailing slashes on gateway listener
APPEND_SLASH = DJANGO_PROCESS_ROLE != "gateway"

# Redis & Celery
REDIS_URL = os.environ.get("REDIS_URL", "redis://redis:6379/0")
REDIS_SOCKET_TIMEOUT_SECONDS = _env_float("REDIS_SOCKET_TIMEOUT_SECONDS", 1.5)
CELERY_BROKER_URL = os.environ.get("CELERY_BROKER_URL", "redis://redis:6379/1")
CELERY_TASK_IGNORE_RESULT = True
CELERY_TASK_SERIALIZER = "json"
CELERY_ACCEPT_CONTENT = ["json"]
CELERY_TIMEZONE = "UTC"
CELERY_ENABLE_UTC = True
CELERY_BROKER_CONNECTION_RETRY_ON_STARTUP = True
CELERY_TASK_PUBLISH_RETRY = False
CELERY_BROKER_TRANSPORT_OPTIONS = {"socket_timeout": 2, "socket_connect_timeout": 2}
CELERY_BEAT_SCHEDULE = {
    "prune-old-usage-records-daily": {
        "task": "gateway.tasks.prune_old_usage_records",
        "schedule": crontab(hour=3, minute=15),
    }
}

# Platform & Gateway configuration
APP_NAME = "API Gateway"
APP_SUBTITLE = "Developer Platform"
PUBLIC_GATEWAY_BASE_URL = os.environ.get("PUBLIC_GATEWAY_BASE_URL", "http://localhost:8021").rstrip("/")
GATEWAY_INTERNAL_URL = os.environ.get("GATEWAY_INTERNAL_URL", "http://gateway:8021").rstrip("/")

# Explicit local development SSRF allowlist (exact host:port entries, e.g. "demo-upstream:8022")
ALLOWED_INTERNAL_UPSTREAMS: frozenset[str] = frozenset(
    entry.lower() for entry in _env_list("ALLOWED_INTERNAL_UPSTREAMS", "")
)

# Bounded sizes, timeouts, and pool limits
MAX_REQUEST_BODY_BYTES = _env_int("MAX_REQUEST_BODY_BYTES", 1_048_576)       # 1 MiB
MAX_RESPONSE_BODY_BYTES = _env_int("MAX_RESPONSE_BODY_BYTES", 2_097_152)     # 2 MiB
MAX_CACHEABLE_BODY_BYTES = _env_int("MAX_CACHEABLE_BODY_BYTES", 524_288)     # 512 KiB
DEFAULT_CONNECT_TIMEOUT_MS = _env_int("DEFAULT_CONNECT_TIMEOUT_MS", 3_000)
DEFAULT_READ_TIMEOUT_MS = _env_int("DEFAULT_READ_TIMEOUT_MS", 10_000)
MAX_CONNECT_TIMEOUT_MS = _env_int("MAX_CONNECT_TIMEOUT_MS", 10_000)
MAX_READ_TIMEOUT_MS = _env_int("MAX_READ_TIMEOUT_MS", 30_000)

GATEWAY_POOL_NUM_POOLS = _env_int("GATEWAY_POOL_NUM_POOLS", 32)
GATEWAY_POOL_MAXSIZE = _env_int("GATEWAY_POOL_MAXSIZE", 16)

GATEWAY_CONFIG_CACHE_TTL_SECONDS = _env_int("GATEWAY_CONFIG_CACHE_TTL_SECONDS", 60)
DEFAULT_CACHE_TTL_SECONDS = _env_int("DEFAULT_CACHE_TTL_SECONDS", 30)
MAX_CACHE_TTL_SECONDS = _env_int("MAX_CACHE_TTL_SECONDS", 300)

USAGE_SYNC_FALLBACK = _env_bool("USAGE_SYNC_FALLBACK", False)
USAGE_RETENTION_DAYS = _env_int("USAGE_RETENTION_DAYS", 30)

# Django REST Framework
REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": [
        "rest_framework.authentication.SessionAuthentication",
    ],
    "DEFAULT_PERMISSION_CLASSES": [
        "rest_framework.permissions.IsAuthenticated",
    ],
    "DEFAULT_PAGINATION_CLASS": "management_api.pagination.StandardPagination",
    "PAGE_SIZE": 25,
    "DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema",
    "DEFAULT_RENDERER_CLASSES": [
        "rest_framework.renderers.JSONRenderer",
    ],
}

# OpenAPI schema metadata
SPECTACULAR_SETTINGS = {
    "TITLE": "API Gateway — Management API",
    "DESCRIPTION": (
        "Owner-scoped management API for configuring upstream services, public routes, "
        "API keys, usage analytics, and sanitized request logs.\n\n"
        "**Authentication:** Session cookie with CSRF protection (`X-CSRFToken`).\n\n"
        "**Important distinction:** Management endpoints live under `/api/v1/` on the management "
        "listener (port `8020`). Public API traffic is served separately at "
        "`/gateway/<route-slug>/<remaining-path>` on port `8021` using the `X-API-Key` header. "
        "Management routes are not mounted on the gateway listener."
    ),
    "VERSION": "1.0.0",
    "SERVE_INCLUDE_SCHEMA": False,
    "COMPONENT_SPLIT_REQUEST": True,
}

# Logging (never log secrets, cookies, or full API keys)
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "standard": {
            "format": "%(asctime)s %(levelname)s [%(name)s] %(message)s",
        },
    },
    "handlers": {
        "console": {
            "class": "logging.StreamHandler",
            "formatter": "standard",
        },
    },
    "root": {
        "handlers": ["console"],
        "level": os.environ.get("LOG_LEVEL", "INFO"),
    },
}

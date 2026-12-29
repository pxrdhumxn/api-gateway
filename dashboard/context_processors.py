from django.conf import settings


def platform_meta(request):
    return {
        "APP_NAME": settings.APP_NAME,
        "APP_SUBTITLE": settings.APP_SUBTITLE,
        "PUBLIC_GATEWAY_BASE_URL": settings.PUBLIC_GATEWAY_BASE_URL,
        "API_KEY_HEADER": "X-API-Key",
    }

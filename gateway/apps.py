from django.apps import AppConfig


class GatewayConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "gateway"
    verbose_name = "API Gateway Core"

    def ready(self) -> None:
        # Register Redis cache invalidation signals.
        from . import signals  # noqa: F401

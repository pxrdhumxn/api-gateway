"""Django signals for immediate Redis config-cache invalidation."""

from __future__ import annotations

from django.db.models.signals import m2m_changed, post_delete, post_save, pre_save
from django.dispatch import receiver

from .config_cache import invalidate_api_key_cache, invalidate_route_cache
from .models import ApiKey, GatewayRoute, UpstreamService


@receiver(pre_save, sender=GatewayRoute)
def capture_previous_route_slug(sender, instance: GatewayRoute, **kwargs) -> None:
    if instance.pk:
        old_slug = (
            GatewayRoute.objects.filter(pk=instance.pk)
            .values_list("slug", flat=True)
            .first()
        )
        instance._old_slug = old_slug  # type: ignore[attr-defined]


@receiver(post_save, sender=GatewayRoute)
@receiver(post_delete, sender=GatewayRoute)
def invalidate_route_on_change(sender, instance: GatewayRoute, **kwargs) -> None:
    slugs = [instance.slug]
    old_slug = getattr(instance, "_old_slug", None)
    if old_slug and old_slug != instance.slug:
        slugs.append(old_slug)
    invalidate_route_cache(*slugs)


@receiver(post_save, sender=UpstreamService)
@receiver(post_delete, sender=UpstreamService)
def invalidate_routes_on_service_change(sender, instance: UpstreamService, **kwargs) -> None:
    slugs = list(instance.routes.values_list("slug", flat=True))
    if slugs:
        invalidate_route_cache(*slugs)


@receiver(post_save, sender=ApiKey)
@receiver(post_delete, sender=ApiKey)
def invalidate_api_key_on_change(sender, instance: ApiKey, **kwargs) -> None:
    invalidate_api_key_cache(instance.key_prefix)


@receiver(m2m_changed, sender=ApiKey.allowed_routes.through)
def invalidate_api_key_on_routes_change(sender, instance, action: str, **kwargs) -> None:
    if action in {"post_add", "post_remove", "post_clear"}:
        if isinstance(instance, ApiKey):
            invalidate_api_key_cache(instance.key_prefix)
        elif isinstance(instance, GatewayRoute):
            prefixes = list(instance.api_keys.values_list("key_prefix", flat=True))
            if prefixes:
                invalidate_api_key_cache(*prefixes)

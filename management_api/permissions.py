from rest_framework import permissions


class IsOwner(permissions.BasePermission):
    """Ensure every object read/write is strictly scoped to its owner."""

    def has_object_permission(self, request, view, obj) -> bool:
        return getattr(obj, "owner_id", None) == request.user.id

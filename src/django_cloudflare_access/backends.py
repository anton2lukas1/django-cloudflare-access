"""Authentication backend for the optional login mode."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from django.contrib.auth.backends import ModelBackend
from django.http import HttpRequest

from .tokens import AccessIdentity
from .users import find_user

if TYPE_CHECKING:
    from django.contrib.auth.models import AbstractBaseUser


class CloudflareAccessBackend(ModelBackend):
    """Log in the existing user that matches a verified Access identity.

    Called by :class:`~django_cloudflare_access.middleware.CloudflareAccessLoginMiddleware`
    as ``authenticate(request, cloudflare_access=identity)``. It never creates a
    user and never changes ``is_staff``, ``is_superuser`` or permissions;
    permission checks fall through to :class:`~django.contrib.auth.backends.ModelBackend`.
    """

    def authenticate(  # type: ignore[override]
        self,
        request: HttpRequest | None,
        cloudflare_access: AccessIdentity | None = None,
        **kwargs: Any,
    ) -> AbstractBaseUser | None:
        if cloudflare_access is None or kwargs:
            return None
        user = find_user(cloudflare_access, request)
        if user is None or not self.user_can_authenticate(user):
            return None
        return user

"""Django REST framework authentication. Needs the ``[drf]`` extra.

Add it to a view's ``authentication_classes`` or to
``REST_FRAMEWORK["DEFAULT_AUTHENTICATION_CLASSES"]``::

    "django_cloudflare_access.drf.CloudflareAccessAuthentication"
"""

from __future__ import annotations

from typing import Any

from rest_framework import exceptions
from rest_framework.authentication import BaseAuthentication
from rest_framework.request import Request

from .conf import get_config
from .tokens import AccessDenied, AccessIdentity, get_token, verify_token
from .users import find_user


class CloudflareAccessAuthentication(BaseAuthentication):
    """Authenticate API requests by their Cloudflare Access token.

    - No token: returns ``None``, so other authentication classes can run.
    - A token that fails verification: raises ``AuthenticationFailed`` (403).
    - A valid token: the existing active user matched by email (or, for a
      service token, by ``SERVICE_TOKEN_USERS``) becomes ``request.user`` and
      the identity becomes ``request.auth``. No match raises
      ``AuthenticationFailed``; users are never created.

    Independent of ``PROTECTED_PATHS``: it verifies wherever it is configured.
    """

    def authenticate(self, request: Request) -> tuple[Any, AccessIdentity] | None:
        config = get_config()
        if not config.enabled:
            return None
        django_request = request._request
        identity = getattr(django_request, "cloudflare_access", None)
        if identity is None:
            token = get_token(django_request)
            if token is None:
                return None
            try:
                identity = verify_token(token, config)
            except AccessDenied as exc:
                raise exceptions.AuthenticationFailed(
                    "Invalid Cloudflare Access token.", code=exc.reason
                ) from None
            django_request.cloudflare_access = identity  # type: ignore[attr-defined]
        user = find_user(identity, django_request, config)
        if user is None:
            raise exceptions.AuthenticationFailed(
                "No active user for this Cloudflare Access identity.", code="no_user"
            )
        return user, identity

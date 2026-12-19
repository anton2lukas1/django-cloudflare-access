"""Django REST framework authentication. Needs the ``[drf]`` extra.

Add it to a view's ``authentication_classes`` or to
``REST_FRAMEWORK["DEFAULT_AUTHENTICATION_CLASSES"]``::

    "django_cloudflare_access.drf.CloudflareAccessAuthentication"
"""

from __future__ import annotations

from typing import Any

from django.http import HttpRequest, HttpResponse
from rest_framework import exceptions
from rest_framework.authentication import BaseAuthentication, CSRFCheck
from rest_framework.request import Request

from .conf import get_config
from .tokens import AccessDenied, AccessIdentity, get_token, verify_token
from .users import find_user


def _no_response(request: HttpRequest) -> HttpResponse:  # pragma: no cover - never called
    return HttpResponse()


class CloudflareAccessAuthentication(BaseAuthentication):
    """Authenticate API requests by their Cloudflare Access token.

    - No token: returns ``None``, so other authentication classes can run.
    - A token that fails verification: raises ``AuthenticationFailed`` (403).
    - A valid token: the existing active user matched by email (or, for a
      service token, by ``SERVICE_TOKEN_USERS``) becomes ``request.user`` and
      the identity becomes ``request.auth``. No match raises
      ``AuthenticationFailed``; users are never created.
    - People's requests must pass Django's CSRF check, like DRF's
      ``SessionAuthentication``: the browser sends the Access cookie with
      cross-site requests too, so the token alone does not prove the request
      was meant. Service tokens are sent by programs, not browsers, and skip it.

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
        if not identity.is_service_token:
            self.enforce_csrf(django_request)
        return user, identity

    def enforce_csrf(self, request: HttpRequest) -> None:
        """Raise ``PermissionDenied`` when the request fails Django's CSRF check."""
        check = CSRFCheck(_no_response)
        # Populates request.META["CSRF_COOKIE"], which process_view reads.
        check.process_request(request)
        reason = check.process_view(request, None, (), {})  # type: ignore[arg-type]
        if reason:
            raise exceptions.PermissionDenied(f"CSRF Failed: {reason}")

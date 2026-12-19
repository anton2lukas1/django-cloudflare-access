"""The gate middleware (default mode) and the optional login middleware."""

from __future__ import annotations

import logging
from collections.abc import Callable

from django.contrib import auth
from django.core.exceptions import ImproperlyConfigured
from django.http import HttpRequest, HttpResponse

from .backends import CloudflareAccessBackend
from .conf import get_config
from .notifications import notify_new_session
from .paths import is_protected
from .responses import forbidden
from .tokens import AccessDenied, AccessIdentity, verify_request

logger = logging.getLogger("django_cloudflare_access")

#: Session key that binds a login-mode session to the Access identity that made it.
SESSION_IDENTITY_KEY = "_cloudflare_access_identity"


class CloudflareAccessMiddleware:
    """Require a valid Cloudflare Access token on the protected paths.

    Requests to a protected path (by default the admin site) without a valid
    token get a 403. With a valid token, the verified identity is attached as
    ``request.cloudflare_access`` and the request continues; the gate never logs
    anyone in, so Django's own login still follows. Every other path passes
    through untouched.

    Put it near the top of ``MIDDLEWARE``, before anything that does real work.
    """

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        config = get_config()
        if not config.enabled or not is_protected(request.path_info, config):
            return self.get_response(request)
        try:
            identity = verify_request(request, config)
        except AccessDenied as exc:
            logger.warning(
                "Cloudflare Access denied %s %s: %s",
                request.method,
                request.path_info,
                exc.reason,
            )
            return forbidden(request, exc, config)
        request.cloudflare_access = identity  # type: ignore[attr-defined]
        notify_new_session(request, identity, config)
        return self.get_response(request)


def _session_from_access(request: HttpRequest) -> bool:
    backend_path = request.session.get(auth.BACKEND_SESSION_KEY)
    if not backend_path:
        return False
    try:
        backend = auth.load_backend(backend_path)
    except ImportError:
        return False
    return isinstance(backend, CloudflareAccessBackend)


def _identity_key(identity: AccessIdentity) -> str:
    if identity.is_service_token:
        return f"service:{identity.common_name}"
    return f"user:{identity.sub or identity.email}"


class CloudflareAccessLoginMiddleware:
    """Log in the existing user that matches the verified Access identity.

    Optional, works like Django's ``RemoteUserMiddleware``. Place it after
    ``AuthenticationMiddleware`` and after :class:`CloudflareAccessMiddleware`,
    and add ``CloudflareAccessBackend`` to ``AUTHENTICATION_BACKENDS``. It acts
    only on requests the gate has verified, so it logs users in on the
    protected paths; the session cookie then carries the login as usual.

    A session it created is bound to the Access identity: when a different
    Access identity arrives, that session is logged out first. Sessions created
    by other backends (a password login, say) are left alone.
    """

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        identity = getattr(request, "cloudflare_access", None)
        if identity is not None and get_config().enabled:
            self._login(request, identity)
        return self.get_response(request)

    def _login(self, request: HttpRequest, identity: AccessIdentity) -> None:
        if not hasattr(request, "user"):
            raise ImproperlyConfigured(
                "CloudflareAccessLoginMiddleware needs "
                "django.contrib.auth.middleware.AuthenticationMiddleware before it."
            )
        key = _identity_key(identity)
        if request.user.is_authenticated:
            if not _session_from_access(request):
                return
            if request.session.get(SESSION_IDENTITY_KEY) == key:
                return
            auth.logout(request)
        user = auth.authenticate(request, cloudflare_access=identity)
        if user is None:
            return
        auth.login(request, user)
        request.session[SESSION_IDENTITY_KEY] = key

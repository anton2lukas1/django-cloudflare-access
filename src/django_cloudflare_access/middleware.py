"""The gate middleware (default mode) and the optional login middleware."""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlencode

from django.conf import settings
from django.contrib import auth
from django.contrib.auth.signals import user_logged_out
from django.core.exceptions import ImproperlyConfigured
from django.dispatch import receiver
from django.http import HttpRequest, HttpResponse, HttpResponseRedirect
from django.utils.http import url_has_allowed_host_and_scheme

from .backends import CloudflareAccessBackend
from .conf import get_config
from .notifications import notify_new_session
from .paths import is_protected
from .responses import forbidden
from .tokens import AccessDenied, AccessIdentity, verify_request

logger = logging.getLogger("django_cloudflare_access")

#: Session key that binds a login-mode session to the Access identity that made it.
SESSION_IDENTITY_KEY = "_cloudflare_access_identity"
#: Session key holding the ``exp`` of the token the session's expiry follows.
SESSION_EXPIRY_KEY = "_cloudflare_access_expires"
#: Cloudflare's logout endpoint, on the application's own host name.
ACCESS_LOGOUT_PATH = "/cdn-cgi/access/logout"
#: Request attribute set when Django logs a user out: which kind of session ended.
_LOGGED_OUT_ATTR = "_cloudflare_access_logged_out"
_FROM_ACCESS = "access"
_FROM_OTHER = "other"


class CloudflareAccessMiddleware:
    """Require a valid Cloudflare Access token on the protected paths.

    Requests to a protected path (by default the admin site) without a valid
    token get a 403. With a valid token, the verified identity is attached as
    ``request.cloudflare_access`` and the request continues; the gate never logs
    anyone in, so Django's own login still follows. Every other path passes
    the gate unchecked.

    Put it near the top of ``MIDDLEWARE``, before anything that does real work.

    It also ends the Access session when Django logs a user out: always for a
    session that login mode created (otherwise the next request would log the
    user straight back in), and with ``LOGOUT_THROUGH_ACCESS`` also for other
    logins, when the logout request itself passed the gate. The response then
    becomes a redirect to Cloudflare's logout endpoint on the same host.
    """

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        config = get_config()
        if not config.enabled:
            return self.get_response(request)
        if is_protected(request.path_info, config):
            try:
                identity = verify_request(request, config)
            except AccessDenied as exc:
                logger.warning(
                    "Cloudflare Access denied %s %r: %s",
                    request.method,
                    request.path_info,
                    exc.reason,
                )
                return forbidden(request, exc, config)
            request.cloudflare_access = identity  # type: ignore[attr-defined]
            notify_new_session(request, identity, config)
        response = self.get_response(request)
        logged_out = getattr(request, _LOGGED_OUT_ATTR, None)
        if logged_out == _FROM_ACCESS or (
            logged_out == _FROM_OTHER
            and config.logout_through_access
            and getattr(request, "cloudflare_access", None) is not None
        ):
            return _logout_through_access(request, response)
        return response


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
    protected paths; the session cookie then carries the login as usual, until
    the Access token it came from expires.

    A session it created is bound to the Access identity: when a different
    Access identity arrives, that session is logged out first. Sessions created
    by other backends (a password login, say) are left alone.

    When a view logs such a session out, the gate turns the response into a
    redirect to Cloudflare's logout, which ends the Access session too.
    """

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        identity = getattr(request, "cloudflare_access", None)
        if identity is not None and get_config().enabled:
            self._login(request, identity)
            # A logout by _login itself (another identity arrived) is not the user's.
            setattr(request, _LOGGED_OUT_ATTR, None)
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
                _end_with_token(request, identity)
                return
            auth.logout(request)
        user = auth.authenticate(request, cloudflare_access=identity)
        if user is None:
            return
        auth.login(request, user)
        request.session[SESSION_IDENTITY_KEY] = key
        _end_with_token(request, identity)


def _end_with_token(request: HttpRequest, identity: AccessIdentity) -> None:
    """End the Django session when the Access token does.

    Otherwise a login would outlive the Access session and a revocation in
    Cloudflare by up to ``SESSION_COOKIE_AGE``. Each verified request on a
    protected path moves the end to its token's expiry, so an active user
    stays logged in while Access keeps issuing tokens.
    """
    expires = identity.claims.get("exp")
    if not isinstance(expires, int) or isinstance(expires, bool):
        return
    if expires - time.time() > settings.SESSION_COOKIE_AGE:
        return  # The default age already ends the session sooner.
    if request.session.get(SESSION_EXPIRY_KEY) != expires:
        request.session[SESSION_EXPIRY_KEY] = expires
        request.session.set_expiry(datetime.fromtimestamp(expires, tz=UTC))


@receiver(user_logged_out, dispatch_uid="django_cloudflare_access.logged_out")
def _note_access_logout(sender: Any, request: HttpRequest | None, **kwargs: Any) -> None:
    """Note on the request which kind of session a logout ended.

    ``auth.logout`` sends the signal before it flushes the session, so the
    session still names the backend that logged the user in.
    """
    if request is None or not hasattr(request, "session"):
        return
    kind = _FROM_ACCESS if _session_from_access(request) else _FROM_OTHER
    setattr(request, _LOGGED_OUT_ATTR, kind)


def _logout_through_access(request: HttpRequest, response: HttpResponse) -> HttpResponse:
    """Send the browser to Cloudflare's logout, which ends the Access session.

    Cloudflare clears the application's cookie right away and stops accepting
    the session's tokens within half a minute. If the view redirected to a page
    on this site, Cloudflare sends the browser there afterwards (``returnTo``);
    any other target is dropped, and Cloudflare shows its own logged-out page.
    """
    url = ACCESS_LOGOUT_PATH
    target = response.get("Location") if response.status_code in (301, 302, 303, 307, 308) else None
    host = request.get_host()
    if target and url_has_allowed_host_and_scheme(
        target, allowed_hosts={host}, require_https=request.is_secure()
    ):
        url += "?" + urlencode({"returnTo": request.build_absolute_uri(target)})
    redirect = HttpResponseRedirect(url)
    for name, morsel in response.cookies.items():
        redirect.cookies[name] = morsel
    return redirect

"""Ask Cloudflare when the user behind an application token logged in.

Access issues a new application token for every application a user reaches,
and again whenever an application session runs out while the user's login
(the global session) is still valid. The token's ``iat`` therefore changes
without a new login. Cloudflare's ``get-identity`` endpoint returns the stored
identity of the login instead, whose ``iat`` is documented as "the timestamp
indicating when the user logged in". All tokens issued from one login share it.
"""

from __future__ import annotations

from typing import Any

from django.views.decorators.debug import sensitive_variables

from ._http import get_json
from .conf import Config


class IdentityError(Exception):
    """The login time could not be fetched. The message never contains the token."""


@sensitive_variables("token")
def _get(url: str, token: str, timeout: float) -> Any:
    return get_json(url, {"Cookie": f"CF_Authorization={token}"}, timeout)


@sensitive_variables("token")
def fetch_login_time(config: Config, token: str, sub: str) -> int:
    """Return when the user of ``token`` logged in, as Unix time.

    Raises :class:`IdentityError` on any failure, including an identity that
    belongs to someone other than ``sub``.
    """
    url = f"{config.certs_url.rsplit('/', 1)[0]}/get-identity"
    try:
        data = _get(url, token, config.jwks_timeout)
    except Exception as exc:
        # urllib errors, timeouts, invalid JSON. Only the type is kept, so a
        # message can never echo request headers.
        raise IdentityError(type(exc).__name__) from None
    if not isinstance(data, dict):
        raise IdentityError("unexpected answer")
    user = data.get("user_uuid")
    if user is not None and user != sub:
        raise IdentityError("identity belongs to another user")
    login_time = data.get("iat")
    if not isinstance(login_time, int) or isinstance(login_time, bool) or login_time <= 0:
        raise IdentityError("identity has no login time")
    return login_time

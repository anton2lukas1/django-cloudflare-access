"""Find and verify the Cloudflare Access application token of a request.

Verification is local: the token's RS256 signature is checked against the
team's JSON Web Key Set (JWKS), which is fetched once and cached per team. A
refetch happens only when the cache expires or a token names a key id (``kid``)
the cache does not know, which is how Cloudflare's key rotation shows up; a
cooldown keeps forged ``kid`` values from turning every request into a fetch.

Nothing in this module logs a token or its claims.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import jwt
from django.http import HttpRequest
from django.views.decorators.debug import sensitive_variables
from jwt import PyJWK, PyJWKClient, PyJWKSet

from . import __version__
from .conf import Config, get_config

#: The request header Cloudflare Access adds to every proxied request.
HEADER_NAME = "Cf-Access-Jwt-Assertion"
_HEADER_META_KEY = "HTTP_CF_ACCESS_JWT_ASSERTION"
#: The cookie Access sets on the protected host; used when the header is absent.
COOKIE_NAME = "CF_Authorization"

ALGORITHM = "RS256"


class AccessDenied(Exception):
    """The request carries no valid Cloudflare Access token.

    ``reason`` is a short, stable code that is safe to log and to show to a
    custom 403 view; it never contains token material.
    """

    MISSING_TOKEN = "missing_token"
    MALFORMED_TOKEN = "malformed_token"
    UNKNOWN_KEY = "unknown_key"
    INVALID_SIGNATURE = "invalid_signature"
    INVALID_AUDIENCE = "invalid_audience"
    INVALID_ISSUER = "invalid_issuer"
    EXPIRED = "expired"
    NOT_YET_VALID = "not_yet_valid"
    INVALID_CLAIMS = "invalid_claims"
    JWKS_UNAVAILABLE = "jwks_unavailable"

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class AccessIdentity:
    """The verified claims of a Cloudflare Access application token.

    Attached to the request as ``request.cloudflare_access``.
    """

    claims: Mapping[str, Any] = field(repr=False)
    """All claims of the verified token. Do not log them."""

    @property
    def email(self) -> str | None:
        """The user's email address; ``None`` for service tokens."""
        value = self.claims.get("email")
        return value if isinstance(value, str) and value else None

    @property
    def sub(self) -> str:
        """The user's id in the Zero Trust organization; empty for service tokens."""
        return str(self.claims.get("sub") or "")

    @property
    def common_name(self) -> str | None:
        """The service token's Client ID; ``None`` for users."""
        value = self.claims.get("common_name")
        return value if isinstance(value, str) and value else None

    @property
    def is_service_token(self) -> bool:
        """True when the token was issued to a service token, not a person.

        Service tokens carry the Client ID as ``common_name``, no email and an
        empty ``sub``; anything else is treated as a person.
        """
        return self.common_name is not None and self.email is None and not self.sub

    @property
    def country(self) -> str | None:
        """Two-letter country code where the user authenticated, if present."""
        value = self.claims.get("country")
        return value if isinstance(value, str) and value else None

    @property
    def identity_nonce(self) -> str | None:
        value = self.claims.get("identity_nonce")
        return value if isinstance(value, str) and value else None

    @property
    def issued_at(self) -> datetime | None:
        return _timestamp(self.claims.get("iat"))

    @property
    def expires_at(self) -> datetime | None:
        return _timestamp(self.claims.get("exp"))

    @property
    def audiences(self) -> tuple[str, ...]:
        aud = self.claims.get("aud")
        if isinstance(aud, str):
            return (aud,)
        if isinstance(aud, list):
            return tuple(a for a in aud if isinstance(a, str))
        return ()

    def __str__(self) -> str:
        return self.email or (f"service token {self.common_name}" if self.common_name else "?")


def _timestamp(value: Any) -> datetime | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return datetime.fromtimestamp(value, tz=UTC)
    return None


class _KeySet:
    """One team's JWKS: a cached key set, an unknown-``kid`` cooldown and stale grace.

    Only one thread fetches at a time; the others wait for its result. When a
    scheduled refetch fails, the last key set that worked is used for up to
    one more cache period, and the fetch is retried at most once per
    ``min_refresh_seconds``, so a short outage at the team domain does not
    lock everyone out at once.
    """

    def __init__(self, url: str, cache_seconds: int, min_refresh_seconds: int, timeout: float):
        self.url = url
        self.cache_seconds = max(cache_seconds, 1)
        self.min_refresh_seconds = min_refresh_seconds
        self.client = PyJWKClient(
            url,
            cache_jwk_set=False,
            timeout=timeout,
            headers={"User-Agent": f"django-cloudflare-access/{__version__}"},
        )
        self._keys: PyJWKSet | None = None
        self._fetched_at = float("-inf")
        self._failed_at = float("-inf")
        self._fetch_lock = threading.Lock()
        self._lock = threading.Lock()
        self._last_forced_refresh = float("-inf")

    def _fresh(self, now: float) -> bool:
        return self._keys is not None and now - self._fetched_at < self.cache_seconds

    def _usable_stale(self, now: float) -> bool:
        return self._keys is not None and now - self._fetched_at < 2 * self.cache_seconds

    def key_set(self, refresh: bool = False) -> PyJWKSet:
        """The current key set; fetched when expired or when ``refresh`` is set."""
        if not refresh and self._fresh(time.monotonic()):
            return self._keys  # type: ignore[return-value]
        with self._fetch_lock:
            now = time.monotonic()
            if not refresh and self._fresh(now):
                return self._keys  # type: ignore[return-value]  # fetched while waiting
            if not refresh and now - self._failed_at < self.min_refresh_seconds:
                if self._usable_stale(now):
                    return self._keys  # type: ignore[return-value]
                raise AccessDenied(AccessDenied.JWKS_UNAVAILABLE)
            try:
                keys = PyJWKSet.from_dict(self.client.fetch_data())
            except (jwt.PyJWKClientError, jwt.PyJWKError, jwt.PyJWKSetError) as exc:
                # Connection errors, non-JSON answers and key sets without usable keys.
                self._failed_at = now
                if not refresh and self._usable_stale(now):
                    return self._keys  # type: ignore[return-value]
                raise AccessDenied(AccessDenied.JWKS_UNAVAILABLE) from exc
            self._keys, self._fetched_at = keys, now
            return keys

    def signing_key(self, kid: str) -> PyJWK:
        """Return the key for ``kid``; refetch once per cooldown if it is unknown.

        Raises :class:`AccessDenied` with ``jwks_unavailable`` when the key set
        cannot be fetched and with ``unknown_key`` when no key matches.
        """
        key = _find(self.key_set(), kid)
        if key is not None:
            return key
        with self._lock:
            # Another thread may have refreshed while this one waited.
            key = _find(self.key_set(), kid)
            if key is not None:
                return key
            now = time.monotonic()
            if now - self._last_forced_refresh < self.min_refresh_seconds:
                raise AccessDenied(AccessDenied.UNKNOWN_KEY)
            self._last_forced_refresh = now
            key = _find(self.key_set(refresh=True), kid)
        if key is None:
            raise AccessDenied(AccessDenied.UNKNOWN_KEY)
        return key


def _find(jwk_set: Any, kid: str) -> PyJWK | None:
    for key in jwk_set.keys:
        if key.key_id == kid:
            return key  # type: ignore[no-any-return]
    return None


_key_sets: dict[tuple[str, int, int, float], _KeySet] = {}
_key_sets_lock = threading.Lock()


def get_key_set(config: Config) -> _KeySet:
    """Return the module-level key set for the configured team, creating it once."""
    cache_key = (
        config.certs_url,
        config.jwks_cache_seconds,
        config.jwks_min_refresh_seconds,
        config.jwks_timeout,
    )
    key_set = _key_sets.get(cache_key)
    if key_set is None:
        with _key_sets_lock:
            key_set = _key_sets.get(cache_key)
            if key_set is None:
                key_set = _KeySet(*cache_key)
                _key_sets[cache_key] = key_set
    return key_set


def clear_key_sets() -> None:
    """Drop all cached key sets. Meant for tests."""
    with _key_sets_lock:
        _key_sets.clear()


@sensitive_variables("token")
def get_token(request: HttpRequest) -> str | None:
    """Return the Access token: the header if present, else the cookie.

    Cloudflare sets the header on every request it proxies; the cookie is the
    fallback for setups where a proxy in between drops the header.
    """
    token = request.META.get(_HEADER_META_KEY) or request.COOKIES.get(COOKIE_NAME)
    if not token:
        return None
    return str(token).strip() or None


_ERRORS: tuple[tuple[type[Exception], str], ...] = (
    (jwt.ExpiredSignatureError, AccessDenied.EXPIRED),
    (jwt.ImmatureSignatureError, AccessDenied.NOT_YET_VALID),
    (jwt.InvalidAudienceError, AccessDenied.INVALID_AUDIENCE),
    (jwt.InvalidIssuerError, AccessDenied.INVALID_ISSUER),
    (jwt.InvalidSignatureError, AccessDenied.INVALID_SIGNATURE),
    (jwt.InvalidAlgorithmError, AccessDenied.MALFORMED_TOKEN),
    (jwt.DecodeError, AccessDenied.MALFORMED_TOKEN),
    (jwt.InvalidTokenError, AccessDenied.INVALID_CLAIMS),
)


@sensitive_variables("token")
def verify_token(token: str, config: Config | None = None) -> AccessIdentity:
    """Verify ``token`` and return its identity, or raise :class:`AccessDenied`.

    Checks the RS256 signature against the team JWKS, the audience (any of the
    configured tags), the issuer (the team domain), ``exp``, ``nbf`` and
    ``iat`` with the configured leeway, and that the token is an application
    token (``type`` is ``app`` when present).
    """
    config = config or get_config()
    if not config.team_domain or not config.audiences:
        from django.core.exceptions import ImproperlyConfigured

        raise ImproperlyConfigured("CLOUDFLARE_ACCESS needs TEAM_DOMAIN and AUDIENCE.")

    try:
        header = jwt.get_unverified_header(token)
    except jwt.InvalidTokenError as exc:
        raise AccessDenied(AccessDenied.MALFORMED_TOKEN) from exc
    kid = header.get("kid")
    if header.get("alg") != ALGORITHM or not isinstance(kid, str) or not kid:
        raise AccessDenied(AccessDenied.MALFORMED_TOKEN)

    key = get_key_set(config).signing_key(kid)

    try:
        claims = jwt.decode(
            token,
            key=key.key,
            algorithms=[ALGORITHM],
            audience=list(config.audiences),
            issuer=config.team_domain,
            leeway=config.leeway,
            options={"require": ["exp", "iat", "iss", "aud"]},
        )
    except jwt.InvalidTokenError as exc:
        for error_type, reason in _ERRORS:
            if isinstance(exc, error_type):
                raise AccessDenied(reason) from exc
        raise AccessDenied(AccessDenied.INVALID_CLAIMS) from exc  # pragma: no cover

    token_type = claims.get("type")
    if token_type is not None and token_type != "app":
        raise AccessDenied(AccessDenied.INVALID_CLAIMS)
    if not claims.get("email") and not claims.get("common_name"):
        raise AccessDenied(AccessDenied.INVALID_CLAIMS)
    return AccessIdentity(claims=claims)


@sensitive_variables("token")
def verify_request(request: HttpRequest, config: Config | None = None) -> AccessIdentity:
    """Find the token on ``request`` and verify it; raise :class:`AccessDenied`."""
    token = get_token(request)
    if token is None:
        raise AccessDenied(AccessDenied.MISSING_TOKEN)
    return verify_token(token, config)

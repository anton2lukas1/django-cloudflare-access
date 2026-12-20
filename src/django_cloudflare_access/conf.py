"""Settings for django-cloudflare-access, read from ``settings.CLOUDFLARE_ACCESS``.

All settings live in one dict. :func:`get_config` parses it into an immutable
:class:`Config` and caches the result until Django's ``setting_changed`` signal
fires (tests use ``override_settings``). Malformed values are reported by the
system checks in :mod:`django_cloudflare_access.checks`; at request time a
malformed value raises :class:`~django.core.exceptions.ImproperlyConfigured`,
so a broken configuration fails loudly instead of leaving paths unprotected.
"""

from __future__ import annotations

import functools
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from django.core.signals import setting_changed
from django.dispatch import receiver
from django.utils.module_loading import import_string

SETTINGS_NAME = "CLOUDFLARE_ACCESS"

#: Every key the settings dict understands, with its default.
DEFAULTS: dict[str, Any] = {
    "ENABLED": True,
    "TEAM_DOMAIN": None,
    "AUDIENCE": None,
    "PROTECTED_PATHS": None,
    "LEEWAY": 30,
    "JWKS_CACHE_SECONDS": 3600,
    "JWKS_MIN_REFRESH_SECONDS": 30,
    "JWKS_TIMEOUT": 5,
    "FORBIDDEN_TEMPLATE": None,
    "FORBIDDEN_VIEW": None,
    "USER_LOOKUP": None,
    "SERVICE_TOKEN_USERS": {},
    "LOGOUT_THROUGH_ACCESS": False,
    "NOTIFY_EMAILS": [],
    "NOTIFY_LOGINS": True,
    "NOTIFY_FROM_EMAIL": None,
    "NOTIFY_SUBJECT_PREFIX": None,
    "NOTIFY_CACHE": "default",
    "NOTIFY_MAILER": "default",
    "NOTIFY_SERVICE_TOKENS": False,
    "ACCOUNT_ID": None,
    "API_TOKEN": None,
    "SEAT_API_TIMEOUT": 10,
    "SEAT_LIMIT": 50,
    "SEAT_WARNING_THRESHOLD": 0.8,
}


def normalize_team_domain(value: str) -> str:
    """Return the team domain as an origin, ``https://<team>.cloudflareaccess.com``.

    Accepts the bare host (``myteam.cloudflareaccess.com``) or the URL with an
    ``https://`` scheme, with or without a trailing slash.
    """
    value = value.strip()
    if value.startswith("https://"):
        value = value[len("https://") :]
    value = value.rstrip("/")
    return f"https://{value}"


@dataclass(frozen=True)
class Config:
    """The parsed ``CLOUDFLARE_ACCESS`` settings."""

    enabled: bool
    team_domain: str | None
    """The issuer, ``https://<team>.cloudflareaccess.com``, or ``None`` when unset."""
    audiences: tuple[str, ...]
    protected_paths: tuple[str, ...] | None
    """Configured path prefixes, or ``None`` to protect the admin site."""
    leeway: int
    jwks_cache_seconds: int
    jwks_min_refresh_seconds: int
    jwks_timeout: float
    forbidden_template: str | None
    forbidden_view: str | Callable[..., Any] | None
    user_lookup: str | Callable[..., Any] | None
    service_token_users: Mapping[str, str]
    logout_through_access: bool
    """Also end the Access session when a login Django made itself is logged out.

    Sessions made by login mode always end it."""
    notify_emails: tuple[str, ...]
    notify_logins: bool
    """Mail every new login; ``False`` mails only seat warnings."""
    notify_from_email: str | None
    notify_subject_prefix: str | None
    notify_cache: str
    notify_mailer: str
    notify_service_tokens: bool
    account_id: str | None
    api_token: str | None = field(repr=False)
    seat_api_timeout: float
    seat_limit: int
    seat_warning_threshold: float

    @property
    def certs_url(self) -> str:
        if not self.team_domain:
            raise ImproperlyConfigured(f"{SETTINGS_NAME}['TEAM_DOMAIN'] is not set.")
        return f"{self.team_domain}/cdn-cgi/access/certs"

    @property
    def seats_enabled(self) -> bool:
        return bool(self.account_id and self.api_token)


def raw_settings() -> dict[str, Any]:
    """Return the user's settings dict merged over :data:`DEFAULTS`."""
    user = getattr(settings, SETTINGS_NAME, None) or {}
    if not isinstance(user, Mapping):
        raise ImproperlyConfigured(f"settings.{SETTINGS_NAME} must be a dict.")
    merged = dict(DEFAULTS)
    merged.update(user)
    return merged


def _str_tuple(value: Any, name: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if isinstance(value, Sequence) and all(isinstance(v, str) for v in value):
        return tuple(value)
    raise ImproperlyConfigured(f"{SETTINGS_NAME}[{name!r}] must be a string or a list of strings.")


@functools.lru_cache(maxsize=1)
def get_config() -> Config:
    """Parse and cache the settings. Cleared whenever a setting changes."""
    raw = raw_settings()
    team = raw["TEAM_DOMAIN"]
    paths = raw["PROTECTED_PATHS"]
    return Config(
        enabled=bool(raw["ENABLED"]),
        team_domain=normalize_team_domain(team) if isinstance(team, str) and team else None,
        audiences=_str_tuple(raw["AUDIENCE"], "AUDIENCE"),
        protected_paths=None if paths is None else _str_tuple(paths, "PROTECTED_PATHS"),
        leeway=int(raw["LEEWAY"]),
        jwks_cache_seconds=int(raw["JWKS_CACHE_SECONDS"]),
        jwks_min_refresh_seconds=int(raw["JWKS_MIN_REFRESH_SECONDS"]),
        jwks_timeout=float(raw["JWKS_TIMEOUT"]),
        forbidden_template=raw["FORBIDDEN_TEMPLATE"],
        forbidden_view=raw["FORBIDDEN_VIEW"],
        user_lookup=raw["USER_LOOKUP"],
        service_token_users=dict(raw["SERVICE_TOKEN_USERS"] or {}),
        logout_through_access=bool(raw["LOGOUT_THROUGH_ACCESS"]),
        notify_emails=_str_tuple(raw["NOTIFY_EMAILS"], "NOTIFY_EMAILS"),
        notify_logins=bool(raw["NOTIFY_LOGINS"]),
        notify_from_email=raw["NOTIFY_FROM_EMAIL"],
        notify_subject_prefix=raw["NOTIFY_SUBJECT_PREFIX"],
        notify_cache=str(raw["NOTIFY_CACHE"]),
        notify_mailer=str(raw["NOTIFY_MAILER"]),
        notify_service_tokens=bool(raw["NOTIFY_SERVICE_TOKENS"]),
        account_id=raw["ACCOUNT_ID"] or None,
        api_token=raw["API_TOKEN"] or None,
        seat_api_timeout=float(raw["SEAT_API_TIMEOUT"]),
        seat_limit=int(raw["SEAT_LIMIT"]),
        seat_warning_threshold=float(raw["SEAT_WARNING_THRESHOLD"]),
    )


def resolve_callable(value: str | Callable[..., Any] | None) -> Callable[..., Any] | None:
    """Turn a dotted path into the object it names; pass callables through."""
    if value is None:
        return None
    if isinstance(value, str):
        return import_string(value)  # type: ignore[no-any-return]
    return value


@receiver(setting_changed)
def _clear_config_cache(*, setting: str, **kwargs: Any) -> None:
    if setting == SETTINGS_NAME:
        get_config.cache_clear()

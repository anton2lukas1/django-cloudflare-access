"""Django system checks for the ``CLOUDFLARE_ACCESS`` settings.

Run by ``manage.py check`` (and on ``runserver``/``migrate``) when
``django_cloudflare_access`` is in ``INSTALLED_APPS``. Add ``--deploy`` to see
the warnings meant for production.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

from django.conf import settings
from django.core.checks import CheckMessage, Error, Info, Warning, register
from django.core.exceptions import ImproperlyConfigured
from django.utils.module_loading import import_string

from .conf import DEFAULTS, SETTINGS_NAME, normalize_team_domain

TAG = "cloudflare_access"
_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")
_AUD_RE = re.compile(r"^[0-9a-f]{64}$")

GATE = "django_cloudflare_access.middleware.CloudflareAccessMiddleware"
LOGIN = "django_cloudflare_access.middleware.CloudflareAccessLoginMiddleware"
BACKEND = "django_cloudflare_access.backends.CloudflareAccessBackend"
AUTH_MIDDLEWARE = "django.contrib.auth.middleware.AuthenticationMiddleware"


def _id(n: int, kind: str = "E") -> str:
    return f"{TAG}.{kind}{n:03d}"


def _key(name: str) -> str:
    return f"{SETTINGS_NAME}[{name!r}]"


def _is_str_list(value: Any) -> bool:
    return (
        isinstance(value, Sequence)
        and not isinstance(value, str)
        and all(isinstance(v, str) for v in value)
    )


def _number(
    raw: Mapping[str, Any],
    name: str,
    minimum: float,
    maximum: float | None,
    errors: list[CheckMessage],
    *,
    integer: bool = True,
) -> None:
    value = raw[name]
    ok = False
    if (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and (isinstance(value, int) or not integer)
    ):
        number = float(value)
        ok = number >= minimum and (maximum is None or number <= maximum)
    if not ok:
        bounds = f">= {minimum}" if maximum is None else f"between {minimum} and {maximum}"
        kind = "an integer" if integer else "a number"
        errors.append(Error(f"{_key(name)} must be {kind} {bounds}.", id=_id(6)))


def _importable(raw: Mapping[str, Any], name: str, errors: list[CheckMessage]) -> None:
    value = raw[name]
    if value is None or callable(value):
        return
    if not isinstance(value, str):
        errors.append(Error(f"{_key(name)} must be a dotted path or a callable.", id=_id(7)))
        return
    try:
        import_string(value)
    except ImportError as exc:
        errors.append(Error(f"{_key(name)} cannot be imported: {exc}", id=_id(7)))


def _middleware_index(middleware: Sequence[str], target: type) -> int | None:
    for index, path in enumerate(middleware):
        try:
            cls = import_string(path)
        except ImportError:
            continue
        if isinstance(cls, type) and issubclass(cls, target):
            return index
    return None


@register(TAG)
def check_settings(app_configs: Any = None, **kwargs: Any) -> list[CheckMessage]:
    """Check the settings dict: required keys, types and value ranges."""
    user = getattr(settings, SETTINGS_NAME, None)
    if user is None:
        return [
            Error(
                f"settings.{SETTINGS_NAME} is not set.",
                hint="Set at least TEAM_DOMAIN and AUDIENCE.",
                id=_id(1),
            )
        ]
    if not isinstance(user, Mapping):
        return [Error(f"settings.{SETTINGS_NAME} must be a dict.", id=_id(1))]

    messages: list[CheckMessage] = []
    unknown = sorted(set(user) - set(DEFAULTS))
    if unknown:
        messages.append(
            Warning(
                f"Unknown {SETTINGS_NAME} keys: {', '.join(map(str, unknown))}.",
                hint="Check for typos; unknown keys are ignored.",
                id=_id(1, "W"),
            )
        )
    raw = {**DEFAULTS, **user}

    if not raw["ENABLED"]:
        if not settings.DEBUG:
            messages.append(
                Warning(
                    f"{_key('ENABLED')} is False while DEBUG is False: no request is "
                    "checked for a Cloudflare Access token.",
                    hint="Disable the check only for local development.",
                    id=_id(2, "W"),
                )
            )
        return messages

    team = raw["TEAM_DOMAIN"]
    if not team:
        messages.append(
            Error(
                f"{_key('TEAM_DOMAIN')} is not set.",
                hint="Use your team domain, e.g. 'myteam.cloudflareaccess.com'.",
                id=_id(2),
            )
        )
    elif not isinstance(team, str) or team.strip().startswith("http://"):
        messages.append(
            Error(f"{_key('TEAM_DOMAIN')} must be a host name or an https:// URL.", id=_id(2))
        )
    else:
        host = normalize_team_domain(team)[len("https://") :]
        if not _HOST_RE.match(host):
            messages.append(
                Error(
                    f"{_key('TEAM_DOMAIN')} is not a valid host name: {team!r}.",
                    hint="Use e.g. 'myteam.cloudflareaccess.com', without a path.",
                    id=_id(2),
                )
            )
        elif not host.endswith(".cloudflareaccess.com"):
            messages.append(
                Warning(
                    f"{_key('TEAM_DOMAIN')} does not end in '.cloudflareaccess.com'.",
                    hint="Access team domains look like 'myteam.cloudflareaccess.com'.",
                    id=_id(3, "W"),
                )
            )

    audience = raw["AUDIENCE"]
    audiences = [audience] if isinstance(audience, str) else audience
    if not audience or not _is_str_list(audiences) or not all(audiences):
        messages.append(
            Error(
                f"{_key('AUDIENCE')} must be an Application Audience (AUD) tag or a "
                "non-empty list of them.",
                hint="Find it under Access > Applications > your app > Additional settings.",
                id=_id(3),
            )
        )
    elif not all(_AUD_RE.match(a) for a in audiences):
        messages.append(
            Warning(
                f"{_key('AUDIENCE')} contains a value that does not look like an AUD tag "
                "(64 lower-case hex characters).",
                id=_id(4, "W"),
            )
        )

    paths = raw["PROTECTED_PATHS"]
    if paths is None:
        from .paths import admin_paths

        try:
            admin_paths()
        except ImproperlyConfigured:
            messages.append(
                Error(
                    f"{_key('PROTECTED_PATHS')} is not set and the admin site URL "
                    "('admin:index') cannot be resolved.",
                    hint="Set PROTECTED_PATHS, e.g. ['/secret-admin/'].",
                    id=_id(4),
                )
            )
    elif not _is_str_list(paths) or not all(p.startswith("/") for p in paths):
        messages.append(
            Error(
                f"{_key('PROTECTED_PATHS')} must be a list of path prefixes starting with '/'.",
                id=_id(4),
            )
        )
    elif not paths:
        messages.append(
            Warning(
                f"{_key('PROTECTED_PATHS')} is empty: the gate protects nothing.",
                id=_id(5, "W"),
            )
        )

    _number(raw, "LEEWAY", 0, 300, messages)
    _number(raw, "JWKS_CACHE_SECONDS", 1, None, messages)
    _number(raw, "JWKS_MIN_REFRESH_SECONDS", 0, None, messages)
    _number(raw, "JWKS_TIMEOUT", 0.1, 60, messages, integer=False)
    _number(raw, "SEAT_API_TIMEOUT", 0.1, 120, messages, integer=False)
    _number(raw, "SEAT_LIMIT", 1, None, messages)
    _number(raw, "SEAT_WARNING_THRESHOLD", 0, 1, messages, integer=False)

    _importable(raw, "FORBIDDEN_VIEW", messages)
    _importable(raw, "USER_LOOKUP", messages)

    service_users = raw["SERVICE_TOKEN_USERS"]
    if service_users and not (
        isinstance(service_users, Mapping)
        and all(isinstance(k, str) and isinstance(v, str) for k, v in service_users.items())
    ):
        messages.append(
            Error(
                f"{_key('SERVICE_TOKEN_USERS')} must map service token Client IDs to "
                "usernames (strings).",
                id=_id(8),
            )
        )

    if not isinstance(raw["LOGOUT_THROUGH_ACCESS"], bool):
        messages.append(
            Error(f"{_key('LOGOUT_THROUGH_ACCESS')} must be True or False.", id=_id(13))
        )

    messages += _check_notifications(raw)
    return messages


def _check_notifications(raw: Mapping[str, Any]) -> list[CheckMessage]:
    messages: list[CheckMessage] = []
    emails = raw["NOTIFY_EMAILS"]
    if emails and not (isinstance(emails, str) or _is_str_list(emails)):
        messages.append(
            Error(f"{_key('NOTIFY_EMAILS')} must be a list of email addresses.", id=_id(9))
        )
    cache_alias = raw["NOTIFY_CACHE"]
    caches_setting = getattr(settings, "CACHES", {}) or {}
    if emails:
        if cache_alias not in caches_setting:
            messages.append(
                Error(
                    f"{_key('NOTIFY_CACHE')} names the cache {cache_alias!r}, which is not "
                    "in settings.CACHES.",
                    id=_id(9),
                )
            )
        elif "dummy" in str(caches_setting[cache_alias].get("BACKEND", "")).lower():
            messages.append(
                Warning(
                    f"{_key('NOTIFY_CACHE')} uses a dummy cache, which remembers nothing: "
                    "every request to a protected path sends a login mail.",
                    hint="Point NOTIFY_CACHE at a real cache (Redis, Memcached, database).",
                    id=_id(9, "W"),
                )
            )
        elif "locmem" in str(caches_setting[cache_alias].get("BACKEND", "")).lower():
            messages.append(
                Info(
                    f"{_key('NOTIFY_CACHE')} uses a per-process memory cache: with several "
                    "worker processes a login can be notified more than once.",
                    hint="Use a shared cache (Redis, Memcached, database) for exactly one mail.",
                    id=_id(1, "I"),
                )
            )
    mailer = raw["NOTIFY_MAILER"]
    if emails:
        mailers_setting = getattr(settings, "MAILERS", None)
        if mailers_setting is not None and mailer not in mailers_setting:
            messages.append(
                Error(
                    f"{_key('NOTIFY_MAILER')} names the mailer {mailer!r}, which is not in "
                    "settings.MAILERS.",
                    id=_id(9),
                )
            )
        elif mailers_setting is None and mailer != "default":
            messages.append(
                Error(
                    f"{_key('NOTIFY_MAILER')} is {mailer!r} but settings.MAILERS is not set.",
                    hint="Configure MAILERS, or leave NOTIFY_MAILER at 'default'.",
                    id=_id(9),
                )
            )
    account, token = raw["ACCOUNT_ID"], raw["API_TOKEN"]
    if bool(account) != bool(token):
        messages.append(
            Error(
                f"Seat info needs both {_key('ACCOUNT_ID')} and {_key('API_TOKEN')}.",
                id=_id(10),
            )
        )
    elif account and not emails:
        messages.append(
            Warning(
                "ACCOUNT_ID and API_TOKEN are set but NOTIFY_EMAILS is empty; the seat "
                "count is only reported by mail.",
                id=_id(6, "W"),
            )
        )
    logins = raw["NOTIFY_LOGINS"]
    if not isinstance(logins, bool):
        messages.append(Error(f"{_key('NOTIFY_LOGINS')} must be True or False.", id=_id(9)))
    elif emails and not logins and not (account and token):
        messages.append(
            Warning(
                f"{_key('NOTIFY_LOGINS')} is False and no seat count is configured, so "
                "NOTIFY_EMAILS never receives a mail.",
                hint="Set ACCOUNT_ID and API_TOKEN for seat warnings, or turn NOTIFY_LOGINS on.",
                id=_id(8, "W"),
            )
        )
    return messages


@register(TAG)
def check_middleware(app_configs: Any = None, **kwargs: Any) -> list[CheckMessage]:
    """Check that the middleware and backend are installed in a working order."""
    user = getattr(settings, SETTINGS_NAME, None)
    if not isinstance(user, Mapping) or not user.get("ENABLED", True):
        return []
    from django.contrib.auth.middleware import AuthenticationMiddleware

    from .backends import CloudflareAccessBackend
    from .middleware import CloudflareAccessLoginMiddleware, CloudflareAccessMiddleware

    middleware = list(getattr(settings, "MIDDLEWARE", None) or [])
    gate = _middleware_index(middleware, CloudflareAccessMiddleware)
    login = _middleware_index(middleware, CloudflareAccessLoginMiddleware)
    messages: list[CheckMessage] = []
    if gate is None:
        messages.append(
            Warning(
                f"{GATE} is not in MIDDLEWARE, so no path is protected.",
                hint="Add it near the top of MIDDLEWARE (unless you only use the DRF class).",
                id=_id(7, "W"),
            )
        )
    if login is not None:
        auth_index = _middleware_index(middleware, AuthenticationMiddleware)
        if gate is None or gate > login:
            messages.append(Error(f"{LOGIN} must come after {GATE} in MIDDLEWARE.", id=_id(11)))
        if auth_index is None or auth_index > login:
            messages.append(
                Error(f"{LOGIN} must come after {AUTH_MIDDLEWARE} in MIDDLEWARE.", id=_id(11))
            )
        backends = list(getattr(settings, "AUTHENTICATION_BACKENDS", []) or [])
        if not any(_is_subclass(path, CloudflareAccessBackend) for path in backends):
            messages.append(
                Error(
                    f"{LOGIN} needs {BACKEND} in AUTHENTICATION_BACKENDS.",
                    id=_id(12),
                )
            )
    return messages


REPORTER_FILTER = "django_cloudflare_access.reporting.AccessExceptionReporterFilter"


@register(TAG, deploy=True)
def check_error_reports(app_configs: Any = None, **kwargs: Any) -> list[CheckMessage]:
    """Warn when error reports would show the Access token header."""
    user = getattr(settings, SETTINGS_NAME, None)
    if not isinstance(user, Mapping) or not user.get("ENABLED", True):
        return []
    from .reporting import AccessExceptionReporterFilter

    current = getattr(settings, "DEFAULT_EXCEPTION_REPORTER_FILTER", "")
    if isinstance(current, str) and _is_subclass(current, AccessExceptionReporterFilter):
        return []
    return [
        Warning(
            "Django's error reports (the DEBUG page, mails to ADMINS) show the "
            "Cf-Access-Jwt-Assertion header, which holds the user's Access token.",
            hint=f"Set DEFAULT_EXCEPTION_REPORTER_FILTER = {REPORTER_FILTER!r}.",
            id=_id(10, "W"),
        )
    ]


def _is_subclass(path: str, target: type) -> bool:
    try:
        cls = import_string(path)
    except ImportError:
        return False
    return isinstance(cls, type) and issubclass(cls, target)

"""Optional mail when someone logs in through Cloudflare Access.

Two opt-ins share one mail. ``NOTIFY_EMAILS`` mails every new login;
``ACCOUNT_ID`` plus ``API_TOKEN`` add the seat count to it. With
``NOTIFY_LOGINS = False`` the same mail goes out only when the seat count has
reached the warning threshold.

A login is recognised in two steps:

1. On the request thread, a cheap cache check decides whether the application
   token was seen before. Repeat requests with the same token stop here.
2. In a background thread, Cloudflare's ``get-identity`` endpoint says when the
   user actually logged in (see :mod:`django_cloudflare_access.identity`).
   Tokens that Cloudflare re-issues silently, and the tokens of other Access
   applications, share that login time, so they do not mail again.

The cache only holds keyed hashes (HMAC with ``SECRET_KEY``) of the user's id
and a timestamp, never the token, the email or the plain id. All network work
runs in the background with timeouts, so it never delays or fails the request;
a failure is logged and dropped.
"""

from __future__ import annotations

import logging
import queue
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any

from django.conf import settings
from django.core.cache import caches
from django.core.mail import EmailMessage
from django.db import connections
from django.http import HttpRequest
from django.utils.crypto import salted_hmac

from .conf import Config
from .identity import IdentityError, fetch_login_time
from .seats import SeatInfoError, SeatUsage, fetch_seat_usage
from .tokens import AccessIdentity, get_token

logger = logging.getLogger("django_cloudflare_access")

CACHE_PREFIX = "django_cloudflare_access:"
#: How long a token entry outlives the token, so a slow clock does not re-check.
DEDUPE_GRACE_SECONDS = 300
#: How long a login is remembered. Cloudflare's global session lasts one month at most.
LOGIN_DEDUPE_SECONDS = 32 * 86400


@dataclass(frozen=True)
class LoginDetails:
    """What the notification mail reports. Built on the request thread."""

    who: str
    email: str | None
    common_name: str | None
    time: datetime
    logged_in: datetime | None
    """When the user logged in, or the token's issue time if Cloudflare did not say."""
    login_confirmed: bool
    country: str | None
    ip: str | None
    path: str
    host: str


@dataclass(frozen=True)
class SessionToken:
    """What the background work needs to find the login. Never logged."""

    who: str
    issued_at: int | None
    is_service_token: bool
    token: str = field(repr=False)


def cache_key(kind: str, who: str, timestamp: object) -> str:
    """A cache key for ``kind`` (``token`` or ``login``) that reveals neither value."""
    digest = salted_hmac(
        "django_cloudflare_access.notifications", f"{kind}:{who}:{timestamp}", algorithm="sha256"
    ).hexdigest()
    return f"{CACHE_PREFIX}{kind}:{digest}"


def client_ip(request: HttpRequest) -> str | None:
    """The visitor's IP: Cloudflare's ``CF-Connecting-IP`` header, else ``REMOTE_ADDR``."""
    value = request.META.get("HTTP_CF_CONNECTING_IP") or request.META.get("REMOTE_ADDR")
    return str(value) if value else None


#: Background threads per process that do the network work and send the mail.
WORKERS = 2
#: Jobs waiting for a worker; further jobs are dropped with a warning.
MAX_QUEUED = 100

_queue: queue.Queue[tuple[Callable[..., None], tuple[Any, ...]]] = queue.Queue(MAX_QUEUED)
_workers: list[threading.Thread] = []
_workers_lock = threading.Lock()


def _work() -> None:
    while True:
        func, args = _queue.get()
        try:
            func(*args)
        except Exception:
            logger.exception("Cloudflare Access: notification job failed.")
        finally:
            # A database cache or session backend opens a connection per thread.
            connections.close_all()
            _queue.task_done()


def run_in_background(func: Callable[..., None], *args: Any) -> None:
    """Queue ``func(*args)`` for a small pool of daemon threads.

    The pool and its queue are bounded, so a burst of new tokens (or a cache
    that forgets them) cannot start an unbounded number of threads. Tests
    replace this to run inline.
    """
    with _workers_lock:
        if not _workers:
            for number in range(WORKERS):
                thread = threading.Thread(
                    target=_work, name=f"django-cloudflare-access-notify-{number}", daemon=True
                )
                thread.start()
                _workers.append(thread)
    try:
        _queue.put_nowait((func, args))
    except queue.Full:
        logger.warning("Cloudflare Access: too many pending notifications; one was dropped.")


def notify_new_session(request: HttpRequest, identity: AccessIdentity, config: Config) -> None:
    """Schedule the login check if ``identity`` carries a token not seen before.

    Never raises: problems are logged and the request carries on.
    """
    if not config.notify_emails:
        return
    if not config.notify_logins and not config.seats_enabled:
        return
    if identity.is_service_token and not config.notify_service_tokens:
        return
    try:
        who = identity.sub or identity.common_name or identity.email or ""
        iat = identity.claims.get("iat")
        exp = identity.claims.get("exp")
        lifetime = int(exp - time.time()) if isinstance(exp, (int, float)) else 0
        lifetime += config.leeway + DEDUPE_GRACE_SECONDS
        if not caches[config.notify_cache].add(cache_key("token", who, iat), 1, max(lifetime, 60)):
            return
        session = SessionToken(
            who=who,
            issued_at=iat if isinstance(iat, int) else None,
            is_service_token=identity.is_service_token,
            token=get_token(request) or "",
        )
        details = LoginDetails(
            who=str(identity),
            email=identity.email,
            common_name=identity.common_name,
            time=datetime.now(tz=UTC),
            logged_in=identity.issued_at,
            login_confirmed=False,
            country=identity.country,
            ip=client_ip(request),
            path=request.path,
            host=request.get_host(),
        )
    except Exception:
        logger.exception("Cloudflare Access: could not check for a new session to notify.")
        return
    run_in_background(send_notification, details, config, session)


def _format_time(value: datetime | None) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S UTC") if value else "unknown"


def _login_line(details: LoginDetails) -> str:
    when = _format_time(details.logged_in)
    if details.login_confirmed:
        return f"Logged in:    {when}"
    if details.common_name and not details.email:  # service tokens have no login
        return f"Token issued: {when}"
    return f"Token issued: {when} (login time unavailable)"


def build_message(
    details: LoginDetails, config: Config, seats: SeatUsage | None, seats_error: bool
) -> EmailMessage:
    prefix = config.notify_subject_prefix
    if prefix is None:
        prefix = getattr(settings, "EMAIL_SUBJECT_PREFIX", "")
    subject = f"{prefix}Cloudflare Access login: {details.who} on {details.host}"
    if seats is not None and seats.warning:
        subject += f" (seats {seats.used}/{seats.limit})"

    lines = [
        f"Someone logged in through Cloudflare Access and reached {details.host}.",
        "",
    ]
    if details.email:
        lines.append(f"Email:        {details.email}")
    if details.common_name:
        lines.append(f"Service token: {details.common_name}")
    lines += [
        f"Time:         {_format_time(details.time)}",
        _login_line(details),
        f"Country:      {details.country or 'unknown'}",
        f"IP:           {details.ip or 'unknown'}",
        f"Path:         {details.path}",
    ]
    if seats is not None:
        lines.append(f"Seats:        {seats}")
    elif seats_error:
        lines.append("Seats:        seats unavailable")
    lines += [
        "",
        "If this was not you or someone you expect, revoke the session in the Cloudflare",
        "dashboard (Zero Trust > Team & Resources > Users), review your Access policy, and",
        "deactivate the matching Django user if there is one: a Django login made through",
        "Access lasts until the current Access token expires.",
    ]
    return EmailMessage(
        subject=subject,
        body="\n".join(lines),
        from_email=config.notify_from_email or settings.DEFAULT_FROM_EMAIL,
        to=list(config.notify_emails),
    )


def _login_time(session: SessionToken, config: Config) -> int | None:
    """When the session's user logged in, per Cloudflare; ``None`` if unknown."""
    if session.is_service_token or not session.token:
        return None
    try:
        return fetch_login_time(config, session.token, session.who)
    except IdentityError as exc:
        logger.warning("Cloudflare Access: login time unavailable (%s).", exc)
    except Exception:
        logger.exception("Cloudflare Access: login time unavailable.")
    return None


def send_notification(details: LoginDetails, config: Config, session: SessionToken) -> None:
    """Mail once per login, with the seat count if configured. Never raises.

    If Cloudflare does not say when the user logged in, the token's issue time
    stands in for it: a silently re-issued token may then mail again, but a
    login is never missed. With ``NOTIFY_LOGINS`` off, the mail is sent only
    when the seat count is at or above the warning threshold; an unavailable
    seat count is only logged.
    """
    login_time = _login_time(session, config)
    if login_time is not None:
        details = replace(
            details,
            logged_in=datetime.fromtimestamp(login_time, tz=UTC),
            login_confirmed=True,
        )
    login = login_time if login_time is not None else f"token:{session.issued_at}"
    try:
        key = cache_key("login", session.who, login)
        if not caches[config.notify_cache].add(key, 1, LOGIN_DEDUPE_SECONDS):
            return
    except Exception:
        logger.exception("Cloudflare Access: could not check for a new login to notify.")
        return

    seats: SeatUsage | None = None
    seats_error = False
    if config.seats_enabled:
        try:
            seats = fetch_seat_usage(config)
        except SeatInfoError as exc:
            seats_error = True
            logger.warning("Cloudflare Access: seat count unavailable (%s).", exc)
        except Exception:
            seats_error = True
            logger.exception("Cloudflare Access: seat count unavailable.")
    if not config.notify_logins and (seats is None or not seats.warning):
        return
    try:
        # The mailer's own MAILERS settings (e.g. OPTIONS["timeout"]) apply.
        build_message(details, config, seats, seats_error).send(using=config.notify_mailer)
    except Exception:
        logger.exception("Cloudflare Access: could not send the login notification.")

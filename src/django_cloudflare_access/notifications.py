"""Optional mail when a new Cloudflare Access session is first seen.

Two opt-ins share one mail. ``NOTIFY_EMAILS`` mails every new session;
``ACCOUNT_ID`` plus ``API_TOKEN`` add the seat count to it. With
``NOTIFY_LOGINS = False`` the same mail goes out only when the seat count has
reached the warning threshold.

The gate calls :func:`notify_new_session` for every verified request. A cheap
cache check decides whether this token belongs to a session seen before; only
a new session schedules work. The seat count and the mail run in a background
thread with short timeouts, so they never delay or fail the request; a failure
is logged and dropped.
"""

from __future__ import annotations

import hashlib
import logging
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from django.conf import settings
from django.core.cache import caches
from django.core.mail import EmailMessage
from django.http import HttpRequest

from .conf import Config
from .seats import SeatInfoError, SeatUsage, fetch_seat_usage
from .tokens import AccessIdentity

logger = logging.getLogger("django_cloudflare_access")

CACHE_PREFIX = "django_cloudflare_access:session:"
#: How long a dedupe entry outlives the token, so a slow clock does not re-notify.
DEDUPE_GRACE_SECONDS = 300
#: Fallback dedupe lifetime for tokens without ``exp`` (cannot happen after verification).
DEFAULT_DEDUPE_SECONDS = 86400


@dataclass(frozen=True)
class LoginDetails:
    """What the notification mail reports. Built on the request thread."""

    who: str
    email: str | None
    common_name: str | None
    time: datetime
    issued_at: datetime | None
    country: str | None
    ip: str | None
    path: str
    host: str


def dedupe_key(identity: AccessIdentity, config: Config) -> str:
    """Return the cache key that identifies the Access session of ``identity``.

    ``sub_iat`` (the default) keys on the user and the token's issue time: each
    application token Cloudflare issues counts as a session. ``identity_nonce``
    keys on the nonce Cloudflare puts in the token and falls back to ``sub_iat``
    when the claim is missing.
    """
    who = identity.sub or identity.common_name or identity.email or ""
    if config.notify_dedupe == "identity_nonce" and identity.identity_nonce:
        raw = f"nonce:{who}:{identity.identity_nonce}"
    else:
        raw = f"iat:{who}:{identity.claims.get('iat')}"
    return CACHE_PREFIX + hashlib.sha256(raw.encode()).hexdigest()


def client_ip(request: HttpRequest) -> str | None:
    """The visitor's IP: Cloudflare's ``CF-Connecting-IP`` header, else ``REMOTE_ADDR``."""
    value = request.META.get("HTTP_CF_CONNECTING_IP") or request.META.get("REMOTE_ADDR")
    return str(value) if value else None


def run_in_background(func: Callable[..., None], *args: Any) -> None:
    """Run ``func(*args)`` in a daemon thread. Tests replace this to run inline."""
    thread = threading.Thread(
        target=func, args=args, name="django-cloudflare-access-notify", daemon=True
    )
    thread.start()


def notify_new_session(request: HttpRequest, identity: AccessIdentity, config: Config) -> None:
    """Schedule the notification mail if ``identity`` starts a new session.

    Never raises: problems are logged and the request carries on.
    """
    if not config.notify_emails:
        return
    if not config.notify_logins and not config.seats_enabled:
        return
    if identity.is_service_token and not config.notify_service_tokens:
        return
    try:
        exp = identity.claims.get("exp")
        if isinstance(exp, (int, float)):
            lifetime = int(exp - time.time()) + config.leeway + DEDUPE_GRACE_SECONDS
        else:  # pragma: no cover - exp is a required claim
            lifetime = DEFAULT_DEDUPE_SECONDS
        if not caches[config.notify_cache].add(dedupe_key(identity, config), 1, max(lifetime, 60)):
            return
        details = LoginDetails(
            who=str(identity),
            email=identity.email,
            common_name=identity.common_name,
            time=datetime.now(tz=UTC),
            issued_at=identity.issued_at,
            country=identity.country,
            ip=client_ip(request),
            path=request.path,
            host=request.get_host(),
        )
    except Exception:
        logger.exception("Cloudflare Access: could not check for a new session to notify.")
        return
    run_in_background(send_notification, details, config)


def _format_time(value: datetime | None) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S UTC") if value else "unknown"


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
        f"A new Cloudflare Access session reached {details.host}.",
        "",
    ]
    if details.email:
        lines.append(f"Email:        {details.email}")
    if details.common_name:
        lines.append(f"Service token: {details.common_name}")
    lines += [
        f"Time:         {_format_time(details.time)}",
        f"Token issued: {_format_time(details.issued_at)}",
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
        "dashboard (Zero Trust > Team & Resources > Users) and review your Access policy.",
    ]
    return EmailMessage(
        subject=subject,
        body="\n".join(lines),
        from_email=config.notify_from_email or settings.DEFAULT_FROM_EMAIL,
        to=list(config.notify_emails),
    )


def send_notification(details: LoginDetails, config: Config) -> None:
    """Fetch the seat count if configured, then send the mail. Never raises.

    With ``NOTIFY_LOGINS`` off, the mail is sent only when the seat count is at
    or above the warning threshold; an unavailable seat count is only logged.
    """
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

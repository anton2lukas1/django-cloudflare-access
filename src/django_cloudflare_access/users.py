"""Map a verified Access identity to an existing Django user.

Used by the login backend and the DRF authentication class. It only ever
looks users up: it never creates a user and never changes one.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from django.contrib.auth import get_user_model
from django.http import HttpRequest

from .conf import Config, get_config, resolve_callable
from .tokens import AccessIdentity

if TYPE_CHECKING:
    from django.contrib.auth.models import AbstractBaseUser

logger = logging.getLogger("django_cloudflare_access")


_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def _email_key(value: object) -> str | None:
    """The email with ASCII letters lower-cased; every other character as is.

    Databases fold case by their own Unicode rules (PostgreSQL's ``UPPER``
    turns the dotless i, U+0131, into ``I``), so ``__iexact`` alone could match
    an address spelled with it to the plain ``admin@``. Only ASCII case
    differences are ignored.
    """
    return value.translate(_ASCII_LOWER) if isinstance(value, str) else None


def default_user_lookup(identity: AccessIdentity, request: HttpRequest | None) -> Any:
    """Return the one user whose email matches the identity's, ignoring ASCII case.

    Returns ``None`` when no user or more than one user matches; an ambiguous
    match is never resolved by guessing.
    """
    if not identity.email:
        return None
    user_model = get_user_model()
    email_field = user_model.get_email_field_name()
    wanted = _email_key(identity.email)
    candidates = user_model._default_manager.filter(**{f"{email_field}__iexact": identity.email})
    matches = [
        user for user in candidates[:20] if _email_key(getattr(user, email_field, None)) == wanted
    ]
    if len(matches) > 1:
        logger.warning(
            "Cloudflare Access login refused: more than one user has the email of Access user %s.",
            identity.sub or "?",
        )
        return None
    return matches[0] if matches else None


def _service_token_user(identity: AccessIdentity, config: Config) -> Any:
    username = config.service_token_users.get(identity.common_name or "")
    if not username:
        return None
    user_model = get_user_model()
    try:
        return user_model._default_manager.get(**{str(user_model.USERNAME_FIELD): username})
    except user_model.DoesNotExist:
        logger.warning(
            "Cloudflare Access: SERVICE_TOKEN_USERS maps a service token to a user that "
            "does not exist."
        )
        return None


def find_user(
    identity: AccessIdentity,
    request: HttpRequest | None = None,
    config: Config | None = None,
) -> AbstractBaseUser | None:
    """Return the existing user for ``identity``, or ``None``.

    People are matched by ``USER_LOOKUP`` (default: :func:`default_user_lookup`).
    Service tokens match only through an explicit ``SERVICE_TOKEN_USERS`` entry.
    Inactive users are never returned.
    """
    config = config or get_config()
    if identity.is_service_token:
        user = _service_token_user(identity, config)
    elif identity.email:
        lookup = resolve_callable(config.user_lookup) or default_user_lookup
        user = lookup(identity, request)
    else:
        user = None
    if user is None or not getattr(user, "is_active", True):
        return None
    return user  # type: ignore[no-any-return]

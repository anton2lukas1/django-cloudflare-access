"""Which request paths the gate protects."""

from __future__ import annotations

from django.core.exceptions import ImproperlyConfigured
from django.urls import NoReverseMatch, get_script_prefix, reverse

from .conf import Config


def admin_path() -> str:
    """Return the admin index path relative to the script prefix, e.g. ``/admin/``.

    Resolved on every call through Django's cached URL resolver, so a custom
    admin URL (a secret path, say) is picked up without extra configuration.
    """
    try:
        url = reverse("admin:index")
    except NoReverseMatch as exc:
        raise ImproperlyConfigured(
            "CLOUDFLARE_ACCESS['PROTECTED_PATHS'] is not set and the admin site URL "
            "('admin:index') cannot be resolved. Set PROTECTED_PATHS explicitly."
        ) from exc
    prefix = get_script_prefix()
    if prefix != "/" and url.startswith(prefix):
        url = "/" + url[len(prefix) :]
    return url


def protected_paths(config: Config) -> tuple[str, ...]:
    """Return the protected path prefixes; the admin site when none are configured."""
    if config.protected_paths is None:
        return (admin_path(),)
    return config.protected_paths


def is_protected(path_info: str, config: Config) -> bool:
    """True when ``path_info`` (``request.path_info``) starts with a protected prefix."""
    return any(path_info.startswith(prefix) for prefix in protected_paths(config))

"""Which request paths the gate protects."""

from __future__ import annotations

import threading
from typing import Any

from django.conf import settings
from django.conf.urls.i18n import is_language_prefix_patterns_used
from django.core.exceptions import ImproperlyConfigured
from django.core.signals import setting_changed
from django.dispatch import receiver
from django.urls import NoReverseMatch, get_script_prefix, get_urlconf, reverse
from django.utils import translation

from .conf import Config

_cache: dict[str, tuple[str, ...]] = {}
_cache_lock = threading.Lock()


def _site_names() -> list[str]:
    """The URL namespaces of every admin site, the default ``admin`` first."""
    names = ["admin"]
    try:
        from django.contrib.admin.sites import all_sites
    except ImportError:  # pragma: no cover - django.contrib.admin always ships
        return names
    names += sorted({site.name for site in all_sites} - {"admin"})
    return names


def _strip_script_prefix(url: str) -> str:
    prefix = get_script_prefix()
    if prefix != "/" and url.startswith(prefix):
        return "/" + url[len(prefix) :]
    return url


def _compute_admin_paths(urlconf: str) -> tuple[str, ...]:
    # The first reverse imports the URLconf, which registers its admin sites.
    languages: list[str | None] = [None]
    if settings.USE_I18N and is_language_prefix_patterns_used(urlconf)[0]:
        # i18n_patterns: the admin answers under every language prefix, and
        # reverse() only knows the active language's, so ask for each one.
        languages += [code for code, _name in settings.LANGUAGES]
    paths: list[str] = []
    for name in _site_names():
        for language in languages:
            try:
                if language is None:
                    url = reverse(f"{name}:index", urlconf=urlconf)
                else:
                    with translation.override(language):
                        url = reverse(f"{name}:index", urlconf=urlconf)
            except NoReverseMatch:
                continue
            url = _strip_script_prefix(url)
            if url not in paths:
                paths.append(url)
    if not paths:
        raise ImproperlyConfigured(
            "CLOUDFLARE_ACCESS['PROTECTED_PATHS'] is not set and the admin site URL "
            "('admin:index') cannot be resolved. Set PROTECTED_PATHS explicitly."
        )
    return tuple(paths)


def admin_paths() -> tuple[str, ...]:
    """Every path the admin answers at, relative to the script prefix.

    Covers every admin site (each ``AdminSite`` instance, by its namespace) and,
    when the admin sits inside ``i18n_patterns``, every language prefix in
    ``LANGUAGES``. A custom admin URL (a secret path, say) is picked up
    without extra configuration. Cached per URLconf until a setting changes.
    """
    urlconf = str(get_urlconf() or settings.ROOT_URLCONF)
    paths = _cache.get(urlconf)
    if paths is None:
        with _cache_lock:
            paths = _cache.get(urlconf)
            if paths is None:
                paths = _compute_admin_paths(urlconf)
                _cache[urlconf] = paths
    return paths


def admin_path() -> str:
    """The admin index path, e.g. ``/admin/``. Kept for compatibility."""
    return admin_paths()[0]


def clear_admin_paths() -> None:
    """Forget the computed admin paths. Meant for tests."""
    with _cache_lock:
        _cache.clear()


@receiver(setting_changed)
def _clear_on_setting_changed(*, setting: str, **kwargs: Any) -> None:
    if setting in {"ROOT_URLCONF", "LANGUAGES", "LANGUAGE_CODE", "USE_I18N"}:
        clear_admin_paths()


def protected_paths(config: Config) -> tuple[str, ...]:
    """Return the protected path prefixes; the admin site when none are configured."""
    if config.protected_paths is None:
        return admin_paths()
    return config.protected_paths


def is_protected(path_info: str, config: Config) -> bool:
    """True when ``path_info`` (``request.path_info``) starts with a protected prefix."""
    return any(path_info.startswith(prefix) for prefix in protected_paths(config))

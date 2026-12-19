from __future__ import annotations

from django.apps import AppConfig


class CloudflareAccessConfig(AppConfig):
    name = "django_cloudflare_access"
    label = "cloudflare_access"
    verbose_name = "Cloudflare Access"

    def ready(self) -> None:
        from . import checks  # noqa: F401 - registers the system checks

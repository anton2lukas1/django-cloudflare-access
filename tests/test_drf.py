from __future__ import annotations

import pytest
from django.contrib.auth.models import User
from django.test import Client

from .conftest import FakeJWKS, TokenFactory

pytestmark = pytest.mark.django_db


def api(client: Client, token: str | None = None) -> tuple[int, dict[str, str]]:
    extra = {"HTTP_CF_ACCESS_JWT_ASSERTION": token} if token else {}
    response = client.get("/api/whoami/", **extra)
    return response.status_code, response.json()


def test_existing_user(client: Client, jwks: FakeJWKS, make_token: TokenFactory) -> None:
    User.objects.create_user("admin", "admin@example.com")
    assert api(client, make_token()) == (
        200,
        {"user": "admin", "email": "Admin@Example.com"},
    )


def test_no_token_is_unauthenticated(client: Client, jwks: FakeJWKS) -> None:
    status, _ = api(client)
    assert status == 403
    assert jwks.calls == 0


def test_invalid_token(client: Client, jwks: FakeJWKS, make_token: TokenFactory) -> None:
    User.objects.create_user("admin", "admin@example.com")
    status, body = api(client, make_token(aud=["b" * 64]))
    assert status == 403
    assert body["detail"] == "Invalid Cloudflare Access token."


def test_no_matching_user_and_none_created(
    client: Client, jwks: FakeJWKS, make_token: TokenFactory
) -> None:
    status, _ = api(client, make_token())
    assert status == 403
    assert User.objects.count() == 0


def test_service_token_without_mapping(client: Client, jwks: FakeJWKS, service_token: str) -> None:
    User.objects.create_user("client-id.access", "")
    status, _ = api(client, service_token)
    assert status == 403


def test_core_does_not_import_rest_framework() -> None:
    import subprocess
    import sys

    code = (
        "import sys, django; from django.conf import settings; "
        "settings.configure(INSTALLED_APPS=['django.contrib.contenttypes', "
        "'django.contrib.auth', 'django_cloudflare_access']); django.setup(); "
        "import django_cloudflare_access.middleware, django_cloudflare_access.backends, "
        "django_cloudflare_access.checks; "
        "assert 'rest_framework' not in sys.modules, 'core imported DRF'"
    )
    subprocess.run([sys.executable, "-c", code], check=True)

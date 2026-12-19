from __future__ import annotations

from typing import Any

import pytest
from django.http import HttpRequest, HttpResponse
from django.test import Client, override_settings

from .conftest import FakeJWKS, TokenFactory

BASE = {"TEAM_DOMAIN": "testteam.cloudflareaccess.com", "AUDIENCE": "a" * 64}
pytestmark = pytest.mark.django_db


def custom_forbidden(request: HttpRequest, reason: str) -> HttpResponse:
    return HttpResponse(f"custom {reason}", status=403)


def get(client: Client, path: str, token: str | None = None, **extra: Any) -> HttpResponse:
    if token is not None:
        extra["HTTP_CF_ACCESS_JWT_ASSERTION"] = token
    return client.get(path, **extra)


def test_admin_without_token_is_403(client: Client, jwks: FakeJWKS) -> None:
    response = get(client, "/secret-admin/")
    assert response.status_code == 403
    assert response.content == b"Forbidden"
    login = get(client, "/secret-admin/login/")
    assert login.status_code == 403


def test_admin_default_follows_custom_admin_url(
    client: Client, jwks: FakeJWKS, make_token: TokenFactory
) -> None:
    # The default protected path comes from reverse('admin:index'), here /secret-admin/.
    response = get(client, "/secret-admin/", make_token())
    assert response.status_code == 302
    assert "/secret-admin/login/" in response["Location"]


def test_valid_token_passes_and_attaches_identity(
    client: Client, jwks: FakeJWKS, make_token: TokenFactory
) -> None:
    response = get(client, "/secret-admin/login/", make_token())
    assert response.status_code == 200
    assert response.wsgi_request.cloudflare_access.email == "Admin@Example.com"


def test_gate_never_logs_in(client: Client, jwks: FakeJWKS, make_token: TokenFactory) -> None:
    from django.contrib.auth.models import User

    User.objects.create_user("admin", "admin@example.com", is_staff=True)
    response = get(client, "/secret-admin/login/", make_token())
    assert response.status_code == 200
    assert not response.wsgi_request.user.is_authenticated


def test_cookie_fallback(client: Client, jwks: FakeJWKS, make_token: TokenFactory) -> None:
    client.cookies["CF_Authorization"] = make_token()
    assert get(client, "/secret-admin/login/").status_code == 200


def test_invalid_header_is_not_rescued_by_cookie(
    client: Client, jwks: FakeJWKS, make_token: TokenFactory
) -> None:
    client.cookies["CF_Authorization"] = make_token()
    assert get(client, "/secret-admin/login/", make_token(aud=["b" * 64])).status_code == 403


def test_unprotected_path_passes_untouched(client: Client, jwks: FakeJWKS) -> None:
    response = get(client, "/public/")
    assert response.status_code == 200
    assert not hasattr(response.wsgi_request, "cloudflare_access")
    assert jwks.calls == 0


def test_prefix_does_not_match_sibling_paths(client: Client, jwks: FakeJWKS) -> None:
    # /secret-admin-whoami/ shares the text but not the /secret-admin/ prefix.
    assert get(client, "/secret-admin-whoami/").status_code == 200


@override_settings(CLOUDFLARE_ACCESS={**BASE, "PROTECTED_PATHS": ["/internal/"]})
def test_custom_protected_paths(client: Client, jwks: FakeJWKS, make_token: TokenFactory) -> None:
    assert get(client, "/internal/whoami/").status_code == 403
    response = get(client, "/internal/whoami/", make_token())
    assert response.json()["identity"] == "Admin@Example.com"
    # The admin is no longer protected once PROTECTED_PATHS replaces the default.
    assert get(client, "/secret-admin/login/").status_code == 200


@override_settings(CLOUDFLARE_ACCESS={**BASE, "ENABLED": False})
def test_disabled_gate_passes_everything(client: Client, jwks: FakeJWKS) -> None:
    assert get(client, "/secret-admin/login/").status_code == 200


@override_settings(CLOUDFLARE_ACCESS={**BASE, "FORBIDDEN_VIEW": "tests.test_gate.custom_forbidden"})
def test_forbidden_view(client: Client, jwks: FakeJWKS) -> None:
    response = get(client, "/secret-admin/")
    assert response.status_code == 403
    assert response.content == b"custom missing_token"


@override_settings(CLOUDFLARE_ACCESS={**BASE, "FORBIDDEN_TEMPLATE": "denied.html"})
def test_forbidden_template(client: Client, jwks: FakeJWKS, make_token: TokenFactory) -> None:
    response = get(client, "/secret-admin/", make_token(aud=["b" * 64]))
    assert response.status_code == 403
    assert response.content == b"Access denied (invalid_audience)"


def test_jwks_unreachable_is_403(client: Client, jwks: FakeJWKS, make_token: TokenFactory) -> None:
    import jwt

    jwks.error = jwt.PyJWKClientConnectionError("down")
    assert get(client, "/secret-admin/", make_token()).status_code == 403


def test_denials_are_logged_without_token(
    client: Client, jwks: FakeJWKS, make_token: TokenFactory, caplog: pytest.LogCaptureFixture
) -> None:
    token = make_token(aud=["b" * 64])
    get(client, "/secret-admin/", token)
    messages = [r.getMessage() for r in caplog.records if r.name == "django_cloudflare_access"]
    assert messages == ["Cloudflare Access denied GET '/secret-admin/': invalid_audience"]

from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

import pytest
from django.contrib.auth.models import User
from django.test import Client, override_settings

from .conftest import TokenFactory
from .test_login import BACKENDS, BASE, LOGIN_MIDDLEWARE, whoami

pytestmark = [
    pytest.mark.django_db,
    pytest.mark.usefixtures("jwks"),
]

PATHS = {"PROTECTED_PATHS": ["/secret-admin/", "/internal/"]}
login_settings = override_settings(
    MIDDLEWARE=LOGIN_MIDDLEWARE,
    AUTHENTICATION_BACKENDS=BACKENDS,
    CLOUDFLARE_ACCESS={**BASE, **PATHS},
)


def logged_in(client: Client, make_token: TokenFactory) -> None:
    User.objects.create_user("admin", "admin@example.com", is_staff=True)
    assert whoami(client, make_token())["user"] == "admin"


@login_settings
def test_logout_goes_through_cloudflare(client: Client, make_token: TokenFactory) -> None:
    logged_in(client, make_token)
    response = client.get("/logout/")
    assert response.status_code == 302
    assert response["Location"] == "/cdn-cgi/access/logout"
    assert "_auth_user_id" not in client.session
    # Cookies the view set survive the swap.
    assert response.cookies["bye"].value == "1"


@login_settings
def test_admin_logout_goes_through_cloudflare(client: Client, make_token: TokenFactory) -> None:
    logged_in(client, make_token)
    response = client.post("/secret-admin/logout/", HTTP_CF_ACCESS_JWT_ASSERTION=make_token())
    assert response.status_code == 302
    assert response["Location"] == "/cdn-cgi/access/logout"


@login_settings
def test_redirect_on_this_site_becomes_return_to(client: Client, make_token: TokenFactory) -> None:
    logged_in(client, make_token)
    response = client.get("/logout/", {"next": "/public/?a=1"})
    location = urlsplit(response["Location"])
    assert location.path == "/cdn-cgi/access/logout"
    assert parse_qs(location.query) == {"returnTo": ["http://testserver/public/?a=1"]}


@pytest.mark.parametrize("target", ["https://evil.example/", "//evil.example/", "javascript:x"])
@login_settings
def test_redirect_elsewhere_is_dropped(
    client: Client, make_token: TokenFactory, target: str
) -> None:
    logged_in(client, make_token)
    response = client.get("/logout/", {"next": target})
    assert response["Location"] == "/cdn-cgi/access/logout"


@login_settings
def test_password_session_logs_out_normally(client: Client) -> None:
    user = User.objects.create_user("admin", "admin@example.com", password="x")
    client.force_login(user, backend="django.contrib.auth.backends.ModelBackend")
    response = client.get("/logout/")
    assert response.status_code == 200
    assert response.content == b"logged out"


@login_settings
def test_switching_identity_is_not_a_user_logout(client: Client, make_token: TokenFactory) -> None:
    logged_in(client, make_token)
    User.objects.create_user("other", "other@example.com")
    assert whoami(client, make_token(email="other@example.com", sub="other-sub"))["user"] == "other"


GATE_MIDDLEWARE = [m for m in LOGIN_MIDDLEWARE if not m.endswith("LoginMiddleware")]


def password_login(client: Client) -> None:
    user = User.objects.create_user("admin", "admin@example.com", password="x")
    client.force_login(user, backend="django.contrib.auth.backends.ModelBackend")


@override_settings(MIDDLEWARE=GATE_MIDDLEWARE, CLOUDFLARE_ACCESS={**BASE, **PATHS})
def test_own_login_logs_out_normally_by_default(client: Client, make_token: TokenFactory) -> None:
    password_login(client)
    response = client.get("/internal/logout/", HTTP_CF_ACCESS_JWT_ASSERTION=make_token())
    assert response.status_code == 200


@override_settings(
    MIDDLEWARE=GATE_MIDDLEWARE,
    CLOUDFLARE_ACCESS={**BASE, **PATHS, "LOGOUT_THROUGH_ACCESS": True},
)
def test_own_login_goes_through_cloudflare_when_asked(
    client: Client, make_token: TokenFactory
) -> None:
    password_login(client)
    response = client.get("/internal/logout/", HTTP_CF_ACCESS_JWT_ASSERTION=make_token())
    assert response.status_code == 302
    assert response["Location"] == "/cdn-cgi/access/logout"
    # A logout outside the gate proves nothing about Access in front: left alone.
    password_login_again = User.objects.get(username="admin")
    client.force_login(password_login_again, backend="django.contrib.auth.backends.ModelBackend")
    assert client.get("/logout/").status_code == 200


@override_settings(
    MIDDLEWARE=LOGIN_MIDDLEWARE,
    AUTHENTICATION_BACKENDS=BACKENDS,
    CLOUDFLARE_ACCESS={**BASE, **PATHS, "ENABLED": False},
)
def test_disabled_logs_out_normally(client: Client) -> None:
    password_login(client)
    assert client.get("/logout/").status_code == 200

from __future__ import annotations

import pytest
from django.contrib.auth.models import User
from django.test import Client, override_settings

from django_cloudflare_access.tokens import AccessIdentity

from .conftest import TokenFactory

BASE = {"TEAM_DOMAIN": "testteam.cloudflareaccess.com", "AUDIENCE": "a" * 64}
LOGIN_MIDDLEWARE = [
    "django_cloudflare_access.middleware.CloudflareAccessMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django_cloudflare_access.middleware.CloudflareAccessLoginMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
]
BACKENDS = [
    "django_cloudflare_access.backends.CloudflareAccessBackend",
    "django.contrib.auth.backends.ModelBackend",
]

pytestmark = [
    pytest.mark.django_db,
    pytest.mark.usefixtures("jwks"),
]

login_settings = override_settings(
    MIDDLEWARE=LOGIN_MIDDLEWARE,
    AUTHENTICATION_BACKENDS=BACKENDS,
    CLOUDFLARE_ACCESS={**BASE, "PROTECTED_PATHS": ["/secret-admin/", "/internal/"]},
)


def whoami(client: Client, token: str | None) -> dict[str, str | None]:
    extra = {"HTTP_CF_ACCESS_JWT_ASSERTION": token} if token else {}
    response = client.get("/internal/whoami/", **extra)
    assert response.status_code == 200
    return response.json()  # type: ignore[no-any-return]


@login_settings
def test_existing_user_is_logged_in_case_insensitively(
    client: Client, make_token: TokenFactory
) -> None:
    User.objects.create_user("admin", "admin@example.COM")
    assert whoami(client, make_token())["user"] == "admin"
    # The session carries the login to paths outside the gate.
    assert client.session["_auth_user_id"]


@login_settings
def test_unknown_email_creates_no_user(client: Client, make_token: TokenFactory) -> None:
    assert whoami(client, make_token(email="stranger@example.com"))["user"] is None
    assert User.objects.count() == 0


@login_settings
def test_inactive_user_is_not_logged_in(client: Client, make_token: TokenFactory) -> None:
    User.objects.create_user("admin", "admin@example.com", is_active=False)
    assert whoami(client, make_token())["user"] is None


@login_settings
def test_login_does_not_change_permissions(client: Client, make_token: TokenFactory) -> None:
    user = User.objects.create_user("admin", "admin@example.com")
    whoami(client, make_token())
    user.refresh_from_db()
    assert not user.is_staff
    assert not user.is_superuser
    assert not user.user_permissions.exists()
    assert not user.has_usable_password()


@login_settings
def test_ambiguous_email_is_not_logged_in(client: Client, make_token: TokenFactory) -> None:
    User.objects.create_user("one", "admin@example.com")
    User.objects.create_user("two", "ADMIN@example.com")
    assert whoami(client, make_token())["user"] is None


@login_settings
def test_service_token_is_not_logged_in(client: Client, service_token: str) -> None:
    User.objects.create_user("client-id.access", "")
    data = whoami(client, service_token)
    assert data["service"] == "client-id.access"
    assert data["user"] is None


@override_settings(
    MIDDLEWARE=LOGIN_MIDDLEWARE,
    AUTHENTICATION_BACKENDS=BACKENDS,
    CLOUDFLARE_ACCESS={
        **BASE,
        "PROTECTED_PATHS": ["/internal/"],
        "SERVICE_TOKEN_USERS": {"client-id.access": "robot"},
    },
)
def test_mapped_service_token_is_logged_in(client: Client, service_token: str) -> None:
    User.objects.create_user("robot", "")
    assert whoami(client, service_token)["user"] == "robot"


@login_settings
def test_other_identity_replaces_access_session(client: Client, make_token: TokenFactory) -> None:
    User.objects.create_user("admin", "admin@example.com")
    User.objects.create_user("other", "other@example.com")
    assert whoami(client, make_token())["user"] == "admin"
    other = make_token(email="other@example.com", sub="other-sub")
    assert whoami(client, other)["user"] == "other"


@login_settings
def test_other_identity_without_user_logs_out(client: Client, make_token: TokenFactory) -> None:
    User.objects.create_user("admin", "admin@example.com")
    assert whoami(client, make_token())["user"] == "admin"
    stranger = make_token(email="stranger@example.com", sub="stranger-sub")
    assert whoami(client, stranger)["user"] is None


@login_settings
def test_password_session_is_left_alone(client: Client, make_token: TokenFactory) -> None:
    User.objects.create_user("pw", "pw@example.com", password="pw-password-123")
    User.objects.create_user("admin", "admin@example.com")
    client.login(username="pw", password="pw-password-123")
    assert whoami(client, make_token())["user"] == "pw"


def lookup_by_username(identity: AccessIdentity, request: object) -> User | None:
    return User.objects.filter(username=identity.email.split("@")[0].lower()).first()


@override_settings(
    MIDDLEWARE=LOGIN_MIDDLEWARE,
    AUTHENTICATION_BACKENDS=BACKENDS,
    CLOUDFLARE_ACCESS={
        **BASE,
        "PROTECTED_PATHS": ["/internal/"],
        "USER_LOOKUP": "tests.test_login.lookup_by_username",
    },
)
def test_custom_user_lookup(client: Client, make_token: TokenFactory) -> None:
    User.objects.create_user("admin", "unrelated@example.org")
    assert whoami(client, make_token())["user"] == "admin"


def test_backend_ignores_password_credentials() -> None:
    from django_cloudflare_access.backends import CloudflareAccessBackend

    backend = CloudflareAccessBackend()
    assert backend.authenticate(None, username="admin", password="x") is None
    assert backend.authenticate(None) is None

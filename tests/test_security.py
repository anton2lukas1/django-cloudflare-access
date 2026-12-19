"""Regression tests for the security review of 2026-12-19."""

from __future__ import annotations

import http.server
import queue
import threading
import time
from collections.abc import Iterator
from typing import Any, ClassVar

import jwt
import pytest
from django.contrib.auth.models import User
from django.test import Client, RequestFactory, override_settings
from django.utils import translation

from django_cloudflare_access import _http, notifications, seats, tokens
from django_cloudflare_access.reporting import AccessExceptionReporterFilter
from django_cloudflare_access.tokens import AccessDenied, AccessIdentity, verify_token
from django_cloudflare_access.users import _email_key

from .conftest import FakeJWKS, TokenFactory

BASE = {"TEAM_DOMAIN": "testteam.cloudflareaccess.com", "AUDIENCE": "a" * 64}
pytestmark = pytest.mark.django_db

I18N_MIDDLEWARE = [
    "django_cloudflare_access.middleware.CloudflareAccessMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.locale.LocaleMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
]

i18n_settings = override_settings(
    ROOT_URLCONF="tests.urls_i18n",
    MIDDLEWARE=I18N_MIDDLEWARE,
    LANGUAGE_CODE="en",
    LANGUAGES=[("en", "English"), ("de", "German")],
)


# 1. The admin under every language prefix and every admin site.


@i18n_settings
@pytest.mark.parametrize(
    "path", ["/secret-admin/login/", "/de/secret-admin/login/", "/ops/login/", "/ops/"]
)
@pytest.mark.parametrize("active", ["en", "de"])
def test_every_admin_path_is_protected(
    client: Client, jwks: FakeJWKS, path: str, active: str
) -> None:
    # The thread's active language is whatever the previous request left behind.
    translation.activate(active)
    try:
        assert client.get(path).status_code == 403
    finally:
        translation.deactivate()


@i18n_settings
def test_other_paths_stay_open(client: Client, jwks: FakeJWKS) -> None:
    assert client.get("/public/").status_code == 200


@i18n_settings
def test_admin_under_other_language_passes_with_token(
    client: Client, jwks: FakeJWKS, make_token: TokenFactory
) -> None:
    response = client.get("/de/secret-admin/login/", HTTP_CF_ACCESS_JWT_ASSERTION=make_token())
    assert response.status_code == 200


# 2. CSRF for people in the DRF class.


def test_drf_cookie_post_needs_csrf(jwks: FakeJWKS, make_token: TokenFactory) -> None:
    User.objects.create_user("admin", "admin@example.com")
    client = Client(enforce_csrf_checks=True)
    client.cookies["CF_Authorization"] = make_token()
    response = client.post("/api/whoami/", {"x": "1"})
    assert response.status_code == 403
    assert "CSRF Failed" in response.json()["detail"]


def test_drf_header_post_needs_csrf(jwks: FakeJWKS, make_token: TokenFactory) -> None:
    # Cloudflare turns the browser's cookie into the header, so the header
    # alone does not show that the request was meant.
    User.objects.create_user("admin", "admin@example.com")
    client = Client(enforce_csrf_checks=True)
    response = client.post("/api/whoami/", HTTP_CF_ACCESS_JWT_ASSERTION=make_token())
    assert response.status_code == 403


def test_drf_post_with_csrf_token_passes(jwks: FakeJWKS, make_token: TokenFactory) -> None:
    User.objects.create_user("admin", "admin@example.com")
    client = Client(enforce_csrf_checks=True)
    client.cookies["csrftoken"] = "x" * 32
    response = client.post(
        "/api/whoami/", HTTP_CF_ACCESS_JWT_ASSERTION=make_token(), HTTP_X_CSRFTOKEN="x" * 32
    )
    assert response.status_code == 200


def test_drf_get_needs_no_csrf(jwks: FakeJWKS, make_token: TokenFactory) -> None:
    User.objects.create_user("admin", "admin@example.com")
    client = Client(enforce_csrf_checks=True)
    client.cookies["CF_Authorization"] = make_token()
    assert client.get("/api/whoami/").status_code == 200


@override_settings(CLOUDFLARE_ACCESS={**BASE, "SERVICE_TOKEN_USERS": {"client-id.access": "robot"}})
def test_drf_service_token_post_needs_no_csrf(jwks: FakeJWKS, service_token: str) -> None:
    User.objects.create_user("robot", "")
    client = Client(enforce_csrf_checks=True)
    response = client.post("/api/whoami/", HTTP_CF_ACCESS_JWT_ASSERTION=service_token)
    assert response.status_code == 200


# 3. Outgoing requests never follow a redirect.


class _Server(http.server.BaseHTTPRequestHandler):
    hits: ClassVar[list[str]] = []
    location = ""

    def do_GET(self) -> None:
        type(self).hits.append(self.path)
        self.send_response(302)
        self.send_header("Location", type(self).location)
        self.end_headers()

    def log_message(self, *args: Any) -> None:
        pass


@pytest.fixture
def redirecting_server() -> Iterator[str]:
    server = http.server.HTTPServer(("127.0.0.1", 0), _Server)
    _Server.hits = []
    _Server.location = f"http://127.0.0.1:{server.server_port}/elsewhere"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}/start"
    server.shutdown()


def test_redirects_are_refused(redirecting_server: str) -> None:
    with pytest.raises(_http.RedirectRefused):
        _http._opener.open(redirecting_server, timeout=2)
    assert _Server.hits == ["/start"]


def test_only_https_is_allowed() -> None:
    with pytest.raises(ValueError, match="https"):
        _http.get_json("http://example.com/", {"Cookie": "x"}, 1)


# 4. Error reports hide the token header.


def test_error_reports_mask_the_token_header(rf: RequestFactory) -> None:
    request = rf.get("/", HTTP_CF_ACCESS_JWT_ASSERTION="secret.jwt.value")
    meta = AccessExceptionReporterFilter().get_safe_request_meta(request)
    assert meta["HTTP_CF_ACCESS_JWT_ASSERTION"] != "secret.jwt.value"


# 5. Login-mode sessions end with the Access token.

LOGIN_MIDDLEWARE = [
    "django_cloudflare_access.middleware.CloudflareAccessMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django_cloudflare_access.middleware.CloudflareAccessLoginMiddleware",
]
login_settings = override_settings(
    MIDDLEWARE=LOGIN_MIDDLEWARE,
    AUTHENTICATION_BACKENDS=["django_cloudflare_access.backends.CloudflareAccessBackend"],
    CLOUDFLARE_ACCESS={**BASE, "PROTECTED_PATHS": ["/internal/"]},
)


@login_settings
def test_login_session_ends_with_the_token(
    client: Client, jwks: FakeJWKS, make_token: TokenFactory
) -> None:
    User.objects.create_user("admin", "admin@example.com")
    first = int(time.time()) + 3600
    client.get("/internal/whoami/", HTTP_CF_ACCESS_JWT_ASSERTION=make_token(exp=first))
    assert int(client.session.get_expiry_date().timestamp()) == first
    # A newer token of the same user moves the end along.
    later = first + 600
    client.get("/internal/whoami/", HTTP_CF_ACCESS_JWT_ASSERTION=make_token(exp=later))
    assert int(client.session.get_expiry_date().timestamp()) == later
    assert client.session["_auth_user_id"]


# 6. Background work is bounded.


def test_background_queue_is_bounded(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    from .conftest import REAL_RUN_IN_BACKGROUND

    monkeypatch.setattr(notifications, "_queue", queue.Queue(1))
    monkeypatch.setattr(notifications, "_workers", [threading.current_thread()])  # none run
    REAL_RUN_IN_BACKGROUND(print)
    REAL_RUN_IN_BACKGROUND(print)
    assert notifications._queue.qsize() == 1
    assert "one was dropped" in caplog.text


def test_seat_count_is_reused(monkeypatch: pytest.MonkeyPatch) -> None:
    from django_cloudflare_access.conf import get_config

    calls: list[str] = []

    def api(url: str, token: str, timeout: float) -> Any:
        calls.append(url)
        return {"success": True, "result": [], "result_info": {"total_pages": 1}}

    monkeypatch.setattr(seats, "_get", api)
    with override_settings(CLOUDFLARE_ACCESS={**BASE, "ACCOUNT_ID": "acc", "API_TOKEN": "t"}):
        seats.fetch_seat_usage(get_config())
        seats.fetch_seat_usage(get_config())
    assert len(calls) == 1


# 8. Email matching ignores ASCII case only.


def test_email_key_ignores_only_ascii_case() -> None:
    assert _email_key("Admin@Example.COM") == _email_key("admin@example.com")
    assert _email_key("adm\u0131n@example.com") != _email_key("admin@example.com")
    assert _email_key("\u00c9mile@example.com") != _email_key("\u00e9mile@example.com")


# 9. Service tokens have no sub.


def test_token_with_sub_is_a_person() -> None:
    claims = {"common_name": "client-id.access", "sub": "7335d417"}
    assert not AccessIdentity(claims=claims).is_service_token
    assert AccessIdentity(claims={**claims, "sub": ""}).is_service_token


# 10. The denial log cannot be forged with a new line.


def test_denial_log_escapes_the_path(
    client: Client, jwks: FakeJWKS, caplog: pytest.LogCaptureFixture
) -> None:
    client.get("/secret-admin/%0Afake")
    lines = [r.getMessage() for r in caplog.records if r.name == "django_cloudflare_access"]
    assert lines == ["Cloudflare Access denied GET '/secret-admin/\\nfake': missing_token"]


# 12. The key set: one fetch at a time, and the last good keys during an outage.


class _Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def monotonic(self) -> float:
        return self.now


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> _Clock:
    fake = _Clock()
    monkeypatch.setattr(tokens.time, "monotonic", fake.monotonic)
    return fake


@override_settings(CLOUDFLARE_ACCESS={**BASE, "JWKS_CACHE_SECONDS": 100})
def test_last_good_keys_bridge_an_outage(
    jwks: FakeJWKS, make_token: TokenFactory, clock: _Clock
) -> None:
    verify_token(make_token())
    assert jwks.calls == 1
    jwks.error = jwt.PyJWKClientConnectionError("down")
    clock.now += 150  # expired, within the grace period
    verify_token(make_token())
    assert jwks.calls == 2
    clock.now += 10  # retries wait for JWKS_MIN_REFRESH_SECONDS (30)
    verify_token(make_token())
    assert jwks.calls == 2
    clock.now += 60  # past the grace period: fail closed
    with pytest.raises(AccessDenied) as exc:
        verify_token(make_token())
    assert exc.value.reason == AccessDenied.JWKS_UNAVAILABLE
    jwks.error = None
    clock.now += 30
    verify_token(make_token())
    assert jwks.calls == 4


def test_concurrent_requests_fetch_once(jwks: FakeJWKS, make_token: TokenFactory) -> None:
    token = make_token()
    errors: list[BaseException] = []

    def check() -> None:
        try:
            verify_token(token)
        except BaseException as exc:  # pragma: no cover - reported below
            errors.append(exc)

    threads = [threading.Thread(target=check) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == []
    assert jwks.calls == 1

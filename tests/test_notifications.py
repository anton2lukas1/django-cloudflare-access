from __future__ import annotations

import logging
import time
from typing import Any

import pytest
from django.core import mail
from django.core.mail.backends.base import BaseEmailBackend
from django.test import Client, override_settings

from django_cloudflare_access import identity, seats

from .conftest import TokenFactory

BASE = {
    "TEAM_DOMAIN": "testteam.cloudflareaccess.com",
    "AUDIENCE": "a" * 64,
    "NOTIFY_EMAILS": ["owner@example.com"],
}
SEATS = {**BASE, "ACCOUNT_ID": "acc123", "API_TOKEN": "cf-api-token-value"}

pytestmark = [
    pytest.mark.django_db,
    pytest.mark.usefixtures("jwks", "inline_notifications", "cloudflare_identity"),
]

SUB = "7335d417-61da-459d-899c-0a01c76a2f94"
LOGIN = 1_766_000_000


class FakeIdentity:
    """Stands in for https://<team>.cloudflareaccess.com/cdn-cgi/access/get-identity."""

    def __init__(self) -> None:
        self.login = LOGIN
        self.user = SUB
        self.error: Exception | None = None
        self.calls: list[tuple[str, str]] = []

    def __call__(self, url: str, token: str, timeout: float) -> Any:
        self.calls.append((url, token))
        if self.error is not None:
            raise self.error
        return {"email": "Admin@Example.com", "user_uuid": self.user, "iat": self.login}


@pytest.fixture
def cloudflare_identity(monkeypatch: pytest.MonkeyPatch) -> FakeIdentity:
    fake = FakeIdentity()
    monkeypatch.setattr(identity, "_get", fake)
    return fake


class FailingBackend(BaseEmailBackend):
    def send_messages(self, email_messages: Any) -> int:
        raise ConnectionRefusedError("SMTP down")


def hit(client: Client, token: str, path: str = "/secret-admin/login/") -> int:
    return client.get(
        path, HTTP_CF_ACCESS_JWT_ASSERTION=token, HTTP_CF_CONNECTING_IP="203.0.113.7"
    ).status_code


@override_settings(CLOUDFLARE_ACCESS=BASE)
def test_first_request_of_a_session_sends_one_mail(
    client: Client, make_token: TokenFactory
) -> None:
    token = make_token()
    for _ in range(3):
        assert hit(client, token) == 200
    assert len(mail.outbox) == 1
    message = mail.outbox[0]
    assert message.to == ["owner@example.com"]
    assert message.subject == "[test] Cloudflare Access login: Admin@Example.com on testserver"
    assert "Email:        Admin@Example.com" in message.body
    assert "Country:      CH" in message.body
    assert "IP:           203.0.113.7" in message.body
    assert "Path:         /secret-admin/login/" in message.body
    assert "Logged in:    2025-12-17 19:33:20 UTC" in message.body
    assert "Seats" not in message.body


@override_settings(CLOUDFLARE_ACCESS=BASE)
def test_reissued_and_other_application_tokens_of_one_login_send_one_mail(
    client: Client, make_token: TokenFactory, cloudflare_identity: FakeIdentity
) -> None:
    now = int(time.time())
    first, second = make_token(iat=now - 10), make_token(iat=now)
    hit(client, first)
    hit(client, second)
    hit(client, second)
    assert len(mail.outbox) == 1
    assert cloudflare_identity.calls == [
        ("https://testteam.cloudflareaccess.com/cdn-cgi/access/get-identity", first),
        ("https://testteam.cloudflareaccess.com/cdn-cgi/access/get-identity", second),
    ]


@override_settings(CLOUDFLARE_ACCESS=BASE)
def test_a_new_login_sends_a_new_mail(
    client: Client, make_token: TokenFactory, cloudflare_identity: FakeIdentity
) -> None:
    now = int(time.time())
    hit(client, make_token(iat=now - 10))
    cloudflare_identity.login = LOGIN + 86400
    hit(client, make_token(iat=now))
    assert len(mail.outbox) == 2


@override_settings(CLOUDFLARE_ACCESS=BASE)
def test_without_login_time_each_token_counts_as_a_login(
    client: Client,
    make_token: TokenFactory,
    cloudflare_identity: FakeIdentity,
    caplog: pytest.LogCaptureFixture,
) -> None:
    cloudflare_identity.error = TimeoutError("timed out")
    now = int(time.time())
    token = make_token(iat=now - 10)
    assert hit(client, token) == 200
    hit(client, make_token(iat=now))
    assert len(mail.outbox) == 2
    assert "(login time unavailable)" in mail.outbox[0].body
    assert "login time unavailable (TimeoutError)" in caplog.text
    assert token not in caplog.text


@override_settings(CLOUDFLARE_ACCESS=BASE)
def test_identity_of_another_user_is_not_trusted(
    client: Client, make_token: TokenFactory, cloudflare_identity: FakeIdentity
) -> None:
    cloudflare_identity.user = "someone-else"
    hit(client, make_token())
    assert "(login time unavailable)" in mail.outbox[0].body


@override_settings(CLOUDFLARE_ACCESS=BASE)
def test_cache_holds_no_token_email_or_user_id(client: Client, make_token: TokenFactory) -> None:
    from django.core.cache import cache

    token = make_token()
    hit(client, token)
    stored = repr(cache._cache)  # type: ignore[attr-defined]
    for secret in (token, SUB, "Admin@Example.com", "admin@example.com", str(LOGIN)):
        assert secret not in stored


@override_settings(CLOUDFLARE_ACCESS=BASE)
def test_unprotected_and_denied_requests_send_nothing(
    client: Client, make_token: TokenFactory
) -> None:
    hit(client, make_token(), path="/public/")
    assert hit(client, make_token(aud=["b" * 64])) == 403
    assert mail.outbox == []


@override_settings(CLOUDFLARE_ACCESS=BASE)
def test_service_tokens_are_not_notified(client: Client, service_token: str) -> None:
    hit(client, service_token)
    assert mail.outbox == []


@override_settings(CLOUDFLARE_ACCESS={**BASE, "NOTIFY_SERVICE_TOKENS": True})
def test_service_tokens_can_be_notified(
    client: Client, service_token: str, cloudflare_identity: FakeIdentity
) -> None:
    hit(client, service_token)
    body = mail.outbox[0].body
    assert "Service token: client-id.access" in body
    assert "Token issued:" in body
    assert "login time unavailable" not in body
    assert cloudflare_identity.calls == []


@override_settings(
    CLOUDFLARE_ACCESS=BASE,
    MAILERS={"default": {"BACKEND": "tests.test_notifications.FailingBackend"}},
)
def test_mail_failure_is_logged_and_request_succeeds(
    client: Client, make_token: TokenFactory, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING, logger="django_cloudflare_access")
    token = make_token()
    assert hit(client, token) == 200
    assert "could not send the login notification" in caplog.text
    assert token not in caplog.text


@override_settings(CLOUDFLARE_ACCESS={**BASE, "NOTIFY_CACHE": "missing"})
def test_cache_failure_is_logged_and_request_succeeds(
    client: Client, make_token: TokenFactory, caplog: pytest.LogCaptureFixture
) -> None:
    assert hit(client, make_token()) == 200
    assert "could not check for a new session" in caplog.text
    assert mail.outbox == []


def test_background_thread_runs_the_work() -> None:
    import threading

    from .conftest import REAL_RUN_IN_BACKGROUND

    done = threading.Event()
    REAL_RUN_IN_BACKGROUND(done.set)
    assert done.wait(2)


def fake_api(pages: list[list[dict[str, Any]]]) -> Any:
    calls: list[str] = []

    def _get(url: str, token: str, timeout: float) -> Any:
        calls.append(url)
        page = int(url.split("page=")[1].split("&")[0])
        return {
            "success": True,
            "result": pages[page - 1],
            "result_info": {"page": page, "total_pages": len(pages)},
        }

    _get.calls = calls  # type: ignore[attr-defined]
    return _get


@override_settings(CLOUDFLARE_ACCESS=SEATS)
def test_seat_info_counts_across_pages(
    client: Client, make_token: TokenFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    api = fake_api(
        [
            [{"access_seat": True}, {"gateway_seat": True}, {"access_seat": False}],
            [{"access_seat": True, "gateway_seat": True}, {}],
        ]
    )
    monkeypatch.setattr(seats, "_get", api)
    hit(client, make_token())
    assert "Seats:        3 of 50 used" in mail.outbox[0].body
    assert "(seats" not in mail.outbox[0].subject
    assert len(api.calls) == 2
    assert api.calls[0].startswith(
        "https://api.cloudflare.com/client/v4/accounts/acc123/access/users?"
    )


@override_settings(CLOUDFLARE_ACCESS={**SEATS, "SEAT_LIMIT": 4, "SEAT_WARNING_THRESHOLD": 0.75})
def test_seat_warning(
    client: Client, make_token: TokenFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(seats, "_get", fake_api([[{"access_seat": True}] * 3]))
    hit(client, make_token())
    assert mail.outbox[0].subject.endswith("(seats 3/4)")
    assert "3 of 4 used - WARNING: 1 left" in mail.outbox[0].body


@override_settings(CLOUDFLARE_ACCESS={**SEATS, "SEAT_LIMIT": 2})
def test_seat_limit_reached(
    client: Client, make_token: TokenFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(seats, "_get", fake_api([[{"access_seat": True}] * 2]))
    hit(client, make_token())
    assert "LIMIT REACHED" in mail.outbox[0].body


@override_settings(CLOUDFLARE_ACCESS=SEATS)
def test_seat_api_failure_says_unavailable(
    client: Client,
    make_token: TokenFactory,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    def broken(url: str, token: str, timeout: float) -> Any:
        raise TimeoutError(f"timed out with {token}")

    monkeypatch.setattr(seats, "_get", broken)
    assert hit(client, make_token()) == 200
    assert "Seats:        seats unavailable" in mail.outbox[0].body
    assert "cf-api-token-value" not in caplog.text


SEATS_ONLY = {**SEATS, "NOTIFY_LOGINS": False, "SEAT_LIMIT": 4, "SEAT_WARNING_THRESHOLD": 0.75}


@override_settings(CLOUDFLARE_ACCESS=SEATS_ONLY)
def test_seats_only_is_quiet_below_the_threshold(
    client: Client, make_token: TokenFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    api = fake_api([[{"access_seat": True}] * 2])
    monkeypatch.setattr(seats, "_get", api)
    assert hit(client, make_token()) == 200
    assert len(api.calls) == 1
    assert mail.outbox == []


@override_settings(CLOUDFLARE_ACCESS=SEATS_ONLY)
def test_seats_only_sends_the_login_mail_from_the_threshold(
    client: Client, make_token: TokenFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(seats, "_get", fake_api([[{"access_seat": True}] * 3]))
    token = make_token()
    hit(client, token)
    hit(client, token)
    assert len(mail.outbox) == 1
    message = mail.outbox[0]
    assert message.subject == (
        "[test] Cloudflare Access login: Admin@Example.com on testserver (seats 3/4)"
    )
    assert "Email:        Admin@Example.com" in message.body
    assert "3 of 4 used - WARNING: 1 left" in message.body


@override_settings(CLOUDFLARE_ACCESS=SEATS_ONLY)
def test_seats_only_logs_an_unavailable_count_without_mail(
    client: Client,
    make_token: TokenFactory,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    def broken(url: str, token: str, timeout: float) -> Any:
        raise TimeoutError("timed out")

    monkeypatch.setattr(seats, "_get", broken)
    assert hit(client, make_token()) == 200
    assert mail.outbox == []
    assert "seat count unavailable" in caplog.text


@override_settings(CLOUDFLARE_ACCESS={**BASE, "NOTIFY_LOGINS": False})
def test_logins_off_without_seats_does_nothing(
    client: Client, make_token: TokenFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    from django_cloudflare_access import notifications

    def fail(*args: Any) -> None:
        raise AssertionError("nothing should be scheduled")

    monkeypatch.setattr(notifications, "run_in_background", fail)
    assert hit(client, make_token()) == 200
    assert mail.outbox == []


@override_settings(CLOUDFLARE_ACCESS=SEATS)
def test_seat_api_unsuccessful_answer(
    client: Client, make_token: TokenFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(seats, "_get", lambda *a: {"success": False, "errors": [{"code": 10000}]})
    hit(client, make_token())
    assert "seats unavailable" in mail.outbox[0].body


@pytest.mark.parametrize(
    "answer",
    [[], {"user_uuid": SUB}, {"user_uuid": SUB, "iat": "1766000000"}, {"iat": True}],
)
def test_unusable_identity_answers_raise(answer: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    from django_cloudflare_access.conf import get_config

    monkeypatch.setattr(identity, "_get", lambda *args: answer)
    with override_settings(CLOUDFLARE_ACCESS=BASE), pytest.raises(identity.IdentityError):
        identity.fetch_login_time(get_config(), "token", SUB)

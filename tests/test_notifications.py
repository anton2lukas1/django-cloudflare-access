from __future__ import annotations

import logging
import time
from typing import Any

import pytest
from django.core import mail
from django.core.mail.backends.base import BaseEmailBackend
from django.test import Client, override_settings

from django_cloudflare_access import seats

from .conftest import TokenFactory

BASE = {
    "TEAM_DOMAIN": "testteam.cloudflareaccess.com",
    "AUDIENCE": "a" * 64,
    "NOTIFY_EMAILS": ["owner@example.com"],
}
SEATS = {**BASE, "ACCOUNT_ID": "acc123", "API_TOKEN": "cf-api-token-value"}

pytestmark = [pytest.mark.django_db, pytest.mark.usefixtures("jwks", "inline_notifications")]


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
    assert "UTC" in message.body
    assert "Seats" not in message.body


@override_settings(CLOUDFLARE_ACCESS=BASE)
def test_new_token_of_same_user_is_a_new_session(client: Client, make_token: TokenFactory) -> None:
    now = int(time.time())
    hit(client, make_token(iat=now - 10))
    hit(client, make_token(iat=now))
    assert len(mail.outbox) == 2


@override_settings(CLOUDFLARE_ACCESS={**BASE, "NOTIFY_DEDUPE": "identity_nonce"})
def test_identity_nonce_dedupe(client: Client, make_token: TokenFactory) -> None:
    now = int(time.time())
    hit(client, make_token(iat=now - 10, identity_nonce="n1"))
    hit(client, make_token(iat=now, identity_nonce="n1"))
    hit(client, make_token(iat=now, identity_nonce="n2"))
    assert len(mail.outbox) == 2


@override_settings(CLOUDFLARE_ACCESS={**BASE, "NOTIFY_DEDUPE": "identity_nonce"})
def test_identity_nonce_falls_back_to_iat(client: Client, make_token: TokenFactory) -> None:
    now = int(time.time())
    hit(client, make_token(iat=now - 10, drop=("identity_nonce",)))
    hit(client, make_token(iat=now, drop=("identity_nonce",)))
    assert len(mail.outbox) == 2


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
def test_service_tokens_can_be_notified(client: Client, service_token: str) -> None:
    hit(client, service_token)
    assert "Service token: client-id.access" in mail.outbox[0].body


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

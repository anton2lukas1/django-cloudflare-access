from __future__ import annotations

from typing import Any

import pytest
from django.core.checks import run_checks
from django.test import override_settings

from django_cloudflare_access.checks import check_error_reports, check_middleware, check_settings

BASE = {"TEAM_DOMAIN": "testteam.cloudflareaccess.com", "AUDIENCE": "a" * 64}
GATE = "django_cloudflare_access.middleware.CloudflareAccessMiddleware"
LOGIN = "django_cloudflare_access.middleware.CloudflareAccessLoginMiddleware"
AUTH = "django.contrib.auth.middleware.AuthenticationMiddleware"
SESSION = "django.contrib.sessions.middleware.SessionMiddleware"
BACKEND = "django_cloudflare_access.backends.CloudflareAccessBackend"


def ids(**overrides: Any) -> list[str]:
    with override_settings(**overrides):
        return sorted(m.id for m in check_settings() + check_middleware())


def access(**values: Any) -> dict[str, Any]:
    return {"CLOUDFLARE_ACCESS": {**BASE, **values}}


def test_valid_configuration_is_clean() -> None:
    assert ids(**access()) == []


def test_checks_are_registered() -> None:
    messages = run_checks(tags=["cloudflare_access"])
    assert [m for m in messages if m.is_serious()] == []


def test_missing_settings() -> None:
    assert ids(CLOUDFLARE_ACCESS=None) == ["cloudflare_access.E001"]


def test_settings_not_a_dict() -> None:
    assert ids(CLOUDFLARE_ACCESS=["x"]) == ["cloudflare_access.E001"]


def test_missing_team_and_audience() -> None:
    assert ids(CLOUDFLARE_ACCESS={}) == ["cloudflare_access.E002", "cloudflare_access.E003"]


@pytest.mark.parametrize(
    "team",
    ["http://testteam.cloudflareaccess.com", "testteam.cloudflareaccess.com/path", "bad host", 42],
)
def test_malformed_team_domain(team: Any) -> None:
    assert ids(**access(TEAM_DOMAIN=team)) == ["cloudflare_access.E002"]


def test_team_domain_outside_cloudflareaccess_warns() -> None:
    assert ids(**access(TEAM_DOMAIN="auth.example.com")) == ["cloudflare_access.W003"]


@pytest.mark.parametrize("audience", ["", [], [""], 5, ["a" * 64, 5]])
def test_malformed_audience(audience: Any) -> None:
    assert ids(**access(AUDIENCE=audience)) == ["cloudflare_access.E003"]


def test_audience_shape_warning() -> None:
    assert ids(**access(AUDIENCE="not-an-aud")) == ["cloudflare_access.W004"]


def test_audience_list() -> None:
    assert ids(**access(AUDIENCE=["a" * 64, "b" * 64])) == []


@pytest.mark.parametrize("paths", ["/admin/", ["admin/"], [1]])
def test_malformed_protected_paths(paths: Any) -> None:
    assert ids(**access(PROTECTED_PATHS=paths)) == ["cloudflare_access.E004"]


def test_empty_protected_paths_warns() -> None:
    assert ids(**access(PROTECTED_PATHS=[])) == ["cloudflare_access.W005"]


@override_settings(ROOT_URLCONF="tests.urls_without_admin")
def test_default_paths_need_the_admin() -> None:
    assert ids(**access()) == ["cloudflare_access.E004"]
    assert ids(**access(PROTECTED_PATHS=["/internal/"])) == []


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("LEEWAY", -1),
        ("LEEWAY", 3600),
        ("LEEWAY", "30"),
        ("JWKS_CACHE_SECONDS", 0),
        ("JWKS_TIMEOUT", 0),
        ("SEAT_LIMIT", 0),
        ("SEAT_WARNING_THRESHOLD", 1.5),
    ],
)
def test_numbers(key: str, value: Any) -> None:
    assert ids(**access(**{key: value})) == ["cloudflare_access.E006"]


def test_unimportable_callables() -> None:
    assert ids(**access(FORBIDDEN_VIEW="nope.nothing", USER_LOOKUP=3)) == [
        "cloudflare_access.E007",
        "cloudflare_access.E007",
    ]


def test_service_token_users_shape() -> None:
    assert ids(**access(SERVICE_TOKEN_USERS={"id": 1})) == ["cloudflare_access.E008"]


def test_logout_through_access_shape() -> None:
    assert ids(**access(LOGOUT_THROUGH_ACCESS="yes")) == ["cloudflare_access.E013"]
    assert ids(**access(LOGOUT_THROUGH_ACCESS=True)) == []


def test_notification_settings() -> None:
    assert ids(**access(NOTIFY_EMAILS=[1])) == ["cloudflare_access.E009", "cloudflare_access.I001"]
    assert ids(**access(NOTIFY_EMAILS=["a@b.c"], NOTIFY_CACHE="nope")) == ["cloudflare_access.E009"]
    assert ids(**access(NOTIFY_EMAILS=["a@b.c"])) == ["cloudflare_access.I001"]
    assert ids(**access(NOTIFY_EMAILS=["a@b.c"], NOTIFY_MAILER="alerts")) == [
        "cloudflare_access.E009",
        "cloudflare_access.I001",
    ]


def test_notify_mailer_without_mailers_setting() -> None:
    from django.conf import settings

    with override_settings(**access(NOTIFY_EMAILS=["a@b.c"], NOTIFY_MAILER="alerts")):
        del settings.MAILERS
        assert "cloudflare_access.E009" in [m.id for m in check_settings()]


def test_seat_settings() -> None:
    assert ids(**access(ACCOUNT_ID="acc")) == ["cloudflare_access.E010"]
    assert ids(**access(ACCOUNT_ID="acc", API_TOKEN="t")) == ["cloudflare_access.W006"]


def test_notify_logins_setting() -> None:
    mail_only = {"NOTIFY_EMAILS": ["a@b.c"], "NOTIFY_CACHE": "shared"}
    caches = {
        "default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"},
        "shared": {"BACKEND": "django.core.cache.backends.redis.RedisCache"},
    }
    assert ids(**access(**mail_only, NOTIFY_LOGINS="no"), CACHES=caches) == [
        "cloudflare_access.E009"
    ]
    assert ids(**access(**mail_only, NOTIFY_LOGINS=False), CACHES=caches) == [
        "cloudflare_access.W008"
    ]
    seats_only = {**mail_only, "NOTIFY_LOGINS": False, "ACCOUNT_ID": "acc", "API_TOKEN": "t"}
    assert ids(**access(**seats_only), CACHES=caches) == []


def test_unknown_keys_warn() -> None:
    assert ids(**access(AUDIENCES="x")) == ["cloudflare_access.W001"]


def test_disabled_in_production_warns() -> None:
    assert ids(CLOUDFLARE_ACCESS={"ENABLED": False}, DEBUG=False) == ["cloudflare_access.W002"]
    assert ids(CLOUDFLARE_ACCESS={"ENABLED": False}, DEBUG=True) == []


def test_gate_missing_warns() -> None:
    assert ids(**access(), MIDDLEWARE=[SESSION, AUTH]) == ["cloudflare_access.W007"]


def test_login_middleware_order_and_backend() -> None:
    ok = {"MIDDLEWARE": [GATE, SESSION, AUTH, LOGIN], "AUTHENTICATION_BACKENDS": [BACKEND]}
    assert ids(**access(), **ok) == []
    assert ids(
        **access(), MIDDLEWARE=[GATE, SESSION, LOGIN, AUTH], AUTHENTICATION_BACKENDS=[BACKEND]
    ) == ["cloudflare_access.E011"]
    assert ids(
        **access(), MIDDLEWARE=[SESSION, AUTH, LOGIN, GATE], AUTHENTICATION_BACKENDS=[BACKEND]
    ) == ["cloudflare_access.E011"]
    assert ids(**access(), MIDDLEWARE=ok["MIDDLEWARE"]) == ["cloudflare_access.E012"]


def test_dummy_notify_cache_warns() -> None:
    caches = {"default": {"BACKEND": "django.core.cache.backends.dummy.DummyCache"}}
    assert ids(**access(NOTIFY_EMAILS=["a@b.c"]), CACHES=caches) == ["cloudflare_access.W009"]


def test_error_report_filter_check() -> None:
    with override_settings(**access()):
        assert [m.id for m in check_error_reports()] == ["cloudflare_access.W010"]
    with override_settings(
        **access(),
        DEFAULT_EXCEPTION_REPORTER_FILTER=(
            "django_cloudflare_access.reporting.AccessExceptionReporterFilter"
        ),
    ):
        assert check_error_reports() == []
    assert "cloudflare_access.W010" not in [m.id for m in run_checks(tags=["cloudflare_access"])]
    assert "cloudflare_access.W010" in [
        m.id for m in run_checks(tags=["cloudflare_access"], include_deployment_checks=True)
    ]

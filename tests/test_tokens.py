from __future__ import annotations

import logging
import time

import jwt
import pytest
from django.test import RequestFactory, override_settings

from django_cloudflare_access.conf import get_config
from django_cloudflare_access.tokens import (
    AccessDenied,
    get_token,
    verify_request,
    verify_token,
)

from .conftest import ISSUER, FakeJWKS, KeyPair, TokenFactory


def reason(token: str) -> str:
    with pytest.raises(AccessDenied) as excinfo:
        verify_token(token)
    return excinfo.value.reason


def test_valid_token(jwks: FakeJWKS, make_token: TokenFactory) -> None:
    identity = verify_token(make_token())
    assert identity.email == "Admin@Example.com"
    assert identity.sub == "7335d417-61da-459d-899c-0a01c76a2f94"
    assert identity.country == "CH"
    assert identity.identity_nonce == "nonce-1"
    assert not identity.is_service_token
    assert identity.issued_at is not None
    assert jwks.urls == [f"{ISSUER}/cdn-cgi/access/certs"]


def test_jwks_is_cached_across_requests(jwks: FakeJWKS, make_token: TokenFactory) -> None:
    for _ in range(5):
        verify_token(make_token())
    assert jwks.calls == 1


def test_wrong_audience(jwks: FakeJWKS, make_token: TokenFactory) -> None:
    assert reason(make_token(aud=["b" * 64])) == AccessDenied.INVALID_AUDIENCE


@override_settings(
    CLOUDFLARE_ACCESS={
        "TEAM_DOMAIN": "testteam.cloudflareaccess.com",
        "AUDIENCE": ["c" * 64, "a" * 64],
    }
)
def test_any_configured_audience_is_accepted(jwks: FakeJWKS, make_token: TokenFactory) -> None:
    assert verify_token(make_token()).email


def test_wrong_issuer(jwks: FakeJWKS, make_token: TokenFactory) -> None:
    token = make_token(iss="https://otherteam.cloudflareaccess.com")
    assert reason(token) == AccessDenied.INVALID_ISSUER


def test_expired(jwks: FakeJWKS, make_token: TokenFactory) -> None:
    past = int(time.time()) - 7200
    assert reason(make_token(iat=past, nbf=past, exp=past + 60)) == AccessDenied.EXPIRED


def test_expiry_within_leeway_is_accepted(jwks: FakeJWKS, make_token: TokenFactory) -> None:
    now = int(time.time())
    assert verify_token(make_token(iat=now - 100, nbf=now - 100, exp=now - 10)).email


def test_not_yet_valid(jwks: FakeJWKS, make_token: TokenFactory) -> None:
    future = int(time.time()) + 600
    assert reason(make_token(nbf=future)) == AccessDenied.NOT_YET_VALID


def test_missing_exp_is_rejected(jwks: FakeJWKS, make_token: TokenFactory) -> None:
    assert reason(make_token(drop=("exp",))) == AccessDenied.INVALID_CLAIMS


def test_foreign_key_with_known_kid(
    jwks: FakeJWKS, make_token: TokenFactory, other_key: KeyPair
) -> None:
    # Same kid as the published key, signed by a key Cloudflare never published.
    assert reason(make_token(key=other_key)) == AccessDenied.INVALID_SIGNATURE


def test_unknown_kid_refetches_once_then_denies(
    jwks: FakeJWKS, make_token: TokenFactory, rotated_key: KeyPair
) -> None:
    verify_token(make_token())
    assert jwks.calls == 1
    assert reason(make_token(key=rotated_key)) == AccessDenied.UNKNOWN_KEY
    assert jwks.calls == 2
    # Within the cooldown, further unknown kids do not hit Cloudflare again.
    assert reason(make_token(key=rotated_key)) == AccessDenied.UNKNOWN_KEY
    assert jwks.calls == 2


def test_key_rotation_is_picked_up(
    jwks: FakeJWKS, make_token: TokenFactory, signing_key: KeyPair, rotated_key: KeyPair
) -> None:
    verify_token(make_token())
    jwks.keys = [signing_key, rotated_key]
    assert verify_token(make_token(key=rotated_key)).email
    assert jwks.calls == 2


def test_jwks_unreachable_fails_closed(jwks: FakeJWKS, make_token: TokenFactory) -> None:
    jwks.error = jwt.PyJWKClientConnectionError("boom")
    assert reason(make_token()) == AccessDenied.JWKS_UNAVAILABLE


@pytest.mark.parametrize("algorithm", ["HS256", "none"])
def test_other_algorithms_are_rejected(
    jwks: FakeJWKS, make_token: TokenFactory, algorithm: str
) -> None:
    payload = jwt.decode(make_token(), options={"verify_signature": False})
    key = None if algorithm == "none" else "secret-secret-secret-secret-secret!"
    token = jwt.encode(payload, key, algorithm=algorithm, headers={"kid": "kid-current"})
    assert reason(token) == AccessDenied.MALFORMED_TOKEN
    assert jwks.calls == 0


def test_missing_kid(jwks: FakeJWKS, signing_key: KeyPair) -> None:
    token = jwt.encode({"email": "a@b.c"}, signing_key.private, algorithm="RS256")
    assert reason(token) == AccessDenied.MALFORMED_TOKEN


def test_garbage_token(jwks: FakeJWKS) -> None:
    assert reason("not-a-jwt") == AccessDenied.MALFORMED_TOKEN


def test_org_token_is_rejected(jwks: FakeJWKS, make_token: TokenFactory) -> None:
    assert reason(make_token(type="org")) == AccessDenied.INVALID_CLAIMS


def test_token_without_identity_is_rejected(jwks: FakeJWKS, make_token: TokenFactory) -> None:
    assert reason(make_token(drop=("email",))) == AccessDenied.INVALID_CLAIMS


def test_service_token_identity(jwks: FakeJWKS, service_token: str) -> None:
    identity = verify_token(service_token)
    assert identity.is_service_token
    assert identity.common_name == "client-id.access"
    assert identity.email is None
    assert str(identity) == "service token client-id.access"


def test_header_is_preferred_over_cookie(rf: RequestFactory) -> None:
    request = rf.get("/", HTTP_CF_ACCESS_JWT_ASSERTION="from-header")
    request.COOKIES["CF_Authorization"] = "from-cookie"
    assert get_token(request) == "from-header"


def test_cookie_fallback(rf: RequestFactory) -> None:
    request = rf.get("/")
    request.COOKIES["CF_Authorization"] = "from-cookie"
    assert get_token(request) == "from-cookie"


def test_header_missing(rf: RequestFactory) -> None:
    with pytest.raises(AccessDenied) as excinfo:
        verify_request(rf.get("/"))
    assert excinfo.value.reason == AccessDenied.MISSING_TOKEN


def test_tokens_and_claims_are_never_logged(
    jwks: FakeJWKS, make_token: TokenFactory, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    bad = make_token(aud=["b" * 64])
    with pytest.raises(AccessDenied):
        verify_token(bad)
    jwks.error = jwt.PyJWKClientConnectionError("boom")
    from django_cloudflare_access import tokens

    tokens.clear_key_sets()
    with pytest.raises(AccessDenied):
        verify_token(make_token())
    for record in caplog.records:
        text = record.getMessage()
        assert bad not in text
        assert "Admin@Example.com" not in text


@override_settings(
    CLOUDFLARE_ACCESS={
        "TEAM_DOMAIN": "https://testteam.cloudflareaccess.com/",
        "AUDIENCE": "a" * 64,
    }
)
def test_team_domain_accepts_url_form(jwks: FakeJWKS, make_token: TokenFactory) -> None:
    assert get_config().team_domain == ISSUER
    assert verify_token(make_token()).email

from __future__ import annotations

import json
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from django.conf import settings

from django_cloudflare_access import notifications, tokens
from django_cloudflare_access.conf import get_config
from django_cloudflare_access.paths import clear_admin_paths
from django_cloudflare_access.seats import clear_recent

ISSUER = f"https://{settings.TEAM_DOMAIN}"
REAL_RUN_IN_BACKGROUND = notifications.run_in_background


@dataclass
class KeyPair:
    kid: str
    private: rsa.RSAPrivateKey

    def jwk(self) -> dict[str, Any]:
        data = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.private.public_key()))
        data.update({"kid": self.kid, "alg": "RS256", "use": "sig"})
        return data


def _new_key(kid: str) -> KeyPair:
    return KeyPair(kid, rsa.generate_private_key(public_exponent=65537, key_size=2048))


@pytest.fixture(scope="session")
def signing_key() -> KeyPair:
    return _new_key("kid-current")


@pytest.fixture(scope="session")
def other_key() -> KeyPair:
    """A key Cloudflare never published."""
    return _new_key("kid-current")


@pytest.fixture(scope="session")
def rotated_key() -> KeyPair:
    return _new_key("kid-rotated")


@dataclass
class FakeJWKS:
    """Stands in for https://<team>.cloudflareaccess.com/cdn-cgi/access/certs."""

    keys: list[KeyPair]
    calls: int = 0
    error: Exception | None = None
    urls: list[str] = field(default_factory=list)

    def payload(self) -> dict[str, Any]:
        # Cloudflare also returns public_cert(s); PyJWT ignores them.
        return {"keys": [k.jwk() for k in self.keys], "public_cert": {}, "public_certs": []}


@pytest.fixture
def jwks(monkeypatch: pytest.MonkeyPatch, signing_key: KeyPair) -> Iterator[FakeJWKS]:
    fake = FakeJWKS(keys=[signing_key])

    def fetch_data(self: jwt.PyJWKClient) -> Any:
        fake.calls += 1
        fake.urls.append(self.uri)
        if fake.error is not None:
            raise fake.error
        data = fake.payload()
        if self.jwk_set_cache is not None:
            self.jwk_set_cache.put(data)
        return data

    monkeypatch.setattr(jwt.PyJWKClient, "fetch_data", fetch_data)
    tokens.clear_key_sets()
    get_config.cache_clear()
    yield fake
    tokens.clear_key_sets()


TokenFactory = Callable[..., str]


@pytest.fixture
def make_token(signing_key: KeyPair) -> TokenFactory:
    def factory(
        key: KeyPair | None = None,
        headers: dict[str, Any] | None = None,
        algorithm: str = "RS256",
        drop: tuple[str, ...] = (),
        **claims: Any,
    ) -> str:
        key = key or signing_key
        now = int(time.time())
        payload: dict[str, Any] = {
            "aud": [settings.AUD],
            "email": "Admin@Example.com",
            "exp": now + 3600,
            "iat": now,
            "nbf": now,
            "iss": ISSUER,
            "type": "app",
            "identity_nonce": "nonce-1",
            "sub": "7335d417-61da-459d-899c-0a01c76a2f94",
            "country": "CH",
        }
        payload.update(claims)
        for name in drop:
            payload.pop(name, None)
        hdrs = {"kid": key.kid, **(headers or {})}
        return jwt.encode(payload, key.private, algorithm=algorithm, headers=hdrs)

    return factory


@pytest.fixture
def service_token(make_token: TokenFactory) -> str:
    return make_token(
        drop=("email", "identity_nonce", "country"),
        sub="",
        common_name="client-id.access",
    )


@pytest.fixture
def inline_notifications(monkeypatch: pytest.MonkeyPatch) -> None:
    """Run the notification 'background' work on the request thread."""
    monkeypatch.setattr(notifications, "run_in_background", lambda func, *args: func(*args))


@pytest.fixture(autouse=True)
def _clear_cache() -> Iterator[None]:
    from django.core.cache import cache

    cache.clear()
    get_config.cache_clear()
    clear_admin_paths()
    clear_recent()
    yield
    get_config.cache_clear()
    clear_admin_paths()

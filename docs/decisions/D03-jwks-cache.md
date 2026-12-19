# D03 JWKS: one cached PyJWKClient per team, 1 h cache, unknown kid refetches at most once per 30 s.

Date: 2026-12-19

## Context
Verification must not call Cloudflare per request, but must follow key rotation.

## Decision
Module-level `_KeySet` per (certs URL, cache settings), wrapping `PyJWKClient(cache_jwk_set=True, lifespan=JWKS_CACHE_SECONDS)`. A token whose `kid` is not in the cached set forces one refresh, guarded by a lock and a cooldown (`JWKS_MIN_REFRESH_SECONDS`, default 30), so forged `kid`s cannot make every request a fetch. Fetch errors and unknown keys are 403 (fail closed). Our own cooldown instead of PyJWT's `cooldown_duration`, because that parameter only exists in recent PyJWT and we support 2.8+.

## Revisit
When the minimum PyJWT version has `cooldown_duration`, the wrapper could shrink.

## Amended 2026-12-19
The package now caches the key set itself (single fetch, stale grace after a failed refresh). See [D21](D21-hardening.md).

# D17 One mail per login: the login time comes from Cloudflare's `get-identity`; cache keys are HMACs; `NOTIFY_DEDUPE` removed.

Date: 2026-12-19

## Context
Cloudflare issues a new application token per Access application, and silently again when an application session expires while the global session (the login) is still valid. Mailing per token (D09) therefore mailed without a login. The workaround, equal application and global session durations, was rejected by Lukas, 2026-12-19: "no. too much to configure. K.I.S.S. is there a better way? does cloudflare send a special header along with when a login happens?"

Cloudflare sends no header that marks a login. The token's `identity_nonce` is documented only as "a cache key used to get the user's identity". But the `get-identity` endpoint (`https://<team>.cloudflareaccess.com/cdn-cgi/access/get-identity`, token sent as the `CF_Authorization` cookie) returns the stored identity, whose `iat` is documented as "The timestamp indicating when the user logged in" (application-token docs, checked 2026-12-19).

Lukas also asked to store hashes only: "we can store it hashed. no need to store it plain text! in addition, we can split the person and the issue time and store them hashed separately."

## Decision
- First sight of a token (cache `add` on a token key, request thread, as before): schedule background work. Repeat requests stop at the cache.
- Background: call `get-identity` once per token (timeout `JWKS_TIMEOUT`, same team domain), take `iat` as the login time, reject an identity whose `user_uuid` differs from the token's `sub`. Then cache `add` on a login key (user, login time) for 32 days (global sessions last one month at most); only the first token of a login mails.
- If `get-identity` fails, the token's `iat` stands in: possibly an extra mail, never a missed login. The mail then says "login time unavailable".
- Service tokens have no login; they skip the lookup.
- Cache keys are `salted_hmac(SECRET_KEY)` of kind, user id and timestamp; the value is `1`. No token, email or plain id is stored. Person and time are not hashed separately: a hash of a timestamp alone can be reversed by trying every second of a month, so separate hashes add nothing, while one keyed hash of both reveals neither.
- `NOTIFY_DEDUPE` and its `identity_nonce` option are removed (the package is unreleased).

## Alternatives
- Equal session durations (D09's recommendation): rejected as too much configuration.
- `identity_nonce`: probably per login, but undocumented.
- Per-person cache entry holding the last login time: not atomic across workers (two mails on a race), unlike `cache.add`.

## Revisit
When observed against a live Access app: confirm that `get-identity`'s `iat` stays the same across silently renewed tokens and across applications. If it does not, fall back to D09's behaviour.

# D19 The DRF class enforces CSRF for people; service tokens skip it; no setting to turn it off.

Date: 2026-12-19

## Context
Review finding 2 (medium): `CF_Authorization` is an ambient credential like a session cookie. A cross-site form POST carried it, and the DRF class authenticated the victim; DRF views are `csrf_exempt`, so only the authentication class can enforce CSRF (as `SessionAuthentication` does).

## Decision
- For identities that are people, run DRF's `CSRFCheck` exactly as `SessionAuthentication.enforce_csrf` does. Safe methods pass as usual.
- Check every person token, header or cookie: Cloudflare turns the browser's cookie into the `Cf-Access-Jwt-Assertion` header, and its docs say the cookie "is not guaranteed to be passed" to the origin, so the origin cannot tell a browser request from a script's.
- Service tokens are used by programs and skip the check.
- No opt-out setting (K.I.S.S.); scripts acting for a person should use a service token.

## Alternatives
- Enforce only when the request carries the `CF_Authorization` cookie: unsafe if Cloudflare drops the cookie but adds the header.
- A setting to turn the check off: more configuration for a case service tokens already cover.

## Revisit
If someone needs person tokens from non-browser clients (Cloudflare's Managed OAuth for CLIs) to write through the API.

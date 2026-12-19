# D01 Build our own package instead of using allowedflare or django-cf.

Date: 2026-12-19

## Context
Lukas wants admin paths behind Cloudflare Access with an origin-side check, for his own sites and for strangers.

## Decision
Write `django-cloudflare-access` from scratch.

## Alternatives
- `django-cf` (Cloudflare): targets Django on Workers and depends on `workers-runtime-sdk`. Not usable on a normal server.
- `allowedflare`: a new JWKS client per call (no cache, a network round trip per check), logs full JWTs on decode errors, makes every Access user `is_staff` with view rights and auto-creates users, reads only the cookie, imports DRF without declaring it.

## Revisit
If one of them fixes those points and gains maintainers.

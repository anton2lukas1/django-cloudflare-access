# D04 Header first, cookie only when the header is absent; an invalid header is not rescued by the cookie.

Date: 2026-12-19

## Context
Cloudflare adds `Cf-Access-Jwt-Assertion` to every proxied request and recommends it; the `CF_Authorization` cookie is set on the protected host too.

## Decision
Read the header; fall back to the cookie only if there is no header. If the header is present but invalid, deny.

## Alternatives
Trying the cookie after a failed header: lets a stale or foreign cookie paper over a bad header, and doubles the work per failed request.

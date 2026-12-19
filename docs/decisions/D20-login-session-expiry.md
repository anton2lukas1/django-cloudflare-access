# D20 Login-mode sessions end when the Access token they came from expires.

Date: 2026-12-19

## Context
Review finding 5 (low): login mode created a normal Django session (two weeks by default). A session revoked in Cloudflare, or a user removed from the policy, stayed logged in on every unprotected path that trusts `request.user`.

## Decision
- After the login, and on each later verified request of the same identity, set the session's expiry to the token's `exp`, unless `SESSION_COOKIE_AGE` ends it sooner. The session is written only when `exp` changes (stored under `_cloudflare_access_expires`).
- An active user keeps working: every request on a protected path brings a current token and moves the end along.
- The mail's advice now also says to deactivate the Django user, since revocation reaches Django only when the last token expires.

## Alternatives
- Document a short `SESSION_COOKIE_AGE` only: leaves the default unsafe.
- Re-verify on every request: needs the gate on every path, which is what `PROTECTED_PATHS = ["/"]` already offers.

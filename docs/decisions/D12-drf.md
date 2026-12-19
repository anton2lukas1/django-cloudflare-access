# D12 DRF class: no token returns None, invalid token or no matching user raises AuthenticationFailed.

Date: 2026-12-19

## Decision
Returning `None` without a token lets other authenticators (session, token) work on mixed APIs. A token that is present but invalid fails hard (fail closed). Users are matched exactly as in login mode and never created. The class lives in `django_cloudflare_access.drf`; the core never imports DRF (tested in a subprocess).

## Amended 2026-12-19
People must pass the CSRF check. See [D19](D19-drf-csrf.md).

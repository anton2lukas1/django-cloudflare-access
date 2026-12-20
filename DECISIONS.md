# Decisions

One line per decision; the context, alternatives and when to revisit are in
`docs/decisions/`. Newest decisions are appended at the bottom.

## Approvals for the autonomous run (2026-12-19)

Lukas, 2026-12-19: "erzeuge ein git repo auf anton2lukas1. eigenes projekt unter ~/git/ … dann arbeite autonom!"

- Approved: the initial scaffold commit and push to `main`; afterwards `claude/` branches with PRs, Auto-fix, and merging own PRs once CI is green.
- Not approved, ask Lukas: making the repo public; tags, releases or publishing to PyPI; creating any account or token.
- Lukas, 2026-12-20, on the PyPI setup: "Keep it private" and, on publishing without a reviewer, "this is fine".
- Lukas, 2026-12-20: "trigger the first release with a version above 1.0. maybe 1.2.0?" (approves tag `v1.2.0` and its PyPI upload).
- Lukas, 2026-12-20: "make the repo publicly accessible" and "then we can also properly setup the main branch restriction".
- Lukas, 2026-12-20, on logout: "es wäre gut wenn der Logout im Auto-Mode das Token invalidiert … Wenn nur über cloudflare api dann als optionales Feature", then "Dann fest wenn Auto-Login aktiviert ist. Und optional bei normalen selbst-Login".

## Log
- [D01](docs/decisions/D01-own-package.md) Build our own package instead of using allowedflare or django-cf.
- [D02](docs/decisions/D02-gate-default.md) Gate mode is the default; login mode is opt-in and never creates or changes users.
- [D03](docs/decisions/D03-jwks-cache.md) JWKS: one cached PyJWKClient per team, 1 h cache, unknown kid refetches at most once per 30 s.
- [D04](docs/decisions/D04-token-source.md) Header first, cookie only when the header is absent; an invalid header is not rescued by the cookie.
- [D05](docs/decisions/D05-claims.md) RS256 only; require exp/iat/iss/aud, check nbf when present, 30 s leeway, type must be app, email or common_name required.
- [D06](docs/decisions/D06-paths.md) Default protected path is reverse('admin:index') per request; prefix match on path_info; unresolvable admin raises, never fails open.
- [D07](docs/decisions/D07-forbidden.md) The default 403 is a bare 'Forbidden'; reasons go to the log and to FORBIDDEN_VIEW/FORBIDDEN_TEMPLATE.
- [D08](docs/decisions/D08-login-session.md) A login-mode session is bound to the Access identity; password sessions are left alone.
- [D09](docs/decisions/D09-dedupe.md) ~~Notification dedupe defaults to (sub, iat); identity_nonce is an opt-in setting.~~ Superseded by D17.
- [D10](docs/decisions/D10-notify-thread.md) Notifications run in a daemon thread and send through `MAILERS`; failures are logged, never raised.
- [D11](docs/decisions/D11-seats.md) Seat count: list users API, 50 per page, count access_seat or gateway_seat; warn from 0.8 of the limit.
- [D12](docs/decisions/D12-drf.md) DRF class: no token returns None, invalid token or no matching user raises AuthenticationFailed.
- [D13](docs/decisions/D13-release.md) Release workflow publishes on v* tags with Trusted Publishing, inert until the repo variable PYPI_PUBLISHING is true.
- [D14](docs/decisions/D14-tooling.md) hatchling + uv with dependency groups and a committed uv.lock; CI runs Python 3.12–3.14 on Django 6.1 plus a min-PyJWT row.
- [D15](docs/decisions/D15-django-61-only.md) Support only Django 6.1+ (and so Python 3.12+); Lukas's call.
- [D16](docs/decisions/D16-seat-warnings-only.md) Login mails and seat checks are two opt-ins sharing one mail; `NOTIFY_LOGINS: False` mails only from the seat warning threshold.
- [D17](docs/decisions/D17-login-time.md) One mail per login: the login time comes from Cloudflare's `get-identity`; cache keys are HMACs; `NOTIFY_DEDUPE` removed.
- [D18](docs/decisions/D18-admin-paths.md) The default protects every admin site under every language prefix; a per-request URLconf needs `PROTECTED_PATHS`.
- [D19](docs/decisions/D19-drf-csrf.md) The DRF class enforces CSRF for people; service tokens skip it.
- [D20](docs/decisions/D20-login-session-expiry.md) Login-mode sessions end when the Access token they came from expires.
- [D21](docs/decisions/D21-hardening.md) Security-review hardening: no redirects, masked error reports, bounded background work, ASCII-only email folding, key-set grace, CI pins.
- [D22](docs/decisions/D22-first-version.md) The first release is 1.2.0 (Lukas's call); the classifier stays Beta until it has run against a live Access app.
- [D23](docs/decisions/D23-public-repo.md) The repository is public; publishing waits for Lukas as required reviewer; `main` takes changes only through pull requests with green CI.
- [D24](docs/decisions/D24-logout.md) A Django logout of a login-mode session always ends the Access session (redirect to `/cdn-cgi/access/logout`); `LOGOUT_THROUGH_ACCESS` extends it to Django's own logins.

# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/). Unreleased changes collect under
`## Next`; a release turns that heading into the version number.

## Next

### Changed

- The README shows the Cloudflare Access login page people see before they reach
  the site.

## 1.3.0 (2026-12-20)

### Added

- [D24](docs/decisions/D24-logout.md) Logging out of a login-mode session ends the
  Access session too: the gate redirects the logout response to Cloudflare's
  `/cdn-cgi/access/logout` on the same host (keeping a same-site redirect as
  `returnTo`), so the next request no longer logs the user straight back in.
  `LOGOUT_THROUGH_ACCESS: True` does the same for logins Django made itself.

## 1.2.0 (2026-12-20)

### Added

- Requires Python 3.12+ and Django 6.1+.

- Local verification of Cloudflare Access JWTs: RS256 signature against the team
  JWKS (cached per team, refetched on unknown key ids with a cooldown), audience,
  issuer, `exp`, `nbf` and `iat` with leeway; header first, cookie fallback.
- `CloudflareAccessMiddleware`: gate mode protecting path prefixes, by default the
  admin site; attaches `request.cloudflare_access`; customizable 403.
- `CloudflareAccessLoginMiddleware` and `CloudflareAccessBackend`: optional login of
  existing active users matched by email; never creates or changes users; service
  tokens only through `SERVICE_TOKEN_USERS`.
- `django_cloudflare_access.drf.CloudflareAccessAuthentication` behind the `[drf]`
  extra.
- Login notification mail, once per actual login: the login time comes from
  Cloudflare's `get-identity`, so renewed tokens and other Access applications do
  not mail again; the cache holds only keyed hashes; sent in the background; optional seat count from the Cloudflare API.
  `NOTIFY_LOGINS: False` sends the same mail only when the seat count reaches the
  warning threshold.
- System checks for the `CLOUDFLARE_ACCESS` settings and the middleware order;
  `ENABLED` switch for local development.
- `django_cloudflare_access.reporting.AccessExceptionReporterFilter`, which hides the
  `Cf-Access-Jwt-Assertion` header in Django's error reports; checks W009 (dummy
  notification cache) and W010 (`--deploy`: filter not configured).

### Security

- The default protection covers every `AdminSite`, under every language prefix
  when the admin sits inside `i18n_patterns` (before, only the active language's
  prefix was protected).
- The DRF class enforces CSRF for people, like `SessionAuthentication`.
- Login-mode sessions end when the Access token they came from expires.
- The login-time and seat calls refuse redirects and non-https URLs.
- Background notification work runs on two worker threads with a bounded queue;
  the seat count is capped at 60 seconds and reused for a minute.
- Email matching ignores ASCII case only; service tokens must have an empty `sub`;
  the denied path is logged with `repr`.
- The key set is fetched by one thread at a time, and the last good key set bridges
  a failed refresh for up to one more cache period.
- Requires PyJWT 2.10.1 or newer.

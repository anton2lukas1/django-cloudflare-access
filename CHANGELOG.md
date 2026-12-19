# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/). Unreleased changes collect under
`## Next`; a release turns that heading into the version number.

## Next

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

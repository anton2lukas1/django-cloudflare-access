# D02 Gate mode is the default; login mode is opt-in and never creates or changes users.

Date: 2026-12-19

## Context
Access is the outer layer; Django's own login (password, 2FA) should stay unless the site owner decides otherwise.

## Decision
`CloudflareAccessMiddleware` only verifies and attaches `request.cloudflare_access`. `CloudflareAccessLoginMiddleware` + `CloudflareAccessBackend` are separate and only log in existing active users matched by email (iexact), with a pluggable `USER_LOOKUP`. No user creation, no changes to `is_staff`, permissions or the password. Service tokens log in only through `SERVICE_TOKEN_USERS` (Client ID to username). An ambiguous email (several users) logs nobody in.

## Alternatives
Auto-provisioning (as allowedflare does): turns "allowed by the Access policy" into "has a Django account", which is a privilege decision this package should not make.

## Revisit
If users ask for provisioning: add it as an explicit callable hook, never a default.

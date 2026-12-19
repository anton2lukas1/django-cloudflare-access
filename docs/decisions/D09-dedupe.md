# D09 Notification dedupe defaults to (sub, iat); identity_nonce is an opt-in setting.

Date: 2026-12-19

## Context
Task: dedupe per (sub, iat) and evaluate `identity_nonce`. Cloudflare documents `identity_nonce` only as "a cache key used to get the user's identity" (application-token docs, checked 2026-12-19). Whether it stays constant across the application tokens of one global session is not documented.

## Decision
Default `NOTIFY_DEDUPE="sub_iat"`: documented, and its failure mode is an extra mail. `"identity_nonce"` is available (falls back to sub_iat when the claim is missing); if the nonce is per global session it mails once per real PIN login. Its failure mode, if the nonce were stable across logins, would be a missed mail, which is worse for a security notification, hence opt-in. The README documents the global vs application session caveat and recommends equal durations.

## Revisit
After observing real tokens: if `identity_nonce` changes exactly per global login, consider making it the default.

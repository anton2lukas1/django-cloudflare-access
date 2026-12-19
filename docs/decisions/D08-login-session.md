# D08 A login-mode session is bound to the Access identity; password sessions are left alone.

Date: 2026-12-19

## Context
Mirrors Django's `RemoteUserMiddleware`, which only manages sessions its own backend created.

## Decision
Store `user:<sub>` / `service:<common_name>` in the session. If a session created by `CloudflareAccessBackend` (or a subclass) meets a different Access identity, log it out first, then try the new identity. Sessions from other backends are untouched, so a password login with a different email keeps working.

## Revisit
If people want Access to be authoritative for all sessions, add a setting to log out mismatching password sessions too.

## Amended 2026-12-19
The session now ends when the Access token expires. See [D20](D20-login-session-expiry.md).

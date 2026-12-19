# D10 Notifications run in a daemon thread with timeouts; failures are logged, never raised.

Date: 2026-12-19

## Context
The mail and the seat API call must not block or fail the request.

## Decision
The request thread only does a cache `add()` (atomic "first seen") and collects the details; a daemon thread fetches seats and sends the mail. The mail is sent with `send(using=NOTIFY_MAILER)`; its timeout comes from that mailer's `MAILERS` config (see D15: Django 6.1+ only, where `get_connection` and `EmailMessage.connection` are deprecated). Cache errors, seat errors and mail errors are logged on `django_cloudflare_access`.

## Alternatives
`request_finished` signal: still runs on the worker before it takes the next request; a thread does not. Celery or similar: an extra dependency.

## Revisit
If daemon threads are cut off at process shutdown too often (rare), offer a pluggable dispatcher setting.

## Amended 2026-12-19
The work runs on two worker threads with a bounded queue instead of a thread per job. See [D21](D21-hardening.md).

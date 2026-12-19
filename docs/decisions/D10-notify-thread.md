# D10 Notifications run in a daemon thread with timeouts; failures are logged, never raised.

Date: 2026-12-19

## Context
The mail and the seat API call must not block or fail the request.

## Decision
The request thread only does a cache `add()` (atomic "first seen") and collects the details; a daemon thread fetches seats and sends the mail. Django < 6.1: `get_connection(timeout=NOTIFY_TIMEOUT)`. Django 6.1+: `send(using=NOTIFY_MAILER)` because `get_connection` and `EmailMessage.connection` are deprecated there; the timeout then comes from the `MAILERS` config. Cache errors, seat errors and mail errors are logged on `django_cloudflare_access`.

## Alternatives
`request_finished` signal: still runs on the worker before it takes the next request; a thread does not. Celery or similar: an extra dependency.

## Revisit
If daemon threads are cut off at process shutdown too often (rare), offer a pluggable dispatcher setting.

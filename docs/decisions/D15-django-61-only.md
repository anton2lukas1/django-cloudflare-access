# D15 Support only Django 6.1+ (and so Python 3.12+)

Date: 2026-12-19. Supersedes the 4.2 / 5.x / 6.x range of the original task.

## Context
Lukas, 2026-12-19, on D10 (the 6.1 mail deprecation): "sure. what is the current version of django? doesn't matter. we only support django 6.1+"

Django 6.1.4 is current (PyPI, 2026-12-19). Django 6.1 needs Python 3.12+.

## Decision
`Django>=6.1`, `requires-python>=3.12`, DRF extra `>=3.18` (first DRF listing 6.1). Mail goes only through `EmailMessage.send(using=NOTIFY_MAILER)`; the `get_connection` fallback and `NOTIFY_TIMEOUT` are gone (the seat API timeout is now `SEAT_API_TIMEOUT`, the mail timeout is the mailer's own). New check: `NOTIFY_MAILER` must be in `MAILERS`. Tests treat every deprecation warning as an error. CI: Python 3.12, 3.13, 3.14 on Django 6.1, plus PyJWT 2.8.0 on 3.12.

## Revisit
When Django 6.2 is out: add it to the matrix; drop 6.1 only when it reaches end of support.

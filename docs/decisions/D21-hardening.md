# D21 Smaller hardening from the security review: no redirects, masked error reports, bounded background work, stricter matching, key-set grace, CI pins.

Date: 2026-12-19

## Context
The security review of 2026-12-19 listed six low and five informational findings besides D18–D20. Lukas, 2026-12-19: "Fix them here" (all of them, in one pull request).

## Decision
- **Redirects (3):** the `get-identity` and seat calls go through one opener that refuses redirects and accepts https URLs only, so neither the user's token nor `API_TOKEN` can be forwarded elsewhere.
- **Error reports (4):** ship `reporting.AccessExceptionReporterFilter` (Django's filter plus `JWT_ASSERTION`), mark token parameters with `sensitive_variables`, and warn with `--deploy` (W010) when the filter is not configured. Not installed automatically: `DEFAULT_EXCEPTION_REPORTER_FILTER` is a project-wide setting.
- **Background work (6, 11):** two daemon worker threads per process and a queue of 100; further jobs are dropped with a warning. Each job closes its database connections. A dummy `NOTIFY_CACHE` gets W009. The seat count gives up after 60 seconds in total and is reused for 60 seconds.
- **PyJWT (7):** require 2.10.1 or newer (CVE-2024-53861 in 2.10.0); CI's minimum row moves to 2.10.1.
- **Email matching (8):** keep `__iexact` as the query, then compare with ASCII-only case folding in Python, so database Unicode folding (PostgreSQL's dotless i) cannot match another account. The README says login mode trusts the identity provider's email verification.
- **Service tokens (9):** also require an empty `sub`.
- **Log line (10):** the denied path is logged with `%r`, so control characters cannot forge log lines.
- **Key set (12):** the package caches the key set itself: one fetch at a time; when a scheduled refetch fails, the last good set is used for up to one more `JWKS_CACHE_SECONDS`, retried every `JWKS_MIN_REFRESH_SECONDS`; with no recent set, 403 as before.
- **CI (13):** actions pinned to commit SHAs (Dependabot keeps them current), `persist-credentials: false`, hatchling pinned for reproducible builds. The `pypi` environment (required reviewer, `v*` tags only) is documented but not created: creating it waits for Lukas's go for the first release.

# D07 The default 403 is a bare 'Forbidden'; reasons go to the log and to FORBIDDEN_VIEW/FORBIDDEN_TEMPLATE.

Date: 2026-12-19

## Decision
Stable reason codes (`missing_token`, `invalid_audience`, ...) are logged at WARNING with method and path, never the token, and passed to a custom view or template. The default body reveals nothing to a prober.

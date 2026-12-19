# D16 Login mails and seat checks are two opt-ins sharing one mail; `NOTIFY_LOGINS: False` mails only from the seat warning threshold.

Date: 2026-12-19

## Context
Lukas, 2026-12-19: "I would say receiving an email of a login is opt-in and receiving an email about seats is also opt-in. and if both are enabled, only 1 email is sent. if only seats is enabled, this gets only checked on login and sent accordingly. I would say the same email as if both were enabled. WDYT? simplicity wins over configurability"

Before, seat info only existed inside the login mail: there was no way to get seat warnings without a mail for every login.

## Decision
- `NOTIFY_EMAILS` stays the recipients list and the master switch: empty means no mail and no API call.
- Seat checks are on when `ACCOUNT_ID` and `API_TOKEN` are set (unchanged). Without them the Cloudflare API is never called.
- New `NOTIFY_LOGINS` (default `True`). `True`: one mail per new session, with the seat count when configured (unchanged). `False`: the seat count is still fetched once per new session, and the very same mail is sent only when the count is at or above `SEAT_WARNING_THRESHOLD`.
- In seats-only mode a failed seat API call sends nothing and is logged; otherwise a broken or expired token would mail on every login.
- W008 warns when `NOTIFY_LOGINS` is `False` without a seat count (nothing would ever be sent); a non-bool value is E009.

## Alternatives
- Separate recipient lists or a separate seat-warning mail: more settings, two mail formats. Rejected for simplicity.
- Mail once when crossing the threshold instead of per new session: needs extra state; while seats run low a mail per new login is the useful nudge.

## Revisit
If per-login warnings near the limit turn out too noisy.

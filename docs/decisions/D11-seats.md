# D11 Seat count: list users API, 50 per page, count access_seat or gateway_seat; warn from 0.8 of the limit.

Date: 2026-12-19

## Decision
`GET /client/v4/accounts/{id}/access/users?page=N&per_page=50` until `result_info.total_pages` (cap 200 pages), bearer token with "Access: Users Read". `SEAT_LIMIT=50` (Free plan), `SEAT_WARNING_THRESHOLD=0.8` as a fraction so it scales with the limit. Any failure: "seats unavailable" in the mail, logged without the token (only the exception type is kept). In seat-warnings-only mode ([D16](D16-seat-warnings-only.md)) a failure sends no mail and is only logged.

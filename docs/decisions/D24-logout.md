# D24 A Django logout of a login-mode session always ends the Access session; an option extends it to Django's own logins.

Date: 2026-12-20

## Context
In login mode, logging out of Django was useless: the next request still carried the Access token and logged the user back in. Lukas asked for the logout to end the Access session, as an option only if it needed the Cloudflare API, then: "Dann fest wenn Auto-Login aktiviert ist. Und optional bei normalen selbst-Login".

Cloudflare offers `/cdn-cgi/access/logout` on every application host: it clears the application cookie at once, revokes the user's session for all applications of the account (tokens stop being accepted within 20–30 seconds) and accepts `returnTo` for targets in the same account. No API token is needed.

## Decision
- The gate middleware (outermost, present in both modes) turns the response of a request in which Django logged a user out into a redirect to `/cdn-cgi/access/logout` on the same host.
- A `user_logged_out` receiver notes which kind of session ended (it runs before the session is flushed, so the session still names the backend).
- Sessions made by `CloudflareAccessBackend`: always, no setting.
- Other sessions (password logins): only with `LOGOUT_THROUGH_ACCESS: True` (default `False`), and only when the logout request passed the gate, so the host is known to be behind Access.
- The login middleware's own logout (another identity arrived) does not count.
- A redirect of the logout view to a target on the same host becomes `returnTo` (absolute URL); anything else is dropped. Cookies the view set are copied to the redirect, including the session cookie deletion.
- `D21`'s "no redirects" is about outgoing HTTP calls and is not touched: this redirect is the browser's, to the same host.

## Alternatives
- Revoking through the API (`Access: Users Write` token): needs a stored write token, and the browser would keep the cookie until the edge rejected it. Not needed.
- The team-domain logout URL: clears only the team-domain cookie; the application cookie would remain until revocation reaches the edge.

## Revisit
If people need to stay signed in to their other Access applications, Cloudflare would have to offer a per-application logout first.

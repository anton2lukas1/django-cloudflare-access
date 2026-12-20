# django-cloudflare-access

Put parts of a Django site (by default: the admin) behind
[Cloudflare Access](https://developers.cloudflare.com/cloudflare-one/access-controls/)
and verify, **on your origin**, that every request to those parts really passed
Access.

Cloudflare Access asks people for a one-time PIN sent to their email (or another
login method) before a request ever reaches your server. That stops credential
stuffing and admin brute-forcing at Cloudflare's edge. But Access only protects
requests that go *through* Cloudflare: anyone who finds your server's IP address can
talk to it directly. This package closes that gap. It checks the signed token
(JWT) that Access attaches to every request it lets through, and answers 403
when the token is missing or invalid.

<p align="center">
  <img src="https://raw.githubusercontent.com/anton2lukas1/django-cloudflare-access/main/docs/images/access-login.png"
       alt="The Cloudflare Access login page: sign in with a passkey, or have a login code sent by email" width="420">
</p>

- **Gate mode** (default): a middleware protects path prefixes (the admin site
  unless you configure otherwise). Valid token: the request continues to Django's
  normal login. No valid token: 403. Every other path is untouched.
- **Login mode** (optional): log in the *existing* Django user whose email matches
  the Access identity, like Django's `RemoteUserMiddleware`. It never creates users
  and never changes permissions.
- **Django REST framework** (optional, `[drf]` extra): an authentication class.
- **Login notifications** (optional): a mail when a new Access session first
  reaches your site, optionally with how many Zero Trust seats are in use, or only
  when the seats run low.

Tokens are verified locally (RS256 signature against your team's public keys,
audience, issuer, expiry), with the keys cached in memory: there is no call to
Cloudflare per request. The only runtime dependencies are Django and
`PyJWT[crypto]`.

> [!WARNING]
> **Your origin must not be reachable around Cloudflare, and this package is the
> check that enforces it for the protected paths.** Without an origin-side check,
> Access is only a front door with the back door open: a request sent straight to
> your server's IP skips Access entirely. With this package, such a request gets a
> 403 on every protected path, because it carries no token signed by Cloudflare.
>
> Paths you do not protect stay reachable directly. Lock the origin down as well
> where you can: accept HTTP(S) only from
> [Cloudflare's IP ranges](https://www.cloudflare.com/ips/), use a
> [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/)
> so the server has no open web port at all, or enable
> [Authenticated Origin Pulls](https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/).
> Checking only that the `Cf-Access-Jwt-Assertion` header *exists* is not
> enough; it has to be verified, which is what this package does.

## Contents

- [Requirements](#requirements)
- [Installation](#installation)
- [Cloudflare setup](#cloudflare-setup)
- [Seats](#seats)
- [Django setup](#django-setup)
- [Settings](#settings)
- [Gate mode](#gate-mode)
- [Login mode](#login-mode)
- [Django REST framework](#django-rest-framework)
- [Login notifications](#login-notifications)
- [Seat info in notifications](#seat-info-in-notifications)
- [System checks](#system-checks)
- [Local development and tests](#local-development-and-tests)
- [How verification works](#how-verification-works)
- [Caveats](#caveats)
- [Releasing](#releasing)
- [License](#license)

## Requirements

- Python 3.12 or newer
- Django 6.1 or newer
- PyJWT 2.10.1 or newer, with its `crypto` extra (installed automatically)
- A Cloudflare account with your site's DNS proxied through Cloudflare (orange
  cloud), or a Cloudflare Tunnel

## Installation

```bash
pip install django-cloudflare-access
```

With the Django REST framework authentication class:

```bash
pip install "django-cloudflare-access[drf]"
```

## Cloudflare setup

You need a Zero Trust organization with an Access application that covers the
paths you want to protect.

1. **Create the Zero Trust organization.** In the
   [Cloudflare dashboard](https://dash.cloudflare.com/), open **Zero Trust**. Pick a
   *team name*; it becomes your *team domain*, `<team-name>.cloudflareaccess.com`.
   Choose the **Free** plan (up to 50 users). Cloudflare asks for a payment method
   even for the Free plan; it is not charged as long as you stay on Free.
2. **Enable a login method.** Under **Settings > Authentication > Login methods**,
   add **One-time PIN**. People then log in by entering their email address and the
   code Cloudflare sends to it. Codes are only sent to addresses your policy
   allows. (Any other identity provider works too; this package only sees the
   resulting token.)
3. **Create the application.** Under **Access controls > Applications**, choose
   **Add an application > Self-hosted**:
   - **Application domain:** your host and the path to protect, for example
     `example.com` with path `secret-admin`. Access covers that path and
     everything below it. Add one entry per host (for example `example.com` and
     `www.example.com`) if the site answers on several.
   - **Session duration:** how long a login lasts for this application. See
     [Caveats](#caveats) for how it interacts with notifications.
   - **Login methods:** One-time PIN.
4. **Add a policy.** Action **Allow**, with an **Include** rule of type **Emails**
   listing the people who may log in (or **Emails ending in** for a whole domain).
   Everyone else never receives a code.
5. **Copy the audience tag.** Open the application again, and under **Additional
   settings** (or **Basic information**, depending on the dashboard version) copy the
   **Application Audience (AUD) Tag**, a 64-character hex string. It changes only if
   you delete and re-create the application.

You now have the two values this package needs: the team domain and the AUD tag.

**Keep the paths in sync.** Cloudflare decides which requests need a login; this
package decides which requests need a valid token. If Django protects a path that
the Access application does not cover, requests to it get a 403 because Cloudflare
never attached a token. If Access covers more than Django protects, the extra paths
are protected at the edge only.

## Seats

Each person who logs in through Access uses one **seat**. The Free plan has 50.

- A seat is taken on the person's **first successful login** and kept no matter how
  many applications or logins follow.
- A seat is freed **only** when you remove the user (**Team & Resources > Users >
  select the user > Remove**) or when **seat expiration** removes them after a period
  of inactivity (**Settings > Admin controls > Remove inactive users from seats**,
  between one month and one year). Ending or revoking a session does not free it.
- When all seats are taken, new people cannot log in; existing users keep working.
- Service tokens (machine credentials) do not use seats.

[Login notifications](#login-notifications) can report the current seat count and
warn before you run out.

## Django setup

```python
# settings.py
INSTALLED_APPS = [
    # ...
    "django_cloudflare_access",  # registers the system checks
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django_cloudflare_access.middleware.CloudflareAccessMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    # ... the rest of your middleware
]

CLOUDFLARE_ACCESS = {
    "TEAM_DOMAIN": "myteam.cloudflareaccess.com",
    "AUDIENCE": "4714c1358e65fe4b408ad6d432a5f878f08194bdb4752441fd56faefa9b2b6f2",
}
```

That is all for gate mode: the admin site (wherever `admin.site.urls` is mounted)
now answers 403 to any request without a valid Access token. That covers every
`AdminSite` in your URLconf and, if the admin sits inside `i18n_patterns`, every
language prefix in `LANGUAGES`. Place the middleware near the top, so rejected
requests cost as little as possible, and after anything that rewrites
`request.path_info`.

If a middleware picks the URLconf per request (`request.urlconf`, as django-hosts
and multi-tenant routers do), the gate cannot see it: set `PROTECTED_PATHS`
explicitly.

Keep the token out of error reports. Django masks secret-looking request headers
on its error page and in mails to `ADMINS`, but `Cf-Access-Jwt-Assertion` does not
look secret to it:

```python
DEFAULT_EXCEPTION_REPORTER_FILTER = (
    "django_cloudflare_access.reporting.AccessExceptionReporterFilter"
)
```

Error trackers need the same: Sentry, for example, sends request headers unless a
`before_send` hook drops `Cf-Access-Jwt-Assertion` (`send_default_pii=False` does
not).

Run `python manage.py check --deploy` to validate the configuration.

## Settings

Everything lives in one dict, `CLOUDFLARE_ACCESS`. Only `TEAM_DOMAIN` and
`AUDIENCE` are required.

| Key | Default | Meaning |
| --- | --- | --- |
| `ENABLED` | `True` | Master switch. `False` lets every request through unchecked; meant for local development only (a warning check fires when `DEBUG` is `False`). |
| `TEAM_DOMAIN` | *required* | Your team domain, `myteam.cloudflareaccess.com` or `https://myteam.cloudflareaccess.com`. It is both the token issuer and where the public keys are fetched from. |
| `AUDIENCE` | *required* | The application's AUD tag, or a list of tags if several Access applications front the same Django site. A token must carry at least one of them. |
| `PROTECTED_PATHS` | `None` | List of path prefixes the gate protects, matched against `request.path_info` (for example `["/secret-admin/", "/internal/"]`; use `["/"]` for the whole site). `None` protects the admin site: every `AdminSite` in the URLconf, under every language prefix when it uses `i18n_patterns`. Prefixes match literally, so end them with `/`. |
| `LEEWAY` | `30` | Seconds of clock skew allowed when checking `exp`, `nbf` and `iat` (0–300). |
| `JWKS_CACHE_SECONDS` | `3600` | How long the fetched public keys are cached before a refresh. If a refresh fails, the last keys that worked are used for up to one more such period. |
| `JWKS_MIN_REFRESH_SECONDS` | `30` | Cooldown between forced refreshes caused by tokens with an unknown key id, so forged key ids cannot turn every request into a call to Cloudflare. Also the wait between retries after a failed refresh. |
| `JWKS_TIMEOUT` | `5` | Timeout in seconds for calls to your team domain: the public keys, and the login time for notifications. |
| `FORBIDDEN_VIEW` | `None` | Callable or dotted path `(request, reason) -> HttpResponse` that builds the 403 response. |
| `FORBIDDEN_TEMPLATE` | `None` | Template rendered for the 403 response, with `reason` in its context. Used when `FORBIDDEN_VIEW` is not set. |
| `USER_LOOKUP` | `None` | Login mode and DRF: callable or dotted path `(identity, request) -> user or None`. Default: the one user whose email matches, ignoring ASCII case. |
| `SERVICE_TOKEN_USERS` | `{}` | Login mode and DRF: maps a service token's Client ID (`common_name`) to the username of the user it logs in as. Service tokens not listed here are never logged in. |
| `LOGOUT_THROUGH_ACCESS` | `False` | Also end the Access session when a login Django made itself (a password login) is logged out, on a path behind the gate. Sessions made by login mode always end it. See [Logging out](#logging-out). |
| `NOTIFY_EMAILS` | `[]` | Recipients of the login notification. Empty disables notifications. |
| `NOTIFY_LOGINS` | `True` | Mail every new login. `False` mails only seat warnings (needs `ACCOUNT_ID` and `API_TOKEN`). |
| `NOTIFY_FROM_EMAIL` | `None` | Sender; defaults to `DEFAULT_FROM_EMAIL`. |
| `NOTIFY_SUBJECT_PREFIX` | `None` | Subject prefix; defaults to `EMAIL_SUBJECT_PREFIX`. |
| `NOTIFY_CACHE` | `"default"` | Cache alias used to remember sessions already notified. |
| `NOTIFY_MAILER` | `"default"` | The `MAILERS` alias used to send the notification. |
| `NOTIFY_SERVICE_TOKENS` | `False` | Also notify for sessions of service tokens. |
| `ACCOUNT_ID` | `None` | Cloudflare account ID, for the seat count. Without it and `API_TOKEN`, no seat count is fetched. |
| `API_TOKEN` | `None` | Cloudflare API token with the **Access: Users Read** permission, for seat info. Load it from the environment; never commit it. |
| `SEAT_API_TIMEOUT` | `10` | Timeout in seconds for the seat API call. |
| `SEAT_LIMIT` | `50` | Seats in your plan (50 on Free). |
| `SEAT_WARNING_THRESHOLD` | `0.8` | Fraction of `SEAT_LIMIT` from which the notification warns (0.8 of 50: from 40 seats). |

## Gate mode

The gate verifies the token on protected paths and attaches the result to the
request as `request.cloudflare_access`, an `AccessIdentity`:

| Attribute | Value |
| --- | --- |
| `email` | The user's email address; `None` for service tokens. |
| `sub` | The user's id in your Zero Trust organization; empty for service tokens. |
| `common_name` | The service token's Client ID; `None` for people. |
| `is_service_token` | `True` for service tokens. |
| `country` | Two-letter country code where the user authenticated, if present. |
| `identity_nonce` | Cloudflare's identity cache key, if present. |
| `issued_at`, `expires_at` | Token issue and expiry time as aware `datetime`s. |
| `audiences` | The token's AUD tags. |
| `claims` | All verified claims, as a mapping. Do not log them. |

On unprotected paths the attribute is not set, so read it with
`getattr(request, "cloudflare_access", None)`.

The gate never logs anyone in. People still sign in to the admin with their Django
password (and second factor, if you have one); Access is the layer in front of it.

Logging out of Django leaves the Access session alone in gate mode, so the browser
keeps passing the gate until the Access session ends. Set `LOGOUT_THROUGH_ACCESS`
to `True` to end it with the Django logout: see [Logging out](#logging-out).

### Custom 403 response

The default 403 is a plain-text `Forbidden` that tells a prober nothing. To show
something friendlier:

```python
CLOUDFLARE_ACCESS = {
    # ...
    "FORBIDDEN_TEMPLATE": "errors/cloudflare_access_403.html",
    # or, for full control:
    "FORBIDDEN_VIEW": "myproject.views.access_forbidden",
}
```

```python
def access_forbidden(request, reason):
    return render(request, "errors/403.html", {"reason": reason}, status=403)
```

`reason` is one of `missing_token`, `malformed_token`, `unknown_key`,
`invalid_signature`, `invalid_audience`, `invalid_issuer`, `expired`,
`not_yet_valid`, `invalid_claims` and `jwks_unavailable`. Each denial is logged at
`WARNING` on the `django_cloudflare_access` logger with the method, path and reason,
never with the token.

## Login mode

If Access is the only login you want for the protected paths, let it log people in
to Django too:

```python
MIDDLEWARE = [
    "django_cloudflare_access.middleware.CloudflareAccessMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    # ...
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django_cloudflare_access.middleware.CloudflareAccessLoginMiddleware",
    # ...
]

AUTHENTICATION_BACKENDS = [
    "django_cloudflare_access.backends.CloudflareAccessBackend",
    "django.contrib.auth.backends.ModelBackend",  # keep it for password logins
]
```

On a protected path with a valid token, the login middleware looks up the user and
logs them in. The session cookie then carries the login across the site, until the
Access token it came from expires: each request on a protected path moves that end
to its own token's expiry, so someone who keeps working stays logged in, while a
session revoked in Cloudflare ends in Django too, at the latest when the last token
runs out. (If `SESSION_COOKIE_AGE` is shorter, it wins.)

Login mode trusts the email in the token, so it is only as strong as your Access
policy and your identity provider: allow only known people (not "Everyone"), and
use an identity provider that verifies email addresses (Access's one-time PIN
does). Emails are matched ignoring ASCII case only; other characters must be
identical, so look-alike letters cannot match a different account.

What it does **not** do, by design:

- **It never creates users.** Someone whose email has no account stays anonymous
  (and the admin shows its login page). Create accounts yourself.
- **It never changes users.** `is_staff`, `is_superuser`, groups and permissions are
  yours to manage. A user without `is_staff` is logged in but still cannot use the
  admin.
- **It refuses ambiguous matches.** If more than one user has the email (ignoring
  ASCII case), nobody is logged in and a warning is logged.
- **It skips inactive users** (`is_active=False`).
- **It does not log in service tokens** unless you map them in
  `SERVICE_TOKEN_USERS`:

  ```python
  "SERVICE_TOKEN_USERS": {"8f2b...a1.access": "deploy-bot"},
  ```

A session created by login mode is bound to the Access identity that created it.
When a different Access identity shows up in the same browser, that session is
logged out first. Sessions created another way (a password login) are left alone.

To match users differently, set `USER_LOOKUP`:

```python
def lookup(identity, request):
    return User.objects.filter(profile__work_email__iexact=identity.email).first()
```

Return `None` to refuse. Inactive users are filtered out after the lookup.

### Logging out

In login mode, logging out of Django alone would be pointless: the next request
still carries the Access token and logs the user straight back in. So when Django
logs out a session that login mode created (the admin's "Log out", or any view
that calls `django.contrib.auth.logout`), the gate turns the response into a
redirect to Cloudflare's logout endpoint on the same host,
`/cdn-cgi/access/logout`. Cloudflare clears the application's cookie at once and
stops accepting the session's tokens within half a minute, so the user has to
sign in to Access again. This needs no API token and cannot be turned off.

Cloudflare's logout ends the user's Access session for every application in your
account, not just this one. If the logout view redirects to a page on the same
site (`LOGOUT_REDIRECT_URL`, `?next=`), Cloudflare sends the browser there
afterwards (its `returnTo` parameter), which usually shows the Access login page.
Any other target is dropped, and Cloudflare shows its own logged-out page. Cookies
the logout view set are kept on the redirect.

For logins Django made itself (a password login behind the gate), set
`LOGOUT_THROUGH_ACCESS: True` to get the same. It applies only when the logout
request passed the gate, so put the logout URL under `PROTECTED_PATHS` (the
admin's is, by default). Logouts done with JavaScript (`fetch`) do not follow the
redirect into Cloudflare; use a normal form or link.

## Django REST framework

Install the `[drf]` extra, then:

```python
REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": [
        "django_cloudflare_access.drf.CloudflareAccessAuthentication",
        # ...
    ],
}
```

- No token on the request: returns `None`, so other authentication classes run.
- A token that fails verification: `AuthenticationFailed` (403).
- A valid token: the existing active user (same matching rules as login mode)
  becomes `request.user`, and the `AccessIdentity` becomes `request.auth`. No
  matching user: `AuthenticationFailed`.
- Unsafe methods (`POST`, `PUT`, `PATCH`, `DELETE`) from people must pass Django's
  CSRF check, exactly as with DRF's `SessionAuthentication`. The browser sends the
  `CF_Authorization` cookie with requests that other sites trigger too, and
  Cloudflare turns that cookie into the token header, so a valid token alone does
  not show that the user meant the request. Send the `csrftoken` value as
  `X-CSRFToken`, as you would with session authentication. Service tokens are used
  by programs, not browsers, and skip the check; use them for scripts.

The class verifies tokens wherever it is used, independent of `PROTECTED_PATHS`.
The package core never imports DRF.

## Login notifications

There are two opt-ins, and they share one mail:

| You set | You get |
| --- | --- |
| `NOTIFY_EMAILS` | A mail for every new login. |
| `NOTIFY_EMAILS`, `ACCOUNT_ID`, `API_TOKEN` | The same mail, with the seat count in it. |
| `NOTIFY_EMAILS`, `ACCOUNT_ID`, `API_TOKEN`, `NOTIFY_LOGINS: False` | That mail only when the seat count has reached the warning threshold. |

Without `ACCOUNT_ID` and `API_TOKEN` the package never calls the Cloudflare API.
With login mails only:

```python
CLOUDFLARE_ACCESS = {
    # ...
    "NOTIFY_EMAILS": ["you@example.com"],
}
```

The mail goes through Django's mail framework with the mailer named by
`NOTIFY_MAILER` (`MAILERS["default"]` unless you change it). Its timeout is the
mailer's own, so set one in its `OPTIONS` (for SMTP, `"timeout": 10`). It contains the user's email, the
time, when the user logged in, the country claim, the client IP
(`CF-Connecting-IP`, falling back to `REMOTE_ADDR`), the host and the path.

How it behaves:

- **Only on protected paths, only with a valid token.** Denied requests never send
  mail (they are logged instead).
- **Once per login.** Not once per token: see below.
- **Never in the way.** The login check and the mail run on two background threads
  per process, with timeouts. At most 100 jobs wait for them; beyond that a job is
  dropped with a warning. A failure (SMTP down, cache down, Cloudflare unreachable) is
  logged on the `django_cloudflare_access` logger and dropped; the request is
  neither delayed nor failed.
- **Service tokens** are not notified unless `NOTIFY_SERVICE_TOKENS` is `True`.

### One mail per login

Cloudflare hands your site a new token more often than people log in: each Access
application gets its own token, and when an application session runs out while
the login is still valid, Cloudflare silently issues a fresh one. Mailing per token
would therefore mail without a login.

So the first time a token shows up, the package asks Cloudflare when its user
logged in (`https://<team>.cloudflareaccess.com/cdn-cgi/access/get-identity`,
which documents its `iat` as "the timestamp indicating when the user logged in").
Every token issued from one login shares that time, so the package mails once per
login, however many applications or renewed tokens follow. Nothing needs to be
configured in Cloudflare for this.

- Each token is looked up once. Later requests with the same token only hit the
  cache.
- If Cloudflare cannot be asked (network error, timeout), the token's own issue time
  stands in for the login time and the mail says `login time unavailable`. A
  renewed token may then mail again; a login is never missed.
- Logins are remembered for 32 days (Cloudflare's global session lasts one month at
  most), in the cache named by `NOTIFY_CACHE`. Use a cache that all worker
  processes share and that survives restarts, such as the database cache or Redis
  without key eviction. A cache that forgets only means an extra mail. A dummy cache
  forgets everything and mails on every request; check `W009` warns about it.
- The cache holds keyed hashes (HMAC with `SECRET_KEY`) of the user's id and a
  timestamp, nothing else: no token, no email, no plain id. Rotating `SECRET_KEY`
  starts over, which again only means an extra mail.

The seat count is not affected by any of this: seats are counted by Cloudflare
per person across the whole account, and the seat info below reads that count from
Cloudflare's API.

## Seat info in notifications

With a Cloudflare API token, notifications also report the seat count:

```python
import os

CLOUDFLARE_ACCESS = {
    # ...
    "NOTIFY_EMAILS": ["you@example.com"],
    "ACCOUNT_ID": "0123456789abcdef0123456789abcdef",
    "API_TOKEN": os.environ["CLOUDFLARE_ACCESS_API_TOKEN"],
    "SEAT_LIMIT": 50,
    "SEAT_WARNING_THRESHOLD": 0.8,
}
```

Create the token under **My Profile > API Tokens > Create Token > Custom token**
with the single permission **Account > Access: Users > Read**, restricted to your
account. The account ID is shown on the account's overview page in the dashboard.

Seat warnings only, without a mail for every login:

```python
CLOUDFLARE_ACCESS = {
    # ...
    "NOTIFY_EMAILS": ["you@example.com"],
    "NOTIFY_LOGINS": False,
    "ACCOUNT_ID": "0123456789abcdef0123456789abcdef",
    "API_TOKEN": os.environ["CLOUDFLARE_ACCESS_API_TOKEN"],
}
```

For each new login the package calls
`GET /accounts/{account_id}/access/users` (all pages, giving up after 60 seconds;
a count is reused for a minute) and counts users with
`access_seat` or `gateway_seat` set. That is Cloudflare's own account-wide count,
so it is correct however many applications or sites you protect. The mail then says, for example,
`Seats: 12 of 50 used`. From the warning threshold on, the subject gets
`(seats 41/50)` and the body says how many are left; at the limit it says that new
users cannot log in. If the API call fails, the mail says `seats unavailable` and
the failure is logged without the token. With `NOTIFY_LOGINS: False`, the seat
count is still checked for every new login, and the login mail goes out only
from the warning threshold on (`(seats 41/50)` in the subject); below it, or when
the API call fails, nothing is sent and a failure is only logged.

## System checks

With `django_cloudflare_access` in `INSTALLED_APPS`, `manage.py check` validates
the configuration:

| ID | Problem |
| --- | --- |
| `cloudflare_access.E001` | `CLOUDFLARE_ACCESS` is missing or not a dict. |
| `cloudflare_access.E002` | `TEAM_DOMAIN` is missing or not a valid host name. |
| `cloudflare_access.E003` | `AUDIENCE` is missing or not a string / list of strings. |
| `cloudflare_access.E004` | `PROTECTED_PATHS` is malformed, or unset while the admin URL cannot be resolved. |
| `cloudflare_access.E006` | A numeric setting is out of range. |
| `cloudflare_access.E007` | `FORBIDDEN_VIEW` or `USER_LOOKUP` cannot be imported. |
| `cloudflare_access.E008` | `SERVICE_TOKEN_USERS` is not a dict of strings. |
| `cloudflare_access.E009` | A notification setting is malformed, `NOTIFY_CACHE` is not in `CACHES`, or `NOTIFY_MAILER` is not in `MAILERS`. |
| `cloudflare_access.E010` | Only one of `ACCOUNT_ID` and `API_TOKEN` is set. |
| `cloudflare_access.E011` | The login middleware is not after the gate and `AuthenticationMiddleware`. |
| `cloudflare_access.E012` | The login middleware is used without the backend in `AUTHENTICATION_BACKENDS`. |
| `cloudflare_access.E013` | `LOGOUT_THROUGH_ACCESS` is not `True` or `False`. |
| `cloudflare_access.W001` | Unknown keys in `CLOUDFLARE_ACCESS` (typos). |
| `cloudflare_access.W002` | `ENABLED` is `False` while `DEBUG` is `False`. |
| `cloudflare_access.W003` | `TEAM_DOMAIN` does not end in `.cloudflareaccess.com`. |
| `cloudflare_access.W004` | An `AUDIENCE` value does not look like an AUD tag. |
| `cloudflare_access.W005` | `PROTECTED_PATHS` is empty. |
| `cloudflare_access.W006` | The seat count is configured but `NOTIFY_EMAILS` is empty. |
| `cloudflare_access.W007` | The gate middleware is not in `MIDDLEWARE`. |
| `cloudflare_access.W008` | `NOTIFY_LOGINS` is `False` without a seat count, so no mail is ever sent. |
| `cloudflare_access.W009` | `NOTIFY_CACHE` is a dummy cache, so every request mails. |
| `cloudflare_access.W010` | With `--deploy`: `DEFAULT_EXCEPTION_REPORTER_FILTER` does not hide the token header. |
| `cloudflare_access.I001` | Notifications use a per-process memory cache. |

At request time, a configuration that cannot work (no team domain, no audience, an
admin URL that cannot be resolved) raises `ImproperlyConfigured` instead of letting
requests through.

## Local development and tests

There is no Cloudflare in front of `runserver`, so switch the check off locally:

```python
CLOUDFLARE_ACCESS = {
    "ENABLED": env.bool("CLOUDFLARE_ACCESS_ENABLED", default=True),
    # ...
}
```

With `ENABLED` set to `False`, the gate, the login middleware and the DRF class do
nothing. In your own test suite, either disable it the same way or send a token you
sign yourself and patch the key fetch; this package's own tests
(`tests/conftest.py`) show how.

## How verification works

For every request to a protected path:

1. The token is read from the `Cf-Access-Jwt-Assertion` header, which Cloudflare
   adds to every request it proxies. Only if the header is absent is the
   `CF_Authorization` cookie used. An invalid header is not rescued by a valid
   cookie.
2. The token header must say `RS256` and name a key id (`kid`). Other algorithms,
   including `none` and `HS256`, are rejected before any key is looked up.
3. The key comes from your team's key set at
   `https://<team>.cloudflareaccess.com/cdn-cgi/access/certs`. It is fetched once per
   process and cached for `JWKS_CACHE_SECONDS`. A token with a key id the cache does
   not know (Cloudflare rotates its keys) triggers one refetch, at most once per
   `JWKS_MIN_REFRESH_SECONDS`. Only one thread fetches at a time. When a scheduled
   refetch fails, the last key set that worked stays in use for up to one more
   `JWKS_CACHE_SECONDS`, retried every `JWKS_MIN_REFRESH_SECONDS`, so a short
   outage at your team domain does not lock everyone out.
4. The signature, `aud` (one of your AUD tags), `iss` (your team domain), `exp`,
   `nbf` and `iat` are checked with `LEEWAY` seconds of tolerance. `exp`, `iat`,
   `iss` and `aud` must be present. The token must be an application token (`type`
   is `app`) and name a person (`email`) or a service token (`common_name`).
5. Anything that fails, including a key set that cannot be fetched and has no
   recent copy, ends in a 403. Nothing fails open on the protected paths.

Tokens and claims are never logged; denials are logged with a short reason code.

## Caveats

- **Origins reachable around Cloudflare.** See the warning at the top: this package
  protects the configured paths only.
- **Path coverage.** Keep `PROTECTED_PATHS` and the Access application's paths in
  sync (see [Cloudflare setup](#cloudflare-setup)). Static files of the admin
  (under `STATIC_URL`) are not protected, which is usually fine.
- **Clock.** Keep the server's clock synchronized (NTP). `LEEWAY` absorbs small
  differences only.
- **Outgoing HTTPS.** The key set, the login time and the seat count are fetched over HTTPS with
  Python's `urllib`, so the server needs outbound access to Cloudflare and a working
  CA store. The login time and seat calls never follow a redirect, so the user's
  token and your API token go to Cloudflare only.
- **Notifications** may repeat for one login when Cloudflare cannot tell the login
  time, or when the cache forgets (per process, restarted, evicted). See
  [Login notifications](#login-notifications).
- **Async.** The middleware is synchronous; under ASGI, Django runs it in a thread.

## Releasing

For maintainers. Releases are published to PyPI by GitHub Actions with
[Trusted Publishing](https://docs.pypi.org/trusted-publishers/), so no API token is
stored anywhere.

One-time setup:

1. On PyPI, add a pending trusted publisher for the project
   `django-cloudflare-access`: owner `anton2lukas1`, repository
   `django-cloudflare-access`, workflow `release.yml`, environment `pypi`.
2. In the GitHub repository, create the environment `pypi` with a required reviewer
   and a deployment rule that allows only tags matching `v*`, then set the
   repository variable `PYPI_PUBLISHING` to `true`. Until the variable is set, the
   release workflow only builds and checks. The reviewer matters: without it,
   anyone who can push a tag can publish. GitHub's free plans offer required
   reviewers only on public repositories; a private repository on a free plan
   gets the `v*` tag rule but no reviewer, so there everyone with push access
   can publish.

Each release:

1. Set `version` in `pyproject.toml` and rename `## Next` in `CHANGELOG.md` to the
   version, with the date. Merge that to `main`.
2. Tag the merge commit `v<version>` and push the tag. The workflow checks that the
   tag matches the package version, builds, and publishes.

## License

MIT. See [LICENSE](https://github.com/anton2lukas1/django-cloudflare-access/blob/main/LICENSE).

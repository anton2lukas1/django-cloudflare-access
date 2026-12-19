# D18 The default protects every admin site under every language prefix; a per-request URLconf needs `PROTECTED_PATHS`.

Date: 2026-12-19

## Context
The security review of 2026-12-19 (finding 1, high) showed that `reverse("admin:index")` returns only the active language's prefix. With the admin inside `i18n_patterns`, `/en/admin/login/` was denied without a token while `/de/admin/login/` served the login page. Because the gate runs before `LocaleMiddleware`, the active language is whatever the thread's previous request left behind. A second `AdminSite` was not covered either. Lukas, 2026-12-19, on the review: "Fix them here".

## Decision
- With `PROTECTED_PATHS` unset, protect the index path of every `AdminSite` instance (`django.contrib.admin.sites.all_sites`, by namespace), reversed once per language in `LANGUAGES` (under `translation.override`) when the URLconf uses `i18n_patterns`, plus the plain reverse.
- Cache the result per URLconf; clear it when `ROOT_URLCONF`, `LANGUAGES`, `LANGUAGE_CODE` or `USE_I18N` change.
- `request.urlconf` set by a later middleware cannot be seen by the gate: the README says to set `PROTECTED_PATHS` explicitly there.

## Alternatives
- Resolve `path_info` per request and look for the `admin` app name: needs the same per-language loop, because `LocalePrefixPattern` only matches the active language, and costs a resolve per request.
- Iterate `LANGUAGES` always: Django's default `LANGUAGES` has about 100 entries, which would load every translation catalog; only i18n URLconfs need it.

## Revisit
If URLs with translated segments (`gettext_lazy` in `path()`) outside `i18n_patterns` turn up, extend the language loop to them.

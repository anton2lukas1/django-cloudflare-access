# D06 Default protected path is reverse('admin:index') per request; prefix match on path_info; unresolvable admin raises, never fails open.

Date: 2026-12-19

## Context
Lukas's admin lives on secret paths; the default should follow the real admin URL without configuration.

## Decision
`PROTECTED_PATHS=None` resolves `admin:index` on each request (Django caches the resolver) and strips the script prefix. Matching is a literal `startswith` on `request.path_info`; docs say to end prefixes with `/`. If the admin cannot be reversed, raise `ImproperlyConfigured` (and system check E004) rather than protecting nothing.

## Alternatives
Regex patterns or URL names: more power, more ways to misconfigure. Can be added later.

## Amended 2026-12-19
The default covers every admin site and every i18n language prefix. See [D18](D18-admin-paths.md).

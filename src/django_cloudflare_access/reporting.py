"""Keep the Access token out of Django's error reports.

Django masks request headers whose names look secret (``TOKEN``, ``AUTH``,
``HTTP_COOKIE``, ...). ``Cf-Access-Jwt-Assertion`` matches none of them, so an
error page or an ``ADMINS`` mail would show the user's token, which anyone who
reads it can replay until it expires. Use this filter instead::

    DEFAULT_EXCEPTION_REPORTER_FILTER = (
        "django_cloudflare_access.reporting.AccessExceptionReporterFilter"
    )
"""

from __future__ import annotations

import re

from django.views.debug import SafeExceptionReporterFilter


class AccessExceptionReporterFilter(SafeExceptionReporterFilter):
    """Django's filter, plus the ``Cf-Access-Jwt-Assertion`` header."""

    hidden_settings = re.compile(
        SafeExceptionReporterFilter.hidden_settings.pattern + "|JWT_ASSERTION",
        flags=re.IGNORECASE,
    )

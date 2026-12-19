"""The 403 response for requests without a valid Access token."""

from __future__ import annotations

from django.http import HttpRequest, HttpResponse, HttpResponseForbidden
from django.template import loader

from .conf import Config, resolve_callable
from .tokens import AccessDenied


def forbidden(request: HttpRequest, exc: AccessDenied, config: Config) -> HttpResponse:
    """Build the 403 response.

    Precedence: ``FORBIDDEN_VIEW`` (a callable ``(request, reason) -> HttpResponse``),
    then ``FORBIDDEN_TEMPLATE`` (rendered with ``reason`` in the context), then a
    plain-text "Forbidden". The default response deliberately says nothing
    about why, so it gives a prober nothing to work with.
    """
    view = resolve_callable(config.forbidden_view)
    if view is not None:
        response: HttpResponse = view(request, exc.reason)
        return response
    if config.forbidden_template:
        content = loader.render_to_string(
            config.forbidden_template, {"reason": exc.reason}, request=request
        )
        return HttpResponseForbidden(content)
    return HttpResponseForbidden("Forbidden", content_type="text/plain; charset=utf-8")

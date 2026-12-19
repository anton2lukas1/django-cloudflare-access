"""The package's outgoing HTTPS requests, which carry credentials.

Redirects are refused rather than followed: urllib would copy every header,
the ``Cookie`` with the user's token or the ``Authorization`` with the API
token included, to whatever host the redirect names, and would allow a step
down to plain http.
"""

from __future__ import annotations

import json
import urllib.request
from typing import Any
from urllib.parse import urlsplit

from . import __version__

#: Cloudflare's answers are a few KB; refuse anything much larger.
MAX_RESPONSE_BYTES = 1_000_000


class RedirectRefused(Exception):
    """The server answered with a redirect, which is never followed."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        raise RedirectRefused


_opener = urllib.request.build_opener(_NoRedirect)


def get_json(url: str, headers: dict[str, str], timeout: float) -> Any:
    """GET ``url`` over https and parse the JSON answer. Never follows a redirect."""
    if urlsplit(url).scheme != "https":
        raise ValueError("only https URLs are allowed")
    request = urllib.request.Request(  # noqa: S310 - https checked above
        url,
        headers={
            **headers,
            "Accept": "application/json",
            "User-Agent": f"django-cloudflare-access/{__version__}",
        },
    )
    with _opener.open(request, timeout=timeout) as response:
        body = response.read(MAX_RESPONSE_BYTES + 1)
    if len(body) > MAX_RESPONSE_BYTES:
        raise ValueError("answer too large")
    return json.loads(body)

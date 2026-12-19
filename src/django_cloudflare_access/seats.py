"""Count Zero Trust seats in use through the Cloudflare API.

Optional: used by the login notification mail when ``ACCOUNT_ID`` and
``API_TOKEN`` are set. The token needs the "Access: Users Read" permission.
"""

from __future__ import annotations

import math
import threading
import time
from dataclasses import dataclass
from typing import Any

from ._http import get_json
from .conf import Config

API_BASE = "https://api.cloudflare.com/client/v4"
PER_PAGE = 50
MAX_PAGES = 200
#: The whole count gives up after this long, however many pages are left.
MAX_TOTAL_SECONDS = 60
#: A count is reused for this long, so a burst of logins asks the API once.
REUSE_SECONDS = 60

_recent: dict[tuple[str, int, float], tuple[float, SeatUsage]] = {}
_recent_lock = threading.Lock()


class SeatInfoError(Exception):
    """The seat count could not be fetched. The message never contains the token."""


@dataclass(frozen=True)
class SeatUsage:
    used: int
    limit: int
    warning_threshold: float

    @property
    def warn_at(self) -> int:
        """The seat count from which the mail warns."""
        return max(1, math.ceil(self.limit * self.warning_threshold))

    @property
    def warning(self) -> bool:
        return self.used >= self.warn_at

    def __str__(self) -> str:
        text = f"{self.used} of {self.limit} used"
        if self.used >= self.limit:
            return f"{text} - LIMIT REACHED: new users cannot log in"
        if self.warning:
            return f"{text} - WARNING: {self.limit - self.used} left"
        return text


def _get(url: str, token: str, timeout: float) -> Any:
    return get_json(url, {"Authorization": f"Bearer {token}"}, timeout)


def _uses_seat(user: Any) -> bool:
    return isinstance(user, dict) and bool(user.get("access_seat") or user.get("gateway_seat"))


def clear_recent() -> None:
    """Forget reused seat counts. Meant for tests."""
    with _recent_lock:
        _recent.clear()


def fetch_seat_usage(config: Config) -> SeatUsage:
    """Count users holding an Access or Gateway seat. Raises :class:`SeatInfoError`.

    One count at a time per process; a count younger than
    :data:`REUSE_SECONDS` is reused.
    """
    if not config.account_id or not config.api_token:
        raise SeatInfoError("ACCOUNT_ID and API_TOKEN are not set")
    key = (config.account_id, config.seat_limit, config.seat_warning_threshold)
    with _recent_lock:
        recent = _recent.get(key)
        if recent is not None and time.monotonic() - recent[0] < REUSE_SECONDS:
            return recent[1]
        usage = _count(config)
        _recent[key] = (time.monotonic(), usage)
        return usage


def _count(config: Config) -> SeatUsage:
    token = config.api_token or ""
    deadline = time.monotonic() + MAX_TOTAL_SECONDS
    used = 0
    page = 1
    try:
        while True:
            if time.monotonic() > deadline:
                raise SeatInfoError("counting took too long")
            url = (
                f"{API_BASE}/accounts/{config.account_id}/access/users"
                f"?page={page}&per_page={PER_PAGE}"
            )
            data = _get(url, token, config.seat_api_timeout)
            if not isinstance(data, dict) or not data.get("success"):
                raise SeatInfoError("Cloudflare API answered without success")
            result = data.get("result") or []
            if not isinstance(result, list):
                raise SeatInfoError("Cloudflare API answered with an unexpected result")
            used += sum(1 for user in result if _uses_seat(user))
            info = data.get("result_info") or {}
            total_pages = info.get("total_pages") if isinstance(info, dict) else None
            if not result or not isinstance(total_pages, int) or page >= total_pages:
                break
            page += 1
            if page > MAX_PAGES:
                raise SeatInfoError("too many pages of users")
    except SeatInfoError:
        raise
    except Exception as exc:
        # urllib errors, timeouts, invalid JSON. Only the type is kept, so a
        # message can never echo request headers.
        raise SeatInfoError(type(exc).__name__) from None
    return SeatUsage(
        used=used, limit=config.seat_limit, warning_threshold=config.seat_warning_threshold
    )

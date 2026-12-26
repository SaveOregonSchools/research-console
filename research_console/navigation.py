"""Short-lived, process-local links to immutable search results."""

from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from secrets import token_urlsafe
from threading import Lock
from time import monotonic


@dataclass(frozen=True)
class _Entry:
    binding: tuple
    value: object
    expires: float


class Navigation:
    """Keep a bounded history. Only the caller's current binding can reopen it."""

    def __init__(self, clock: Callable[[], float] = monotonic):
        self._clock = clock
        self._entries: OrderedDict[str, _Entry] = OrderedDict()
        self._lock = Lock()

    def save(self, binding: tuple, value: object) -> str:
        """Accept an immutable scope and snapshot. The token carries no data."""
        with self._lock:
            now = self._clock()
            # Fixed lifetimes put the earliest expiry first, even after reads.
            while self._entries and (
                len(self._entries) >= 128 or next(iter(self._entries.values())).expires <= now
            ):
                self._entries.popitem(last=False)
            token = token_urlsafe(32)
            self._entries[token] = _Entry(binding, value, now + 30 * 60)
            return token

    def read(self, token: str, binding: tuple) -> object | None:
        """Back navigation neither consumes a result nor renews its lifetime."""
        with self._lock:
            entry = self._entries.get(token)
            if entry is None or entry.expires <= self._clock() or entry.binding != binding:
                return None
            return entry.value

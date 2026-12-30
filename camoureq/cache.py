"""Clearances kept per (site, exit IP): a cookie is bound to the address it was earned from."""

from __future__ import annotations

import threading
import time

from .solver import Solution


class ClearanceCache:
    """Thread-safe; share one between sessions that use the same proxy to share their solves."""

    def __init__(self) -> None:
        self._entries: dict[tuple[str, str], Solution] = {}
        self._lock = threading.Lock()

    def get(self, site: str, exit_ip: str) -> Solution | None:
        with self._lock:
            found = self._entries.get((site, exit_ip))
            if found is not None and found.expires is not None and found.expires <= time.time():
                del self._entries[(site, exit_ip)]
                return None
            return found

    def put(self, site: str, solution: Solution) -> None:
        with self._lock:
            self._entries[(site, solution.exit_ip)] = solution

    def drop(self, site: str, exit_ip: str) -> None:
        with self._lock:
            self._entries.pop((site, exit_ip), None)

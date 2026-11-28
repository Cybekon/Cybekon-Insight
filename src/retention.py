from collections.abc import Callable
from datetime import datetime, timedelta
from time import monotonic

from src import correlation


DEFAULT_RETENTION_DAYS = 7
MAX_RETENTION_DAYS = 365
RETENTION_BATCH_SIZE = 500
_MAINTENANCE_INTERVAL = 60
_BACKLOG_INTERVAL = 1


class RetentionMaintenance:
    """Pace one bounded SQLite cleanup batch at a time."""

    def __init__(self, days: int, purge: Callable[[datetime], int]):
        if type(days) is not int or not 1 <= days <= MAX_RETENTION_DAYS:
            raise ValueError("Invalid event retention period.")
        self._age = timedelta(days=days)
        self._purge = purge
        self._next_run: float | None = None

    def run_if_due(self) -> None:
        now = monotonic()
        if self._next_run is not None and now < self._next_run:
            return
        count = self._purge(correlation.utc_now() - self._age)
        interval = _BACKLOG_INTERVAL if count == RETENTION_BATCH_SIZE else _MAINTENANCE_INTERVAL
        self._next_run = monotonic() + interval
        if count:
            print(f"[STORAGE] Removed {count} expired observations.")

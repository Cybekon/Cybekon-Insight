from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from src.events import DetectionEvent


WINDOW_MINUTES = 5


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class ThresholdDecision:
    count: int
    threshold: int

    @property
    def reached(self) -> bool:
        return self.count >= self.threshold


def correlate(
    event: DetectionEvent,
    threshold: int,
    record_and_count: Callable[[DetectionEvent, datetime, datetime], int],
) -> ThresholdDecision:
    ingested_at = utc_now()
    window_start = ingested_at - timedelta(minutes=WINDOW_MINUTES)
    count = record_and_count(event, ingested_at, window_start)
    return ThresholdDecision(count, threshold)

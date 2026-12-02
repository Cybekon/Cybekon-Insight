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


def ingestion_window() -> tuple[datetime, datetime]:
    ingested_at = utc_now()
    return ingested_at, ingested_at - timedelta(minutes=WINDOW_MINUTES)


def correlate(
    event: DetectionEvent,
    threshold: int,
    record_and_count: Callable[[DetectionEvent, datetime, datetime], int],
) -> ThresholdDecision:
    ingested_at, window_start = ingestion_window()
    count = record_and_count(event, ingested_at, window_start)
    return ThresholdDecision(count, threshold)

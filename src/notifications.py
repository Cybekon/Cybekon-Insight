from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import TYPE_CHECKING

from src import correlation


if TYPE_CHECKING:
    from src.notification_store import NotificationStore


class EnqueueOutcome(Enum):
    QUEUED = "queued"
    COOLDOWN = "cooldown"
    CAPACITY = "capacity"
    STORAGE_FAILURE = "storage_failure"


def should_queue(count: int, threshold: int | None) -> bool:
    """A missing threshold disables queueing. Counts above it do not re-alert."""
    return threshold is not None and count == threshold


class DeliveryState(str, Enum):
    PENDING = "pending"
    ATTEMPTED = "attempted"
    RETRYABLE_FAILURE = "retryable_failure"
    PROVIDER_ACCEPTED = "provider_accepted"
    PERMANENT_FAILURE = "permanent_failure"
    UNCERTAIN = "uncertain"


class TransportResult(Enum):
    """Only fixed categories cross the transport boundary."""

    ACCEPTED = "accepted"
    UNAVAILABLE = "provider_unavailable"
    RATE_LIMITED = "rate_limited"
    REJECTED = "provider_rejected"
    UNCERTAIN = "transport_outcome_unknown"


@dataclass(frozen=True)
class NotificationPayload:
    notification_id: int
    rule_family: str
    observation_count: int
    window_seconds: int
    ingested_at: datetime


def dispatch_once(
    store: "NotificationStore",
    transport: Callable[[NotificationPayload], TransportResult],
    *,
    stop_requested: Callable[[], bool] = lambda: False,
    clock: Callable[[], datetime] = correlation.utc_now,
) -> DeliveryState | None:
    """Attempt at most one due intent. Run from a separate delivery context."""
    if stop_requested():
        return None
    attempt = store.claim(clock())
    if attempt is None:
        return None

    # The claim has committed and its SQLite connection is closed.
    try:
        result = transport(attempt.payload)
    except Exception:
        result = TransportResult.UNCERTAIN
    if not isinstance(result, TransportResult):
        result = TransportResult.UNCERTAIN
    return store.finish(attempt, result, clock())

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from threading import Event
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
    AUTHENTICATION_FAILED = "authentication_failed"
    TLS_FAILED = "tls_validation_failed"
    INVALID_PAYLOAD = "invalid_notification_payload"
    INVALID_RESPONSE = "invalid_provider_response"
    RETRY_AFTER_EXCEEDS_LIMIT = "retry_after_exceeds_limit"
    UNCERTAIN = "transport_outcome_unknown"


MAX_PROVIDER_RETRY_SECONDS = 900
_DELIVERY_POLL_SECONDS = 1


@dataclass(frozen=True)
class TransportOutcome:
    result: TransportResult
    retry_after_seconds: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.result, TransportResult):
            raise ValueError("Invalid transport result.")
        delay = self.retry_after_seconds
        if delay is not None and (
            self.result != TransportResult.RATE_LIMITED
            or type(delay) is not int
            or not 1 <= delay <= MAX_PROVIDER_RETRY_SECONDS
        ):
            raise ValueError("Invalid transport retry interval.")


@dataclass(frozen=True)
class NotificationPayload:
    notification_id: int
    rule_family: str
    observation_count: int
    window_seconds: int
    ingested_at: datetime


Transport = Callable[[NotificationPayload], TransportResult | TransportOutcome]


def dispatch_once(
    store: "NotificationStore",
    transport: Transport,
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
    if not isinstance(result, TransportOutcome):
        category = result if isinstance(result, TransportResult) else TransportResult.UNCERTAIN
        result = TransportOutcome(category)
    return store.finish(attempt, result.result, clock(), retry_after_seconds=result.retry_after_seconds)


def run_delivery(
    store: "NotificationStore",
    transport: Transport,
    stop: Event,
    *,
    clock: Callable[[], datetime] = correlation.utc_now,
) -> None:
    """Run in the sole delivery owner's context after any previous owner has exited."""
    if stop.is_set():
        return
    store.recover_interrupted(clock())
    while not stop.is_set():
        dispatch_once(store, transport, stop_requested=stop.is_set, clock=clock)
        stop.wait(_DELIVERY_POLL_SECONDS)

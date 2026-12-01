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
    DISABLED = "disabled"
    THRESHOLD_INELIGIBLE = "threshold_ineligible"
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
    WORKER_UNAVAILABLE = "delivery_worker_unavailable"
    WORKER_INTERRUPTED = "delivery_worker_interrupted"
    DEADLINE_EXCEEDED = "delivery_deadline_exceeded"
    UNCERTAIN = "transport_outcome_unknown"


MAX_PROVIDER_RETRY_SECONDS = 900
MAX_PROVIDER_PAUSE_SECONDS = 30 * 24 * 60 * 60
_DELIVERY_POLL_SECONDS = 1


@dataclass(frozen=True)
class TransportOutcome:
    result: TransportResult
    retry_after_seconds: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.result, TransportResult):
            raise ValueError("Invalid transport result.")
        delay = self.retry_after_seconds
        if delay is None:
            return
        if type(delay) is not int:
            raise ValueError("Invalid transport retry interval.")
        valid_retry = self.result == TransportResult.RATE_LIMITED and 1 <= delay <= MAX_PROVIDER_RETRY_SECONDS
        valid_pause = (
            self.result == TransportResult.RETRY_AFTER_EXCEEDS_LIMIT
            and MAX_PROVIDER_RETRY_SECONDS < delay <= MAX_PROVIDER_PAUSE_SECONDS
        )
        if not (valid_retry or valid_pause):
            raise ValueError("Invalid transport retry interval.")


@dataclass(frozen=True)
class NotificationPayload:
    notification_id: int
    rule_family: str
    observation_count: int
    window_seconds: int
    ingested_at: datetime


Transport = Callable[[NotificationPayload], TransportResult | TransportOutcome]


def transport_outcome(result: object) -> TransportOutcome:
    if isinstance(result, TransportOutcome):
        return result
    category = result if isinstance(result, TransportResult) else TransportResult.UNCERTAIN
    return TransportOutcome(category)


def dispatch_once(
    store: "NotificationStore",
    transport: Transport,
    *,
    stop_requested: Callable[[], bool] = lambda: False,
    clock: Callable[[], datetime] = correlation.utc_now,
) -> DeliveryState | None:
    """Attempt one due intent with exclusive ownership for the call."""
    if stop_requested():
        return None
    with store.delivery_ownership():
        return _dispatch_once(store, transport, stop_requested, clock)


def _dispatch_once(
    store: "NotificationStore", transport: Transport, stop_requested: Callable[[], bool],
    clock: Callable[[], datetime],
) -> DeliveryState | None:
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
    outcome = transport_outcome(result)
    return store.finish(attempt, outcome.result, clock(), retry_after_seconds=outcome.retry_after_seconds)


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
    with store.delivery_ownership():
        store._recover_interrupted(clock())
        while not stop.is_set():
            _dispatch_once(store, transport, stop.is_set, clock)
            stop.wait(_DELIVERY_POLL_SECONDS)

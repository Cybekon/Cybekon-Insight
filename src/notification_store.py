import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from time import monotonic

from . import correlation
from .delivery_lock import delivery_lock
from .notifications import (
    DeliveryState, EnqueueOutcome, NotificationPayload, TransportOutcome, TransportResult,
)
from .provider_control import (
    HoldControlError, HoldReason, HoldRelease, ProviderStatus, extend_pause,
    prepare_provider_schema, read_provider_status, release_hold, set_hold, valid_hold_id,
)
from .publication_guard import track_publication_keys
from .sqlite_state import StorageSchemaError, run_sqlite, utc_text


MAX_PENDING = 256
MAX_RECORDS = 8192
PENDING_AGE = timedelta(days=1)
OUTCOME_AGE = timedelta(days=7)
RETRY_DELAYS = (timedelta(seconds=30), timedelta(minutes=2))
MAX_ATTEMPTS = len(RETRY_DELAYS) + 1
MAINTENANCE_BATCH = 100
_NONTERMINAL = "('pending', 'retryable_failure', 'attempted')"
_DUE_STATES = "('pending', 'retryable_failure')"
_TERMINAL = "('provider_accepted', 'permanent_failure', 'uncertain')"
_COUNTER_LIMIT = (1 << 63) - 1

_COLUMNS = {
    "id": ("INTEGER", 1),
    "observation_id": ("INTEGER", 0),
    "rule_family": ("TEXT", 0),
    "observation_count": ("INTEGER", 0),
    "window_seconds": ("INTEGER", 0),
    "created_at": ("TEXT", 0),
    "state": ("TEXT", 0),
    "attempts": ("INTEGER", 0),
    "next_attempt_at": ("TEXT", 0),
    "updated_at": ("TEXT", 0),
    "failure_category": ("TEXT", 0),
}
_INDEXES = {
    "notifications_family_idx": "(rule_family, created_at)",
    "notifications_due_idx": "(state, next_attempt_at, id)",
    "notifications_age_idx": "(state, updated_at, id)",
}


def prepare_notification_schema(connection: sqlite3.Connection, *, create: bool) -> None:
    if create:
        connection.execute(f"""
            CREATE TABLE IF NOT EXISTS notification_intents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                observation_id INTEGER NOT NULL,
                rule_family TEXT NOT NULL,
                observation_count INTEGER NOT NULL CHECK (observation_count > 0),
                window_seconds INTEGER NOT NULL CHECK (window_seconds > 0),
                created_at TEXT NOT NULL,
                state TEXT NOT NULL CHECK (state IN {_NONTERMINAL} OR state IN {_TERMINAL}),
                attempts INTEGER NOT NULL CHECK (attempts BETWEEN 0 AND {MAX_ATTEMPTS}),
                next_attempt_at TEXT,
                updated_at TEXT NOT NULL,
                failure_category TEXT
            )
        """)
        for name, columns in _INDEXES.items():
            connection.execute(f"CREATE INDEX IF NOT EXISTS {name} ON notification_intents {columns}")

    columns = {
        row[1]: (row[2].upper(), row[5])
        for row in connection.execute("PRAGMA table_info(notification_intents)")
    }
    indexes = {row[1] for row in connection.execute("PRAGMA index_list(notification_intents)")}
    if (
        columns != _COLUMNS or not _INDEXES.keys() <= indexes
        or connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'notification_intents'"
        ).fetchone()
    ):
        raise StorageSchemaError("SQLite state has an unrecognized notification schema.")


def enqueue(
    connection: sqlite3.Connection,
    *,
    observation_id: int,
    family: str,
    count: int,
    since: str,
    created: str,
    window_seconds: int,
) -> EnqueueOutcome:
    """Queue in the caller's observation transaction, with a per-family cooldown."""
    recent = connection.execute(
        "SELECT 1 FROM notification_intents WHERE rule_family = ? AND created_at > ? LIMIT 1",
        (family, since),
    ).fetchone()
    if recent is not None:
        return EnqueueOutcome.COOLDOWN
    total, pending = connection.execute(f"""
        SELECT COUNT(*), COUNT(CASE WHEN state IN {_NONTERMINAL} THEN 1 END)
        FROM notification_intents
    """).fetchone()
    if total >= MAX_RECORDS or pending >= MAX_PENDING:
        return EnqueueOutcome.CAPACITY
    connection.execute("""
        INSERT INTO notification_intents (
            observation_id, rule_family, observation_count, window_seconds,
            created_at, state, attempts, next_attempt_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, 'pending', 0, ?, ?)
    """, (observation_id, family, count, window_seconds, created, created, created))
    return EnqueueOutcome.QUEUED


@dataclass(frozen=True)
class Attempt:
    payload: NotificationPayload
    number: int


@dataclass(frozen=True)
class NotificationHealth:
    states: tuple[tuple[str, int], ...]
    expired: int
    saturated: bool
    provider_pause_until: str | None
    provider_hold: bool
    provider_hold_reason: str | None
    admission_counts: tuple[tuple[str, int], ...]


class NotificationStore:
    """Share the monitor database through short, independent transactions."""

    def __init__(self, path: Path, *, read_only: bool = False):
        self._uri = path.as_uri() + ("?mode=ro" if read_only else "?mode=rw")
        self._owner_lock = path.with_name(path.name + ".delivery-owner.lock")
        self.worker_lock = path.with_name(path.name + ".delivery-worker.lock")
        self._next_maintenance = 0.0
        self._maintenance_failed = False
        self._admission_counts: dict[EnqueueOutcome, int] = {}
        self._last_health: NotificationHealth | None = None
        self._health_failed = False

    @contextmanager
    def delivery_ownership(self) -> Iterator[None]:
        with delivery_lock(self._owner_lock):
            # A prior owner's worker may still be unwinding after owner exit.
            with delivery_lock(self.worker_lock):
                pass
            yield

    def claim(self, now: datetime) -> Attempt | None:
        instant = utc_text(now)
        cutoff = utc_text(now - PENDING_AGE)

        def claim_due(connection: sqlite3.Connection) -> Attempt | None:
            provider = read_provider_status(connection, instant)
            if provider.invalid or provider.hold is not None or provider.pause_until is not None:
                return None
            row = connection.execute(f"""
                SELECT id, rule_family, observation_count, window_seconds, created_at, attempts
                FROM notification_intents
                WHERE state IN {_DUE_STATES} AND next_attempt_at <= ? AND created_at > ?
                  AND NOT EXISTS (
                      SELECT 1 FROM notification_intents WHERE state = 'attempted'
                  )
                ORDER BY next_attempt_at, id LIMIT 1
            """, (instant, cutoff)).fetchone()
            if row is None:
                return None
            identifier, family, count, window, created, attempts = row
            connection.execute("""
                UPDATE notification_intents
                SET state = 'attempted', attempts = attempts + 1, next_attempt_at = NULL,
                    failure_category = NULL, updated_at = ?
                WHERE id = ?
            """, (instant, identifier))
            payload = NotificationPayload(identifier, family, count, window, datetime.fromisoformat(created))
            return Attempt(payload, attempts + 1)

        return run_sqlite(self._uri, "notification claim", claim_due, write=True)

    def finish(
        self, attempt: Attempt, result: TransportResult, now: datetime,
        *, retry_after_seconds: int | None = None,
    ) -> DeliveryState:
        TransportOutcome(result, retry_after_seconds)
        retry_at = None
        category = result.value
        backoff = RETRY_DELAYS[min(attempt.number - 1, len(RETRY_DELAYS) - 1)]
        if retry_after_seconds is not None:
            backoff = max(backoff, timedelta(seconds=retry_after_seconds))
        if result == TransportResult.ACCEPTED:
            state = DeliveryState.PROVIDER_ACCEPTED
            category = None
        elif result in (
            TransportResult.UNCERTAIN, TransportResult.INVALID_RESPONSE,
            TransportResult.DEADLINE_EXCEEDED, TransportResult.WORKER_INTERRUPTED,
        ):
            state = DeliveryState.UNCERTAIN
        elif result not in (TransportResult.UNAVAILABLE, TransportResult.RATE_LIMITED, TransportResult.WORKER_UNAVAILABLE):
            state = DeliveryState.PERMANENT_FAILURE
        elif attempt.number == MAX_ATTEMPTS:
            state = DeliveryState.PERMANENT_FAILURE
            category = "retry_budget_exhausted"
        else:
            state = DeliveryState.RETRYABLE_FAILURE
            retry_at = utc_text(now + backoff)

        def finish_attempt(connection: sqlite3.Connection) -> None:
            updated = connection.execute("""
                UPDATE notification_intents
                SET state = ?, failure_category = ?, next_attempt_at = ?, updated_at = ?
                WHERE id = ? AND state = 'attempted' AND attempts = ?
            """, (state.value, category, retry_at, utc_text(now), attempt.payload.notification_id, attempt.number))
            if updated.rowcount != 1:
                raise StorageSchemaError("The notification attempt is no longer active.")
            if result == TransportResult.RATE_LIMITED or (
                result == TransportResult.RETRY_AFTER_EXCEEDS_LIMIT and retry_after_seconds is not None
            ):
                extend_pause(connection, utc_text(now + backoff))
            elif result == TransportResult.RETRY_AFTER_EXCEEDS_LIMIT:
                set_hold(connection, HoldReason.OVERLONG_INTERVAL)
            elif result in (
                TransportResult.DEADLINE_EXCEEDED, TransportResult.WORKER_INTERRUPTED,
            ):
                set_hold(connection, HoldReason.UNCERTAIN_OUTCOME)

        run_sqlite(self._uri, "notification outcome", finish_attempt, write=True)
        return state

    def recover_interrupted(self, now: datetime) -> int:
        """Recover abandoned claims while excluding delivery owners and workers."""
        with self.delivery_ownership():
            return self._recover_interrupted(now)

    def _recover_interrupted(self, now: datetime) -> int:
        def recover(connection: sqlite3.Connection) -> int:
            instant = utc_text(now)
            if read_provider_status(connection, instant).invalid:
                raise HoldControlError("Provider control state is invalid. Preserve the state for repair.")
            recovered = connection.execute("""
                UPDATE notification_intents
                SET state = 'uncertain', failure_category = 'interrupted_attempt', updated_at = ?
                WHERE state = 'attempted'
            """, (instant,)).rowcount
            if recovered:
                # The lost outcome could have been a rate limit whose interval never committed.
                set_hold(connection, HoldReason.ABANDONED_ATTEMPT)
            return recovered

        return run_sqlite(self._uri, "notification recovery", recover, write=True)

    def validate_control_schema(self, version: int) -> None:
        def validate(connection: sqlite3.Connection) -> None:
            connection.execute("BEGIN")
            if connection.execute("PRAGMA user_version").fetchone()[0] != version:
                raise StorageSchemaError("Notification controls require the current state schema.")
            prepare_notification_schema(connection, create=False)
            prepare_provider_schema(connection, create=False)

        run_sqlite(self._uri, "notification control validation", validate)

    @staticmethod
    def _active_claim(connection: sqlite3.Connection) -> bool:
        return connection.execute(
            "SELECT 1 FROM notification_intents WHERE state = 'attempted' LIMIT 1"
        ).fetchone() is not None

    def operator_status(self, now: datetime) -> tuple[ProviderStatus, bool]:
        def inspect(connection: sqlite3.Connection) -> tuple[ProviderStatus, bool]:
            connection.execute("BEGIN")
            return read_provider_status(connection, utc_text(now)), self._active_claim(connection)

        return run_sqlite(self._uri, "notification control status", inspect)

    def release_operator_hold(
        self, now: datetime, expected_hold_id: str, *, confirm_provider_clear: bool,
    ) -> HoldRelease:
        if confirm_provider_clear is not True or not valid_hold_id(expected_hold_id):
            raise HoldControlError("Hold release requires a reviewed hold identifier and provider-clear confirmation.")

        def release(connection: sqlite3.Connection) -> HoldRelease:
            if self._active_claim(connection):
                raise HoldControlError("An attempted intent remains. Recover abandoned delivery before release.")
            return release_hold(connection, utc_text(now), expected_hold_id)

        with self.delivery_ownership(), delivery_lock(self.worker_lock):
            return run_sqlite(self._uri, "release notification hold", release, write=True)

    def maintain(self, now: datetime) -> tuple[int, int]:
        """Expire stale work explicitly and remove a bounded batch of old outcomes."""
        cutoff = utc_text(now - PENDING_AGE)
        obsolete = utc_text(now - OUTCOME_AGE)

        def maintain_queue(connection: sqlite3.Connection) -> tuple[int, int]:
            expiring = f"""
                SELECT id FROM notification_intents
                WHERE state IN {_DUE_STATES} AND created_at <= ?
                ORDER BY created_at, id LIMIT ?
            """
            track_publication_keys(connection, "notifications", expiring, (cutoff, MAINTENANCE_BATCH))
            expired = connection.execute(f"""
                UPDATE notification_intents
                SET state = 'permanent_failure', failure_category = 'expired',
                    updated_at = ?, next_attempt_at = NULL
                WHERE id IN ({expiring})
            """, (utc_text(now), cutoff, MAINTENANCE_BATCH)).rowcount
            deleting = f"""
                SELECT id FROM notification_intents
                WHERE state IN {_TERMINAL} AND updated_at < ?
                ORDER BY updated_at, id LIMIT ?
            """
            track_publication_keys(connection, "notifications", deleting, (obsolete, MAINTENANCE_BATCH))
            removed = connection.execute(f"""
                DELETE FROM notification_intents WHERE id IN ({deleting})
            """, (obsolete, MAINTENANCE_BATCH)).rowcount
            return expired, removed

        return run_sqlite(self._uri, "notification maintenance", maintain_queue, write=True,
                          publication_kind="maintenance")

    def maintain_if_due(self) -> bool:
        tick = monotonic()
        if tick < self._next_maintenance:
            return False
        self._next_maintenance = tick + 60
        try:
            expired, _ = self.maintain(correlation.utc_now())
        except sqlite3.Error:
            if not self._maintenance_failed:
                print("[NOTIFICATION] Degraded: local queue maintenance failed.")
            self._maintenance_failed = True
        else:
            self._maintenance_failed = False
            if expired:
                print(f"[NOTIFICATION] Marked {expired} stale intents as expired.")
        return True

    def note_admission(self, decision: EnqueueOutcome) -> None:
        self._admission_counts[decision] = min(self._admission_counts.get(decision, 0) + 1, _COUNTER_LIMIT)

    def health(self, now: datetime) -> NotificationHealth:
        """Read a consistent local queue snapshot. This does not probe a provider."""
        instant = utc_text(now)

        def snapshot(connection: sqlite3.Connection) -> NotificationHealth:
            connection.execute("BEGIN")
            rows = connection.execute("""
                SELECT state, COUNT(*), SUM(CASE WHEN failure_category = 'expired' THEN 1 ELSE 0 END)
                FROM notification_intents GROUP BY state
            """).fetchall()
            states = {state: count for state, count, _ in rows}
            total = sum(states.values())
            pending = sum(states.get(state.value, 0) for state in (
                DeliveryState.PENDING, DeliveryState.RETRYABLE_FAILURE, DeliveryState.ATTEMPTED,
            ))
            provider = read_provider_status(connection, instant)
            reason = "invalid_state" if provider.invalid else None
            if provider.hold is not None:
                reason = provider.hold.reason.value
            return NotificationHealth(
                states=tuple((state.value, states.get(state.value, 0)) for state in DeliveryState),
                expired=sum(row[2] for row in rows),
                saturated=total >= MAX_RECORDS or pending >= MAX_PENDING,
                provider_pause_until=provider.pause_until,
                provider_hold=provider.hold is not None or provider.invalid,
                provider_hold_reason=reason,
                admission_counts=tuple(
                    (outcome.value, self._admission_counts.get(outcome, 0)) for outcome in EnqueueOutcome
                ),
            )

        return run_sqlite(self._uri, "notification health", snapshot)

    def report_monitor_health(self, mode: str) -> None:
        try:
            health = self.health(correlation.utc_now())
        except sqlite3.Error:
            if not self._health_failed:
                print("[NOTIFICATION] Local health unavailable.")
            self._health_failed = True
            return
        if health == self._last_health and not self._health_failed:
            return
        self._last_health = health
        self._health_failed = False
        provider = "operator_hold" if health.provider_hold else health.provider_pause_until or "no_recorded_pause"
        counts = " ".join(f"{key}={value}" for key, value in health.states)
        admission = " ".join(f"{key}={value}" for key, value in health.admission_counts)
        print(
            f"[NOTIFICATION] Local health mode={mode} delivery=unavailable_in_monitor "
            f"saturated={str(health.saturated).lower()} provider_throttle={provider} "
            f"hold_reason={health.provider_hold_reason or 'none'} "
            f"expired={health.expired} {counts} | admission {admission}"
        )

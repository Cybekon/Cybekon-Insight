import os
import sqlite3
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from .checkpoints import Checkpoint, CheckpointError, Progress
from .correlation import ThresholdDecision
from .events import DetectionEvent
from .notification_store import NotificationStore, enqueue, prepare_notification_schema
from .notifications import EnqueueOutcome, should_queue
from .provider_control import prepare_provider_schema
from .response_evidence import (
    EvidenceDisposition, ResponseEvidenceMaintenance, ResponseResult, prepare_response_schema, record_response,
)
from .response_policy import ResponsePolicy
from .retention import RETENTION_BATCH_SIZE
from .publication_guard import track_publication_keys
from .sqlite_state import StorageSchemaError, prepare_state, run_sqlite, utc_text


SCHEMA_VERSION = 5
STATE_FILENAME = "security_events.db"
_CORRELATION_COLUMNS = ("rule_family", "log_source", "event_time")
_ALERT_COLUMNS = {
    "id": ("INTEGER", 1),
    "timestamp": ("TEXT", 0),
    "rule_name": ("TEXT", 0),
    "ip_address": ("TEXT", 0),
    "message": ("TEXT", 0),
}
_CHECKPOINT_COLUMNS = {
    "slot": ("INTEGER", 1),
    "source": ("TEXT", 0),
    "identity": ("TEXT", 0),
    "generation": ("TEXT", 0),
    "byte_offset": ("INTEGER", 0),
    "anchor": ("TEXT", 0),
    "skip_fragment": ("INTEGER", 0),
    "version": ("INTEGER", 0),
}
_COUNT_CORRELATED = """
    SELECT COUNT(*)
    FROM alerts
    WHERE ip_address = ? AND rule_family = ?
      AND timestamp > ? AND timestamp <= ?
"""
_READ_CHECKPOINT = """
    SELECT source, identity, generation, byte_offset, anchor, skip_fragment, version
    FROM log_checkpoint WHERE slot = 1
"""
_INSERT_CHECKPOINT = """
    INSERT INTO log_checkpoint (
        slot, source, identity, generation, byte_offset, anchor, skip_fragment, version
    ) VALUES (1, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(slot) DO NOTHING
"""
_UPDATE_CHECKPOINT = """
    UPDATE log_checkpoint SET
        source = ?, identity = ?, generation = ?, byte_offset = ?, anchor = ?,
        skip_fragment = ?, version = ?
    WHERE slot = 1 AND source = ? AND identity = ? AND generation = ?
      AND byte_offset = ? AND anchor = ? AND skip_fragment = ? AND version = ?
"""
# Normalize historical UTC encodings without losing microsecond precision.
_RETENTION_KEY = """
    CASE WHEN typeof(timestamp) = 'text'
          AND substr(timestamp, 1, 19) GLOB
              '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9] [0-9][0-9]:[0-9][0-9]:[0-9][0-9]'
          AND substr(timestamp, 1, 4) <> '0000'
        THEN CASE WHEN datetime(substr(timestamp, 1, 19), '+0 seconds') = substr(timestamp, 1, 19)
            THEN CASE
                WHEN length(timestamp) = 19 OR substr(timestamp, 20) = '+00:00'
                    THEN substr(timestamp, 1, 19) || '.000000+00:00'
                WHEN substr(timestamp, 20) GLOB '.[0-9][0-9][0-9][0-9][0-9][0-9]+00:00'
                    THEN timestamp
            END
        END
    END
"""
_SELECT_EXPIRED = f"""
    SELECT id FROM alerts
    WHERE ({_RETENTION_KEY}) < ?
    ORDER BY ({_RETENTION_KEY}), id
    LIMIT ?
"""


def _checkpoint_values(checkpoint: Checkpoint) -> tuple[str, str, str, int, str, bool, int]:
    return (
        checkpoint.source, checkpoint.identity, checkpoint.generation, checkpoint.offset,
        checkpoint.anchor, checkpoint.skip_fragment, checkpoint.version,
    )


def _columns(connection: sqlite3.Connection, table: str) -> dict[str, tuple[str, int]]:
    return {row[1]: (row[2].upper(), row[5]) for row in connection.execute(f"PRAGMA table_info({table})")}


def _upgrade_schema(connection: sqlite3.Connection, *, allow_migration: bool = True) -> None:
    version = connection.execute("PRAGMA user_version").fetchone()[0]
    if version not in (0, 1, 2, 3, 4, SCHEMA_VERSION):
        raise StorageSchemaError(f"Unsupported SQLite schema version {version}.")
    if not allow_migration and version != SCHEMA_VERSION:
        raise StorageSchemaError("The reader requires the current state schema.")
    tables = {
        row[0] for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type IN ('table', 'view') "
            "AND name NOT GLOB 'sqlite_*'"
        )
    }
    alerts = _columns(connection, "alerts")
    base_alerts = _ALERT_COLUMNS
    if alerts.get("timestamp") == ("DATETIME", 0):
        base_alerts = base_alerts | {"timestamp": ("DATETIME", 0)}
    full_alerts = base_alerts | dict.fromkeys(_CORRELATION_COLUMNS, ("TEXT", 0))
    checkpoint = _columns(connection, "log_checkpoint")
    if (
        ("alerts" not in tables and tables)
        or ("alerts" in tables and (
            not base_alerts.items() <= alerts.items()
            or not alerts.items() <= full_alerts.items()
        ))
        or ("log_checkpoint" in tables and checkpoint != _CHECKPOINT_COLUMNS)
        or connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'alerts'"
        ).fetchone()
    ):
        raise StorageSchemaError("SQLite state has an unrecognized monitor schema.")

    if version != 0:
        indexes = {row[1] for row in connection.execute("PRAGMA index_list(alerts)")}
        if (
            alerts != full_alerts or checkpoint != _CHECKPOINT_COLUMNS
            or not {"alerts_correlation_idx", "alerts_retention_idx"} <= indexes
        ):
            raise StorageSchemaError("SQLite state is missing required schema objects.")
    else:
        _upgrade_legacy_observations(connection, alerts)

    prepare_notification_schema(connection, create=version < 2)
    if version == 3:
        prepare_provider_schema(connection, create=False, upgrade=True)
    else:
        prepare_provider_schema(connection, create=version < 3)
    prepare_response_schema(connection, create=version < 5)
    if version < SCHEMA_VERSION:
        connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")


def validate_current_schema(connection: sqlite3.Connection) -> None:
    _upgrade_schema(connection, allow_migration=False)


def _upgrade_legacy_observations(
    connection: sqlite3.Connection, alerts: dict[str, tuple[str, int]]
) -> None:
    connection.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            rule_name TEXT,
            ip_address TEXT,
            message TEXT
        )
    """)
    for name in _CORRELATION_COLUMNS:
        if name not in alerts:
            connection.execute(f"ALTER TABLE alerts ADD COLUMN {name} TEXT")
    connection.execute("""
        CREATE INDEX IF NOT EXISTS alerts_correlation_idx
        ON alerts (ip_address, rule_family, timestamp)
        WHERE rule_family IS NOT NULL
    """)
    connection.execute(f"""
        CREATE INDEX IF NOT EXISTS alerts_retention_idx
        ON alerts (({_RETENTION_KEY}))
        WHERE ({_RETENTION_KEY}) IS NOT NULL
    """)
    connection.execute("""
        CREATE TABLE IF NOT EXISTS log_checkpoint (
            slot INTEGER PRIMARY KEY CHECK (slot = 1),
            source TEXT NOT NULL,
            identity TEXT NOT NULL,
            generation TEXT NOT NULL,
            byte_offset INTEGER NOT NULL,
            anchor TEXT NOT NULL,
            skip_fragment INTEGER NOT NULL,
            version INTEGER NOT NULL
        )
    """)


@dataclass(frozen=True)
class RecordedObservation:
    count: int
    response: ResponseResult | None


def open_notification_state(directory: Path, *, read_only: bool = False) -> NotificationStore:
    path = prepare_state(directory, STATE_FILENAME, create=False)
    store = NotificationStore(path, read_only=read_only)
    store.validate_control_schema(SCHEMA_VERSION)
    return store


class SecurityDB:
    def __init__(
        self, db_folder: str | os.PathLike[str] = "db", db_name: str = STATE_FILENAME,
        *, allow_migration: bool = True,
    ):
        self.db_folder = db_folder
        path = prepare_state(db_folder, db_name, create=allow_migration)
        self.db_path = str(path)
        self._uri = path.as_uri() + "?mode=rw"
        self.notifications = NotificationStore(path)
        self.response_maintenance = ResponseEvidenceMaintenance(self._uri)
        self._notification_degraded: EnqueueOutcome | None = None
        if allow_migration:
            self.setup_db()
        else:
            run_sqlite(path.as_uri() + "?mode=ro", "schema validation", validate_current_schema)

    def setup_db(self) -> None:
        """Upgrade supported state without rewriting its observations or checkpoint."""
        run_sqlite(self._uri, "schema initialization", _upgrade_schema, write=True, publication_kind="schema")

    @staticmethod
    def _read_checkpoint(connection: sqlite3.Connection) -> Checkpoint | None:
        row = connection.execute(_READ_CHECKPOINT).fetchone()
        return Checkpoint(*row) if row is not None else None

    def load_checkpoint(self) -> Checkpoint | None:
        return run_sqlite(self._uri, "checkpoint read", self._read_checkpoint)

    def _advance(self, connection: sqlite3.Connection, progress: Progress) -> None:
        current = _checkpoint_values(progress.current)
        if progress.previous is None:
            cursor = connection.execute(_INSERT_CHECKPOINT, current)
        else:
            previous = _checkpoint_values(progress.previous)
            cursor = connection.execute(_UPDATE_CHECKPOINT, current + previous)
        if cursor.rowcount != 1:
            raise CheckpointError("Log checkpoint changed. Use one reader per state database.")

    def advance_checkpoint(self, progress: Progress) -> None:
        run_sqlite(
            self._uri, "checkpoint update", lambda connection: self._advance(connection, progress),
            write=True, affects_publication=False,
        )

    def purge_expired(self, cutoff: datetime) -> int:
        """Delete one bounded batch strictly older than an approved UTC cutoff."""
        upper = utc_text(cutoff)

        def purge(connection: sqlite3.Connection) -> int:
            track_publication_keys(connection, "observations", _SELECT_EXPIRED, (upper, RETENTION_BATCH_SIZE))
            return connection.execute(
                f"DELETE FROM alerts WHERE id IN ({_SELECT_EXPIRED})",
                (upper, RETENTION_BATCH_SIZE),
            ).rowcount

        return run_sqlite(self._uri, "retention cleanup", purge, write=True, publication_kind="maintenance")

    def record_and_count(
        self,
        event: DetectionEvent,
        ingested_at: datetime,
        window_start: datetime,
        *,
        progress: Progress | None = None,
        notification_threshold: int | None = None,
    ) -> int:
        return self.record_observation(
            event, ingested_at, window_start, progress=progress,
            notification_threshold=notification_threshold,
        ).count

    def record_observation(
        self,
        event: DetectionEvent,
        ingested_at: datetime,
        window_start: datetime,
        *,
        progress: Progress | None = None,
        notification_threshold: int | None = None,
        response_threshold: int | None = None,
        response_policy: ResponsePolicy | None = None,
    ) -> RecordedObservation:
        """Commit the observation, optional evidence and intents, and log progress together."""
        if (response_threshold is None) != (response_policy is None):
            raise ValueError("Response evidence requires a threshold and policy.")
        upper = utc_text(ingested_at)
        lower = utc_text(window_start)
        occurred = utc_text(event.occurred_at) if event.occurred_at is not None else None
        family = event.family

        def record(connection: sqlite3.Connection) -> tuple[RecordedObservation, EnqueueOutcome]:
            cursor = connection.execute(
                """
                INSERT INTO alerts (
                    timestamp, rule_name, ip_address, message, rule_family, log_source, event_time
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (upper, event.rule, event.ip, event.message, family, event.log_source, occurred),
            )
            count = connection.execute(
                _COUNT_CORRELATED, (event.ip, family, lower, upper)
            ).fetchone()[0]
            disposition = (
                EnqueueOutcome.DISABLED if notification_threshold is None else EnqueueOutcome.THRESHOLD_INELIGIBLE
            )
            if should_queue(count, notification_threshold):
                connection.execute("SAVEPOINT enqueue_notification")
                try:
                    disposition = enqueue(
                        connection, observation_id=cursor.lastrowid, family=family,
                        count=count, since=lower, created=upper,
                        window_seconds=int((ingested_at - window_start).total_seconds()),
                    )
                except sqlite3.Error:
                    if not connection.in_transaction:
                        raise
                    connection.execute("ROLLBACK TO enqueue_notification")
                    disposition = EnqueueOutcome.STORAGE_FAILURE
                connection.execute("RELEASE enqueue_notification")
            if progress is not None:
                self._advance(connection, progress)
            response = None
            if response_threshold is not None and response_policy is not None:
                threshold = ThresholdDecision(count, response_threshold)
                if threshold.reached:
                    response = self._record_response(
                        connection, event, cursor.lastrowid, threshold, response_policy,
                        ingested_at, window_start,
                    )
            return RecordedObservation(count, response), disposition

        observation, disposition = run_sqlite(
            self._uri, "observation and checkpoint commit", record, write=True, publication_kind="append",
        )
        self.notifications.note_admission(disposition)
        if disposition == EnqueueOutcome.QUEUED:
            self._notification_degraded = None
        elif disposition in (EnqueueOutcome.CAPACITY, EnqueueOutcome.STORAGE_FAILURE):
            if disposition != self._notification_degraded:
                reason = "queue capacity reached" if disposition == EnqueueOutcome.CAPACITY else "local queue write failed"
                print(f"[NOTIFICATION] Degraded: {reason}. Eligible intents can be skipped.")
            self._notification_degraded = disposition
        return observation

    @staticmethod
    def _record_response(
        connection: sqlite3.Connection,
        event: DetectionEvent,
        observation_id: int,
        threshold: ThresholdDecision,
        policy: ResponsePolicy,
        ingested_at: datetime,
        window_start: datetime,
    ) -> ResponseResult:
        connection.execute("SAVEPOINT record_response")
        try:
            response = record_response(
                connection, event, observation_id, threshold, policy, ingested_at, window_start,
            )
        except sqlite3.Error:
            if not connection.in_transaction:
                raise
            connection.execute("ROLLBACK TO record_response")
            response = ResponseResult(EvidenceDisposition.STORAGE_FAILURE)
        connection.execute("RELEASE record_response")
        return response

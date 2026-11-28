import os
import sqlite3
from contextlib import closing
from dataclasses import astuple
from datetime import datetime, timezone

from src.checkpoints import Checkpoint, CheckpointError, Progress
from src.events import DetectionEvent


_CORRELATION_COLUMNS = ("rule_family", "log_source", "event_time")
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


def _utc_text(instant: datetime) -> str:
    if instant.utcoffset() is None:
        raise ValueError("Expected a timezone-aware timestamp")
    return instant.astimezone(timezone.utc).isoformat(sep=" ", timespec="microseconds")


class SecurityDB:
    def __init__(
        self, db_folder: str | os.PathLike[str] = "db", db_name: str = "security_events.db"
    ):
        self.db_folder = db_folder
        if not os.path.exists(db_folder):
            os.makedirs(db_folder, exist_ok=True)
            print(f"📁 Created directory: {db_folder}")

        self.db_path = os.path.join(db_folder, db_name)
        self.setup_db()

    def setup_db(self) -> None:
        """Add correlation fields without rewriting historical observations."""
        with closing(sqlite3.connect(self.db_path)) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute("""
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT,
                    rule_name TEXT,
                    ip_address TEXT,
                    message TEXT
                )
            """)
            columns = {row[1] for row in connection.execute("PRAGMA table_info(alerts)")}
            for name in _CORRELATION_COLUMNS:
                if name not in columns:
                    connection.execute(f"ALTER TABLE alerts ADD COLUMN {name} TEXT")

            connection.execute("""
                CREATE INDEX IF NOT EXISTS alerts_correlation_idx
                ON alerts (ip_address, rule_family, timestamp)
                WHERE rule_family IS NOT NULL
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

    @staticmethod
    def _read_checkpoint(connection: sqlite3.Connection) -> Checkpoint | None:
        row = connection.execute(_READ_CHECKPOINT).fetchone()
        return Checkpoint(*row) if row is not None else None

    def load_checkpoint(self) -> Checkpoint | None:
        with closing(sqlite3.connect(self.db_path)) as connection:
            return self._read_checkpoint(connection)

    def _advance(self, connection: sqlite3.Connection, progress: Progress) -> None:
        if self._read_checkpoint(connection) != progress.previous:
            raise CheckpointError("Log checkpoint changed. Use one reader per state database.")
        connection.execute(
            """
            INSERT INTO log_checkpoint (
                slot, source, identity, generation, byte_offset, anchor, skip_fragment, version
            ) VALUES (1, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(slot) DO UPDATE SET
                source = excluded.source, identity = excluded.identity,
                generation = excluded.generation, byte_offset = excluded.byte_offset,
                anchor = excluded.anchor, skip_fragment = excluded.skip_fragment,
                version = excluded.version
            """,
            astuple(progress.current),
        )

    def advance_checkpoint(self, progress: Progress) -> None:
        with closing(sqlite3.connect(self.db_path)) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            self._advance(connection, progress)

    def record_and_count(
        self,
        event: DetectionEvent,
        ingested_at: datetime,
        window_start: datetime,
        *,
        progress: Progress | None = None,
    ) -> int:
        """Commit the observation, correlation count and any log progress together."""
        upper = _utc_text(ingested_at)
        lower = _utc_text(window_start)
        occurred = _utc_text(event.occurred_at) if event.occurred_at is not None else None
        family = event.family

        with closing(sqlite3.connect(self.db_path)) as connection, connection:
            connection.execute(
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
            if progress is not None:
                self._advance(connection, progress)
            return count

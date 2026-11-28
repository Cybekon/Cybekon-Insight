import os
import sqlite3
from contextlib import closing
from datetime import datetime, timezone

from src.events import DetectionEvent


_CORRELATION_COLUMNS = ("rule_family", "log_source", "event_time")
_COUNT_CORRELATED = """
    SELECT COUNT(*)
    FROM alerts
    WHERE ip_address = ? AND rule_family = ?
      AND timestamp > ? AND timestamp <= ?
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

    def record_and_count(
        self, event: DetectionEvent, ingested_at: datetime, window_start: datetime
    ) -> int:
        """Store the observation and count its address and family in one transaction."""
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
            return connection.execute(
                _COUNT_CORRELATED, (event.ip, family, lower, upper)
            ).fetchone()[0]

import re
import sqlite3
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from uuid import uuid4

from src.sqlite_state import StorageSchemaError, utc_text


class HoldReason(str, Enum):
    OVERLONG_INTERVAL = "overlong_interval"
    UNCERTAIN_OUTCOME = "uncertain_outcome"
    ABANDONED_ATTEMPT = "abandoned_attempt"
    LEGACY_UNKNOWN = "legacy_unknown"


class HoldControlError(RuntimeError):
    """A provider hold operation was refused without modifying state."""


@dataclass(frozen=True)
class Hold:
    identifier: str
    reason: HoldReason


@dataclass(frozen=True)
class HoldRelease:
    identifier: str
    reason: HoldReason
    released_at: str


@dataclass(frozen=True)
class ProviderStatus:
    pause_until: str | None = None
    hold: Hold | None = None
    last_release: HoldRelease | None = None
    invalid: bool = False


_LEGACY_COLUMNS = {"slot": ("INTEGER", 1), "not_before": ("TEXT", 0)}
_CONTROL_FIELDS = ("hold_id", "hold_reason", "released_at", "released_hold_id", "released_reason")
_COLUMNS = _LEGACY_COLUMNS | dict.fromkeys(_CONTROL_FIELDS, ("TEXT", 0))


def _columns(connection: sqlite3.Connection) -> dict[str, tuple[str, int]]:
    return {
        row[1]: (row[2].upper(), row[5])
        for row in connection.execute("PRAGMA table_info(notification_provider)")
    }


def prepare_provider_schema(connection: sqlite3.Connection, *, create: bool, upgrade: bool = False) -> None:
    if connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'notification_provider'"
    ).fetchone():
        raise StorageSchemaError("SQLite state has an unrecognized notification provider schema.")
    columns = _columns(connection)
    if create and not columns:
        connection.execute("""
            CREATE TABLE notification_provider (
                slot INTEGER PRIMARY KEY CHECK (slot = 1),
                not_before TEXT,
                hold_id TEXT,
                hold_reason TEXT,
                released_at TEXT,
                released_hold_id TEXT,
                released_reason TEXT
            )
        """)
    elif upgrade and columns == _LEGACY_COLUMNS:
        for field in _CONTROL_FIELDS:
            connection.execute(f"ALTER TABLE notification_provider ADD COLUMN {field} TEXT")
        if connection.execute(
            "SELECT 1 FROM notification_provider WHERE slot = 1 AND not_before IS NULL"
        ).fetchone():
            set_hold(connection, HoldReason.LEGACY_UNKNOWN)

    if _columns(connection) != _COLUMNS:
        raise StorageSchemaError("SQLite state has an unrecognized notification provider schema.")

    if create and not columns:
        hold, latest = connection.execute("""
            SELECT MAX(CASE WHEN failure_category = 'retry_after_exceeds_limit' THEN 1 ELSE 0 END),
                   MAX(CASE WHEN state = 'retryable_failure' AND failure_category = 'rate_limited'
                       THEN next_attempt_at END)
            FROM notification_intents
        """).fetchone()
        if latest is not None:
            extend_pause(connection, latest)
        if hold:
            set_hold(connection, HoldReason.LEGACY_UNKNOWN)


def extend_pause(connection: sqlite3.Connection, not_before: str) -> None:
    connection.execute("""
        INSERT INTO notification_provider (slot, not_before) VALUES (1, ?)
        ON CONFLICT(slot) DO UPDATE SET not_before = CASE
            WHEN notification_provider.not_before IS NULL THEN excluded.not_before
            ELSE MAX(notification_provider.not_before, excluded.not_before)
        END
    """, (not_before,))


def set_hold(connection: sqlite3.Connection, reason: HoldReason) -> None:
    connection.execute("""
        INSERT INTO notification_provider (slot, hold_id, hold_reason) VALUES (1, ?, ?)
        ON CONFLICT(slot) DO UPDATE SET hold_id = excluded.hold_id, hold_reason = excluded.hold_reason
    """, (uuid4().hex, reason.value))


def valid_hold_id(identifier: object) -> bool:
    return isinstance(identifier, str) and re.fullmatch(r"[0-9a-f]{32}", identifier) is not None


def _timestamp(value: str) -> str:
    if not isinstance(value, str) or utc_text(datetime.fromisoformat(value)) != value:
        raise ValueError("Invalid provider timestamp.")
    return value


def _hold(identifier: str, reason: str) -> Hold:
    if not valid_hold_id(identifier):
        raise ValueError("Invalid provider hold identifier.")
    return Hold(identifier, HoldReason(reason))


def read_provider_status(connection: sqlite3.Connection, instant: str) -> ProviderStatus:
    row = connection.execute("""
        SELECT not_before, hold_id, hold_reason, released_at, released_hold_id, released_reason
        FROM notification_provider WHERE slot = 1
    """).fetchone()
    if row is None:
        return ProviderStatus()
    try:
        raw_pause, hold_id, reason, released_at, released_id, released_reason = row
        pause = _timestamp(raw_pause) if raw_pause is not None else None
        hold = _hold(hold_id, reason) if hold_id is not None or reason is not None else None
        release = None
        if any(value is not None for value in (released_at, released_id, released_reason)):
            previous = _hold(released_id, released_reason)
            release = HoldRelease(previous.identifier, previous.reason, _timestamp(released_at))
        if pause is None and hold is None and release is None:
            return ProviderStatus(invalid=True)
    except (ValueError, OverflowError):
        return ProviderStatus(invalid=True)
    return ProviderStatus(pause if pause is not None and pause > instant else None, hold, release)


def release_hold(connection: sqlite3.Connection, instant: str, expected_hold_id: str) -> HoldRelease:
    provider = read_provider_status(connection, instant)
    if provider.invalid:
        raise HoldControlError("Provider control state is invalid. Preserve the state for repair.")
    if provider.pause_until is not None:
        raise HoldControlError("Provider-imposed pause is still active.")
    if provider.hold is None or provider.hold.identifier != expected_hold_id:
        raise HoldControlError("No matching operator hold. Inspect notification status again.")
    hold = provider.hold
    updated = connection.execute("""
        UPDATE notification_provider SET
            released_at = ?, released_hold_id = hold_id, released_reason = hold_reason,
            hold_id = NULL, hold_reason = NULL
        WHERE slot = 1 AND hold_id = ?
    """, (instant, expected_hold_id))
    if updated.rowcount != 1:
        raise HoldControlError("The reviewed provider hold could not be released.")
    return HoldRelease(hold.identifier, hold.reason, instant)

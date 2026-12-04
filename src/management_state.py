import re
import sqlite3
from collections.abc import Container, Iterator
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from time import monotonic

from .addresses import canonical_address
from .database import SCHEMA_VERSION, STATE_FILENAME, validate_current_schema
from .events import RULE_FAMILIES
from .notifications import DeliveryState, TransportResult
from .response_evidence import SimulationOutcome
from .response_policy import DecisionReason, ResponseMode
from .sqlite_state import StorageSchemaError, prepare_state


PAGE_LIMIT = 50
MAX_ROW_ID = (1 << 63) - 1
_SCAN_LIMIT = 200
_SUMMARY_LIMIT = 501
_ACTIVITY_LIMIT = 8
_BUSY_SECONDS = 0.05
_QUERY_SECONDS = 0.10
_FAMILIES = frozenset(RULE_FAMILIES.values())
_DELIVERY_STATES = frozenset(state.value for state in DeliveryState)
_SIMULATION_OUTCOMES = frozenset(outcome.value for outcome in SimulationOutcome)
_FAILURES = frozenset(result.value for result in TransportResult) | {"expired", "interrupted_attempt"}
_DECISIONS = {"withheld", "eligible_for_simulation"}
_MODES = frozenset(mode.value for mode in ResponseMode)
_REASONS = frozenset(reason.value for reason in DecisionReason)
FILTERS = {
    "observations": {"rule_family": _FAMILIES},
    "decisions": {"rule_family": _FAMILIES, "outcome": _SIMULATION_OUTCOMES},
    "notifications": {"rule_family": _FAMILIES, "state": _DELIVERY_STATES},
}
_UTC_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}[ T][0-9]{2}:[0-9]{2}:[0-9]{2}"
                            r"(?:\.[0-9]{6})?(?:\+00:00|Z)?")

# Only fixed columns and primary-key range scans enter the reader. Limit text
# before transferring SQLite values into Python, including legacy observations.
_OBSERVATIONS = """
    SELECT id, substr(timestamp, 1, 40), substr(rule_name, 1, 64),
           substr(rule_family, 1, 64), substr(ip_address, 1, 64), substr(log_source, 1, 32)
    FROM alerts WHERE id BETWEEN 1 AND ? ORDER BY id DESC LIMIT ?
"""
_DECISION_HISTORY = """
    SELECT observation_id, substr(decided_at, 1, 40), substr(rule_family, 1, 64),
           substr(source_address, 1, 64), substr(mode, 1, 32), substr(decision, 1, 64),
           substr(reason, 1, 64), substr(outcome, 1, 64),
           CASE WHEN typeof(observation_count) = 'integer' THEN observation_count END,
           CASE WHEN typeof(threshold) = 'integer' THEN threshold END,
           CASE WHEN typeof(window_seconds) = 'integer' THEN window_seconds END
    FROM response_decisions WHERE observation_id BETWEEN 1 AND ? ORDER BY observation_id DESC LIMIT ?
"""
_NOTIFICATION_HISTORY = """
    SELECT id, CASE WHEN typeof(observation_id) = 'integer' THEN observation_id END,
           substr(rule_family, 1, 64), substr(created_at, 1, 40), substr(updated_at, 1, 40),
           substr(next_attempt_at, 1, 40), substr(state, 1, 64),
           CASE WHEN typeof(attempts) = 'integer' THEN attempts END, substr(failure_category, 1, 64)
    FROM notification_intents WHERE id BETWEEN 1 AND ? ORDER BY id DESC LIMIT ?
"""


def _known(value: object, allowed: Container[str]) -> str | None:
    return value if isinstance(value, str) and value in allowed else None


def _timestamp(value: str | None) -> str | None:
    if not isinstance(value, str) or not _UTC_TIMESTAMP.fullmatch(value):
        return None
    try:
        # Older observations used UTC without an explicit offset.
        return datetime.fromisoformat(value.removesuffix("Z")).replace(tzinfo=timezone.utc).isoformat()
    except ValueError:
        return None


def _address(value: str | None) -> str | None:
    return canonical_address(value) if isinstance(value, str) else None


def _observation(row: tuple) -> dict:
    key, timestamp, rule, family, source_address, source = row
    return {
        "id": key, "ingested_at": _timestamp(timestamp),
        "rule": _known(rule, RULE_FAMILIES), "rule_family": _known(family, _FAMILIES),
        "source_address": _address(source_address), "log_source": _known(source, {"openssh", "web_access"}),
    }


def _decision(row: tuple) -> dict:
    key, timestamp, family, address, mode, decision, reason, outcome, count, threshold, window = row
    return {
        "observation_id": key, "decided_at": _timestamp(timestamp), "rule_family": _known(family, _FAMILIES),
        "source_address": _address(address), "mode": _known(mode, _MODES),
        "decision": _known(decision, _DECISIONS), "reason": _known(reason, _REASONS),
        "outcome": _known(outcome, _SIMULATION_OUTCOMES), "observation_count": count,
        "threshold": threshold, "window_seconds": window,
    }


def _notification(row: tuple) -> dict:
    key, observation_id, family, created, updated, due, state, attempts, failure = row
    return {
        "id": key, "observation_id": observation_id, "rule_family": _known(family, _FAMILIES),
        "created_at": _timestamp(created), "updated_at": _timestamp(updated), "next_attempt_at": _timestamp(due),
        "state": _known(state, _DELIVERY_STATES), "attempts": attempts, "failure_category": _known(failure, _FAILURES),
    }


_FEEDS = {
    "observations": (_OBSERVATIONS, _observation),
    "decisions": (_DECISION_HISTORY, _decision),
    "notifications": (_NOTIFICATION_HISTORY, _notification),
}
_OVERVIEW_FIELDS = {
    "observations": "latest_observation",
    "decisions": "latest_decision",
    "notifications": "latest_notification",
}
_OBSERVATION_COUNT = """
    SELECT count(*) FROM (SELECT id FROM alerts WHERE id > 0 ORDER BY id DESC LIMIT ?)
"""
_DECISION_COUNTS = """
    SELECT count(*), count(CASE WHEN decision = 'withheld' THEN 1 END),
           count(CASE WHEN outcome = 'simulated' THEN 1 END)
    FROM (SELECT decision, outcome FROM response_decisions
          WHERE observation_id > 0 ORDER BY observation_id DESC LIMIT ?)
"""
_NOTIFICATION_COUNTS = """
    SELECT count(*), count(CASE WHEN state = 'pending' THEN 1 END),
           count(CASE WHEN state = 'uncertain' THEN 1 END)
    FROM (SELECT state FROM notification_intents WHERE id > 0 ORDER BY id DESC LIMIT ?)
"""


class ManagementState:
    def __init__(self, directory: Path):
        self.directory = directory

    @contextmanager
    def _read(self) -> Iterator[sqlite3.Connection]:
        path = prepare_state(self.directory, STATE_FILENAME, create=False)
        # Community uses rollback journaling. Read-only SQLite can create WAL
        # sidecars in a writable directory, so exclude WAL before opening it.
        with path.open("rb") as stream:
            header = stream.read(20)
        if header[:16] != b"SQLite format 3\x00" or header[18:20] != b"\x01\x01":
            raise StorageSchemaError("The reader requires a rollback-journal SQLite database.")
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=_BUSY_SECONDS)) as connection:
            deadline = monotonic() + _QUERY_SECONDS
            connection.set_progress_handler(lambda: monotonic() >= deadline, 1_000)
            connection.execute("PRAGMA query_only = ON")
            connection.execute("PRAGMA trusted_schema = OFF")
            connection.execute("BEGIN")
            validate_current_schema(connection)
            yield connection

    def health(self) -> dict:
        with self._read():
            return {
                "database": "readable", "schema_version": SCHEMA_VERSION, "monitor_liveness": "unknown",
                "live_provider_health": "unavailable", "firewall_enforcement": "unavailable",
            }

    def overview(self) -> dict:
        with self._read() as connection:
            rows = {name: connection.execute(query, (MAX_ROW_ID, 1)).fetchone()
                    for name, (query, _) in _FEEDS.items()}
        return {_OVERVIEW_FIELDS[name]: _FEEDS[name][1](row) if row is not None else None
                for name, row in rows.items()}

    def dashboard_overview(self) -> dict:
        with self._read() as connection:
            (observations,) = connection.execute(_OBSERVATION_COUNT, (_SUMMARY_LIMIT,)).fetchone()
            decisions, withheld, simulated = connection.execute(_DECISION_COUNTS, (_SUMMARY_LIMIT,)).fetchone()
            notifications, pending, uncertain = connection.execute(_NOTIFICATION_COUNTS, (_SUMMARY_LIMIT,)).fetchone()
            recent = [_observation(row) for row in connection.execute(_OBSERVATIONS, (MAX_ROW_ID, _ACTIVITY_LIMIT))]
            responses = {}
            if recent:
                placeholders = ", ".join("?" for _ in recent)
                responses = {
                    key: {"decision": _known(decision, _DECISIONS), "outcome": _known(outcome, _SIMULATION_OUTCOMES)}
                    for key, decision, outcome in connection.execute(f"""
                        SELECT observation_id, substr(decision, 1, 64), substr(outcome, 1, 64)
                        FROM response_decisions WHERE observation_id IN ({placeholders})
                    """, [item["id"] for item in recent])
                }
        return {
            "database": "readable",
            "row_limit": _SUMMARY_LIMIT,
            "counts": {
                "observations": {"retained": observations, "complete": observations < _SUMMARY_LIMIT},
                "decisions": {"retained": decisions, "withheld": withheld, "simulated": simulated,
                              "complete": decisions < _SUMMARY_LIMIT},
                "notifications": {"retained": notifications, "pending": pending, "uncertain": uncertain,
                                  "complete": notifications < _SUMMARY_LIMIT},
            },
            "recent_activity": [{**item, "response": responses.get(item["id"])} for item in recent],
        }

    def page(self, name: str, *, limit: int, before_id: int | None, filters: dict[str, str]) -> dict:
        query, project = _FEEDS[name]
        scan = _SCAN_LIMIT if filters else limit
        upper = MAX_ROW_ID if before_id is None else before_id - 1
        with self._read() as connection:
            rows = connection.execute(query, (upper, scan + 1)).fetchall()
        items = []
        for index, row in enumerate(rows[:scan], start=1):
            item = project(row)
            if all(item[key] == value for key, value in filters.items()):
                items.append(item)
            if len(items) == limit or index == scan:
                return {"items": items, "next_before_id": row[0] if index < len(rows) else None}
        return {"items": items, "next_before_id": None}

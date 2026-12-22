import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum
from time import monotonic

from . import blocker, correlation
from .correlation import ThresholdDecision
from .events import DetectionEvent
from .response_policy import POLICY_VERSION, ResponseDecision, ResponsePolicy
from .publication_guard import track_publication_keys
from .sqlite_state import StorageSchemaError, run_sqlite, utc_text


MAX_DECISIONS = 4096
RETENTION_DAYS = 7
MAINTENANCE_BATCH = 100
_COLUMNS = {
    "observation_id": ("INTEGER", 1),
    "rule_family": ("TEXT", 0),
    "source_address": ("TEXT", 0),
    "observation_count": ("INTEGER", 0),
    "threshold": ("INTEGER", 0),
    "window_seconds": ("INTEGER", 0),
    "policy_version": ("INTEGER", 0),
    "mode": ("TEXT", 0),
    "attribution": ("TEXT", 0),
    "authorization": ("TEXT", 0),
    "decision": ("TEXT", 0),
    "reason": ("TEXT", 0),
    "outcome": ("TEXT", 0),
    "decided_at": ("TEXT", 0),
}
_INDEXES = {
    "response_decisions_repeat_idx": (
        "source_address", "rule_family", "policy_version", "mode", "attribution",
        "threshold", "reason", "decided_at",
    ),
    "response_decisions_age_idx": ("decided_at",),
}


class EvidenceDisposition(str, Enum):
    RECORDED = "recorded"
    REPEAT = "repeat"
    CAPACITY = "capacity"
    POLICY_FAILURE = "policy_failure"
    STORAGE_FAILURE = "storage_failure"


class SimulationOutcome(str, Enum):
    NOT_RUN = "not_run"
    SIMULATED = "simulated"
    FAILED = "simulation_failed"


@dataclass(frozen=True)
class ResponseResult:
    disposition: EvidenceDisposition
    decision: ResponseDecision | None = None
    outcome: SimulationOutcome = SimulationOutcome.NOT_RUN


def prepare_response_schema(connection: sqlite3.Connection, *, create: bool) -> None:
    if create:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS response_decisions (
                observation_id INTEGER PRIMARY KEY CHECK (observation_id > 0),
                rule_family TEXT NOT NULL,
                source_address TEXT,
                observation_count INTEGER NOT NULL,
                threshold INTEGER NOT NULL CHECK (threshold > 0),
                window_seconds INTEGER NOT NULL CHECK (window_seconds > 0),
                policy_version INTEGER NOT NULL CHECK (policy_version > 0),
                mode TEXT NOT NULL CHECK (mode IN ('monitor', 'simulate')),
                attribution TEXT NOT NULL CHECK (attribution IN (
                    'unverified', 'ambiguous', 'operator_attested'
                )),
                authorization TEXT NOT NULL CHECK (authorization = 'execution_unavailable'),
                decision TEXT NOT NULL,
                reason TEXT NOT NULL,
                outcome TEXT NOT NULL,
                decided_at TEXT NOT NULL,
                CHECK (observation_count >= threshold),
                CHECK (
                    (decision = 'withheld' AND outcome = 'not_run' AND reason IN (
                        'invalid_address', 'protected_address', 'monitor_only',
                        'attribution_unverified', 'attribution_ambiguous'
                    ))
                    OR (
                        decision = 'eligible_for_simulation' AND mode = 'simulate'
                        AND attribution = 'operator_attested' AND source_address IS NOT NULL
                        AND reason = 'simulation_eligible' AND outcome IN ('simulated', 'simulation_failed')
                    )
                )
            )
        """)
        for name, columns in _INDEXES.items():
            connection.execute(
                f"CREATE INDEX IF NOT EXISTS {name} ON response_decisions ({', '.join(columns)})"
            )
    columns = {
        row[1]: (row[2].upper(), row[5])
        for row in connection.execute("PRAGMA table_info(response_decisions)")
    }
    indexes = {
        row[1]: tuple(item[2] for item in connection.execute(f"PRAGMA index_info({row[1]!r})"))
        for row in connection.execute("PRAGMA index_list(response_decisions)")
        if row[1] in _INDEXES and not row[4]
    }
    if (
        columns != _COLUMNS or indexes != _INDEXES
        or connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'response_decisions'"
        ).fetchone()
    ):
        raise StorageSchemaError("SQLite state has an unrecognized response evidence schema.")


def _simulate(decision: ResponseDecision) -> SimulationOutcome:
    if not decision.eligible_for_simulation or decision.address is None:
        return SimulationOutcome.NOT_RUN
    try:
        result = blocker.simulate_block(decision.address)
    except Exception:
        return SimulationOutcome.FAILED
    return SimulationOutcome.SIMULATED if result == "simulated" else SimulationOutcome.FAILED


def record_response(
    connection: sqlite3.Connection,
    event: DetectionEvent,
    observation_id: int,
    threshold: ThresholdDecision,
    policy: ResponsePolicy,
    ingested_at: datetime,
    window_start: datetime,
) -> ResponseResult:
    """Evaluate one threshold candidate and store bounded evidence in the caller's transaction."""
    try:
        decision = policy.evaluate(event.ip, event.log_source, threshold)
    except Exception:
        return ResponseResult(EvidenceDisposition.POLICY_FAILURE)

    upper = utc_text(ingested_at)
    lower = utc_text(window_start)
    if connection.execute("""
        SELECT 1 FROM response_decisions
        WHERE source_address IS ? AND rule_family = ? AND policy_version = ?
          AND mode = ? AND attribution = ? AND threshold = ? AND reason = ?
          AND decided_at > ? AND decided_at <= ?
        LIMIT 1
    """, (
        decision.address, event.family, POLICY_VERSION, decision.mode.value,
        decision.attribution.value, threshold.threshold, decision.reason.value, lower, upper,
    )).fetchone():
        return ResponseResult(EvidenceDisposition.REPEAT)
    if connection.execute(
        "SELECT 1 FROM response_decisions LIMIT 1 OFFSET ?", (MAX_DECISIONS - 1,)
    ).fetchone():
        return ResponseResult(EvidenceDisposition.CAPACITY)

    outcome = _simulate(decision)
    written = connection.execute("""
        INSERT INTO response_decisions (
            observation_id, rule_family, source_address, observation_count, threshold,
            window_seconds, policy_version, mode, attribution, authorization, decision,
            reason, outcome, decided_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'execution_unavailable', ?, ?, ?, ?)
    """, (
        observation_id, event.family, decision.address, threshold.count, threshold.threshold,
        int((ingested_at - window_start).total_seconds()), POLICY_VERSION, decision.mode.value,
        decision.attribution.value,
        "eligible_for_simulation" if decision.eligible_for_simulation else "withheld",
        decision.reason.value, outcome.value, upper,
    )).rowcount
    if written != 1:
        raise StorageSchemaError("SQLite could not confirm the response evidence insert.")
    return ResponseResult(EvidenceDisposition.RECORDED, decision, outcome)


class ResponseEvidenceMaintenance:
    def __init__(self, uri: str):
        self._uri = uri
        self._next_run: float | None = None
        self._failed = False

    def run_if_due(self) -> None:
        tick = monotonic()
        if self._next_run is not None and tick < self._next_run:
            return
        delay = 60
        try:
            cutoff = utc_text(correlation.utc_now() - timedelta(days=RETENTION_DAYS))
            selection = """
                SELECT observation_id FROM response_decisions WHERE decided_at < ?
                ORDER BY decided_at, observation_id LIMIT ?
            """
            parameters = (cutoff, MAINTENANCE_BATCH)

            def purge(connection: sqlite3.Connection) -> int:
                track_publication_keys(connection, "decisions", selection, parameters)
                return connection.execute(
                    f"DELETE FROM response_decisions WHERE observation_id IN ({selection})", parameters,
                ).rowcount

            removed = run_sqlite(
                self._uri, "response evidence retention", purge, write=True, publication_kind="maintenance",
            )
        except sqlite3.Error:
            if not self._failed:
                print("[RESPONSE] Degraded: local decision evidence maintenance failed.")
            self._failed = True
        else:
            self._failed = False
            if removed == MAINTENANCE_BATCH:
                delay = 1
        self._next_run = monotonic() + delay

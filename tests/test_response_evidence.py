import sqlite3
from contextlib import closing
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock

import pytest

from src import blocker, correlation, database, response_evidence
from src.checkpoints import Checkpoint, Progress
from src.database import SecurityDB
from src.detector import DetectionEngine
from src.provider_control import HoldReason, extend_pause, release_hold, set_hold
from src.response_evidence import EvidenceDisposition, SimulationOutcome
from src.response_policy import ResponseMode, ResponsePolicy
from src.sqlite_state import StorageSchemaError, utc_text


NOW = datetime(2026, 11, 28, 12, tzinfo=timezone.utc)
WINDOW = timedelta(minutes=5)
EVENT = DetectionEngine().detect("Failed password for alice from 192.0.2.10 port 2200 ssh2")
SIMULATION = ResponsePolicy(ResponseMode.SIMULATE, local_ssh_attested=True)


def fetch(db, sql):
    with closing(sqlite3.connect(db.db_path)) as connection:
        return connection.execute(sql).fetchall()


def record(db, event=EVENT, now=NOW, *, policy=SIMULATION, progress=None):
    return db.record_observation(
        event, now, now - WINDOW, progress=progress, notification_threshold=1,
        response_threshold=1, response_policy=policy,
    )


def checkpoint(tmp_path):
    return Checkpoint(str(tmp_path / "synthetic.log"), "1:42:0", "a" * 32, 0, "b" * 64)


def test_evidence_has_bounded_context_and_deduplicates_across_restart(tmp_path, monkeypatch):
    db = SecurityDB(tmp_path)
    simulator = Mock(return_value="simulated")
    monkeypatch.setattr(blocker, "simulate_block", simulator)
    start = checkpoint(tmp_path)
    first = replace(start, offset=60)
    second = replace(start, offset=120)
    db.advance_checkpoint(Progress(None, start))
    result = record(db, progress=Progress(start, first))
    assert result.response.disposition is EvidenceDisposition.RECORDED
    assert result.response.outcome is SimulationOutcome.SIMULATED
    assert fetch(db, "SELECT * FROM response_decisions") == [(
        1, "ssh_authentication", "192.0.2.10", 1, 1, 300, 1, "simulate", "operator_attested",
        "execution_unavailable", "eligible_for_simulation", "simulation_eligible", "simulated", utc_text(NOW),
    )]

    reopened = SecurityDB(tmp_path)
    result = record(reopened, now=NOW + WINDOW - timedelta(microseconds=1), progress=Progress(first, second))
    assert result.response.disposition is EvidenceDisposition.REPEAT
    assert reopened.load_checkpoint() == second
    simulator.assert_called_once_with("192.0.2.10")
    assert record(reopened, now=NOW + WINDOW).response.disposition is EvidenceDisposition.RECORDED
    assert simulator.call_count == 2
    assert fetch(reopened, "SELECT observation_id FROM response_decisions ORDER BY observation_id") == [(1,), (3,)]
    assert fetch(reopened, "SELECT message FROM alerts ORDER BY id") == [(EVENT.message,)] * 3


def test_changed_policy_result_is_not_coalesced_with_an_earlier_decision(tmp_path, monkeypatch):
    db = SecurityDB(tmp_path)
    simulator = Mock(return_value="simulated")
    monkeypatch.setattr(blocker, "simulate_block", simulator)
    assert record(db, policy=ResponsePolicy()).response.outcome is SimulationOutcome.NOT_RUN
    assert record(db).response.outcome is SimulationOutcome.SIMULATED
    assert fetch(db, "SELECT reason FROM response_decisions ORDER BY observation_id") == [
        ("monitor_only",), ("simulation_eligible",),
    ]
    simulator.assert_called_once_with("192.0.2.10")


def test_capacity_does_not_evict_recent_evidence_or_interrupt_other_state(tmp_path, monkeypatch):
    db = SecurityDB(tmp_path)
    monkeypatch.setattr(response_evidence, "MAX_DECISIONS", 1)
    simulator = Mock(return_value="simulated")
    monkeypatch.setattr(blocker, "simulate_block", simulator)
    first = checkpoint(tmp_path)
    second = replace(first, offset=80)
    assert record(db, progress=Progress(None, first)).response.disposition is EvidenceDisposition.RECORDED
    web = DetectionEngine().detect('192.0.2.10 - - [02/Oct/2026:10:11:12 +0000] "GET /a/../b HTTP/1.1" 404 0')
    assert record(db, web, progress=Progress(first, second)).response.disposition is EvidenceDisposition.CAPACITY
    assert fetch(db, "SELECT observation_id FROM response_decisions") == [(1,)]
    assert fetch(db, "SELECT observation_id FROM notification_intents ORDER BY id") == [(1,), (2,)]
    assert fetch(db, "SELECT COUNT(*) FROM alerts") == [(2,)]
    assert db.load_checkpoint() == second
    simulator.assert_called_once_with("192.0.2.10")


def test_retention_is_paced_and_preserves_a_snapshot_after_observation_expiry(tmp_path, monkeypatch):
    db = SecurityDB(tmp_path)
    cutoff = NOW - timedelta(days=response_evidence.RETENTION_DAYS)
    old = cutoff - timedelta(microseconds=1)
    record(db, now=old - WINDOW)
    record(db, now=old)
    record(db, now=cutoff, policy=ResponsePolicy())
    assert db.purge_expired(cutoff + timedelta(days=1)) == 3
    assert fetch(db, "SELECT observation_id FROM response_decisions ORDER BY observation_id") == [(1,), (2,), (3,)]

    tick = 0
    monkeypatch.setattr(response_evidence, "monotonic", lambda: tick)
    monkeypatch.setattr(response_evidence, "MAINTENANCE_BATCH", 1)
    monkeypatch.setattr(correlation, "utc_now", lambda: NOW)
    db.response_maintenance.run_if_due()
    db.response_maintenance.run_if_due()
    assert fetch(db, "SELECT observation_id FROM response_decisions ORDER BY observation_id") == [(2,), (3,)]
    tick = 1
    db.response_maintenance.run_if_due()
    assert fetch(db, "SELECT observation_id, reason FROM response_decisions") == [(3, "monitor_only")]
    assert fetch(db, "SELECT COUNT(*) FROM notification_intents") == [(2,)]


def test_maintenance_failure_is_sanitized_and_retried_on_schedule(tmp_path, monkeypatch, capsys):
    db = SecurityDB(tmp_path)
    tick = 0
    monkeypatch.setattr(response_evidence, "monotonic", lambda: tick)
    failure = Mock(side_effect=sqlite3.OperationalError("synthetic private diagnostic"))
    monkeypatch.setattr(response_evidence, "run_sqlite", failure)
    db.response_maintenance.run_if_due()
    db.response_maintenance.run_if_due()
    assert failure.call_count == 1
    tick = 60
    db.response_maintenance.run_if_due()
    assert failure.call_count == 2
    assert capsys.readouterr().out == "[RESPONSE] Degraded: local decision evidence maintenance failed.\n"
    assert record(db).response.disposition is EvidenceDisposition.RECORDED


@pytest.mark.parametrize("fail_migration", [False, True])
def test_v4_upgrade_is_atomic_and_preserves_monitor_and_provider_state(tmp_path, monkeypatch, fail_migration):
    db = SecurityDB(tmp_path)
    saved = checkpoint(tmp_path)
    db.record_and_count(EVENT, NOW, NOW - WINDOW, progress=Progress(None, saved), notification_threshold=1)
    with closing(sqlite3.connect(db.db_path)) as connection, connection:
        set_hold(connection, HoldReason.ABANDONED_ATTEMPT)
        hold_id = connection.execute("SELECT hold_id FROM notification_provider").fetchone()[0]
        release_hold(connection, utc_text(NOW), hold_id)
        set_hold(connection, HoldReason.UNCERTAIN_OUTCOME)
        extend_pause(connection, utc_text(NOW + WINDOW))
        connection.execute("DROP TABLE response_decisions")
        connection.execute("PRAGMA user_version = 4")
    tables = ("alerts", "log_checkpoint", "notification_intents", "notification_provider")
    before = {name: fetch(db, f"SELECT * FROM {name}") for name in tables}
    if fail_migration:
        prepare = database.prepare_response_schema

        def fail_after_ddl(connection, *, create):
            prepare(connection, create=create)
            raise sqlite3.OperationalError("synthetic migration failure")

        with monkeypatch.context() as patch:
            patch.setattr(database, "prepare_response_schema", fail_after_ddl)
            with pytest.raises(sqlite3.OperationalError, match="synthetic migration failure"):
                SecurityDB(tmp_path)
        assert fetch(db, "PRAGMA user_version") == [(4,)]
        assert fetch(db, "SELECT name FROM sqlite_master WHERE name LIKE 'response_decisions%'") == []
        assert {name: fetch(db, f"SELECT * FROM {name}") for name in tables} == before

    reopened = SecurityDB(tmp_path)
    assert fetch(reopened, "PRAGMA user_version") == [(5,)]
    assert {name: fetch(reopened, f"SELECT * FROM {name}") for name in tables} == before
    assert fetch(reopened, "SELECT * FROM response_decisions") == []
    assert reopened.load_checkpoint() == saved


def test_newer_or_invalid_evidence_schema_refuses_startup(tmp_path):
    db = SecurityDB(tmp_path)
    with closing(sqlite3.connect(db.db_path)) as connection, connection:
        connection.execute("PRAGMA user_version = 6")
    with pytest.raises(StorageSchemaError, match="Unsupported"):
        SecurityDB(tmp_path)
    with closing(sqlite3.connect(db.db_path)) as connection, connection:
        connection.execute("PRAGMA user_version = 5")
        connection.execute("DROP INDEX response_decisions_age_idx")
        connection.execute("CREATE INDEX response_decisions_age_idx ON response_decisions (reason)")
    with pytest.raises(StorageSchemaError, match="response evidence schema"):
        SecurityDB(tmp_path)


def test_failure_that_rolls_back_whole_transaction_is_not_reported_as_committed(tmp_path):
    db = SecurityDB(tmp_path)
    first = checkpoint(tmp_path)
    second = replace(first, offset=80)
    db.advance_checkpoint(Progress(None, first))
    with closing(sqlite3.connect(db.db_path)) as connection, connection:
        connection.execute("""
            CREATE TRIGGER reject_evidence BEFORE INSERT ON response_decisions
            BEGIN SELECT RAISE(ROLLBACK, 'synthetic rollback'); END
        """)
    with pytest.raises(sqlite3.IntegrityError, match="synthetic rollback"):
        record(db, progress=Progress(first, second))
    assert fetch(db, "SELECT * FROM response_decisions") == []
    assert fetch(db, "SELECT * FROM alerts") == []
    assert fetch(db, "SELECT * FROM notification_intents") == []
    assert db.load_checkpoint() == first

    with closing(sqlite3.connect(db.db_path)) as connection, connection:
        connection.execute("DROP TRIGGER reject_evidence")
    reopened = SecurityDB(tmp_path)
    assert record(reopened, progress=Progress(first, second)).response.outcome is SimulationOutcome.SIMULATED
    assert reopened.load_checkpoint() == second


def test_ignored_evidence_insert_is_reported_as_degraded(tmp_path):
    db = SecurityDB(tmp_path)
    with closing(sqlite3.connect(db.db_path)) as connection, connection:
        connection.execute("""
            CREATE TRIGGER ignore_evidence BEFORE INSERT ON response_decisions
            BEGIN SELECT RAISE(IGNORE); END
        """)

    start = checkpoint(tmp_path)
    result = record(db, progress=Progress(None, start))
    assert result.response.disposition is EvidenceDisposition.STORAGE_FAILURE
    assert result.response.outcome is SimulationOutcome.NOT_RUN
    assert fetch(db, "SELECT * FROM response_decisions") == []
    assert fetch(db, "SELECT COUNT(*) FROM alerts") == [(1,)]
    assert fetch(db, "SELECT COUNT(*) FROM notification_intents") == [(1,)]
    assert db.load_checkpoint() == start


def test_recoverable_notification_failure_does_not_change_response(tmp_path):
    db = SecurityDB(tmp_path)
    with closing(sqlite3.connect(db.db_path)) as connection, connection:
        connection.execute("""
            CREATE TRIGGER reject_notification BEFORE INSERT ON notification_intents
            BEGIN SELECT RAISE(ABORT, 'synthetic notification failure'); END
        """)

    start = checkpoint(tmp_path)
    result = record(db, progress=Progress(None, start))
    assert result.response.disposition is EvidenceDisposition.RECORDED
    assert result.response.outcome is SimulationOutcome.SIMULATED
    assert fetch(db, "SELECT outcome FROM response_decisions") == [("simulated",)]
    assert fetch(db, "SELECT COUNT(*) FROM alerts") == [(1,)]
    assert fetch(db, "SELECT * FROM notification_intents") == []
    assert db.load_checkpoint() == start

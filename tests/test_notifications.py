import sqlite3
from contextlib import closing
from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone
from threading import Event, Thread
from unittest.mock import Mock

import pytest

from src import database, notification_store, sqlite_state
from src.checkpoints import Checkpoint, CheckpointError, Progress
from src.database import SecurityDB
from src.events import DetectionEvent
from src.notifications import DeliveryState, TransportResult, dispatch_once, run_delivery, should_queue
from src.sqlite_state import StorageBusyError, StorageSchemaError, utc_text


NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
WINDOW = timedelta(minutes=5)
EVENT = DetectionEvent(
    "ssh_failed_password", "2001:db8::1", "synthetic raw log with private markers", "openssh", None
)


@pytest.fixture
def checkpoint(tmp_path):
    return Checkpoint(str(tmp_path / "synthetic.log"), "1:2:0", "a" * 32, 8, "b" * 64)


def record(db, at=NOW, *, event=EVENT, threshold=1, progress=None):
    return db.record_and_count(
        event, at, at - WINDOW, progress=progress, notification_threshold=threshold
    )


def query(db, sql, parameters=()):
    with closing(sqlite3.connect(db.db_path)) as connection:
        return connection.execute(sql, parameters).fetchall()


def outcomes(db):
    return query(db, """
        SELECT state, attempts, failure_category, next_attempt_at
        FROM notification_intents ORDER BY id
    """)


@pytest.mark.parametrize(
    ("count", "threshold", "queues"), [(1, None, False), (1, 2, False), (2, 2, True), (3, 2, False)]
)
def test_notification_policy(count, threshold, queues):
    assert should_queue(count, threshold) is queues


def test_exact_threshold_and_family_cooldown_preserve_observations(tmp_path):
    db = SecurityDB(tmp_path)
    other_address = replace(EVENT, ip="192.0.2.3")
    other_family = replace(EVENT, rule="sql_injection_attempt", log_source="web_access")
    assert record(db, threshold=2) == 1
    assert record(db, threshold=2) == 2
    assert record(db, threshold=2) == 3
    assert record(db, event=other_address) == 1
    assert record(db, event=other_family) == 1
    assert record(db, NOW + WINDOW) == 1
    assert query(db, "SELECT COUNT(*) FROM alerts") == [(6,)]
    assert query(db, """
        SELECT observation_id, rule_family, observation_count FROM notification_intents ORDER BY id
    """) == [(2, "ssh_authentication", 2), (5, "web_sql_injection", 1), (6, "ssh_authentication", 1)]


def test_intent_survives_restart_and_runs_transport_outside_sqlite_write(tmp_path, checkpoint):
    db = SecurityDB(tmp_path)
    record(db, progress=Progress(None, checkpoint))
    restarted = SecurityDB(tmp_path)
    assert restarted.load_checkpoint() == checkpoint
    assert outcomes(restarted) == [("pending", 0, None, utc_text(NOW))]

    def fake_transport(payload):
        assert asdict(payload) == {
            "notification_id": 1,
            "rule_family": "ssh_authentication",
            "observation_count": 1,
            "window_seconds": 300,
            "ingested_at": NOW,
        }
        assert outcomes(restarted) == [("attempted", 1, None, None)]
        assert record(restarted, threshold=None) == 2
        return TransportResult.ACCEPTED

    transport = Mock(side_effect=fake_transport)
    assert dispatch_once(restarted.notifications, transport, clock=lambda: NOW) == DeliveryState.PROVIDER_ACCEPTED
    assert outcomes(restarted) == [("provider_accepted", 1, None, None)]
    assert dispatch_once(restarted.notifications, transport, clock=lambda: NOW) is None
    transport.assert_called_once()


@pytest.mark.parametrize(
    ("response", "state", "category"),
    [
        (TransportResult.REJECTED, DeliveryState.PERMANENT_FAILURE, "provider_rejected"),
        (TransportResult.UNCERTAIN, DeliveryState.UNCERTAIN, "transport_outcome_unknown"),
        (None, DeliveryState.UNCERTAIN, "transport_outcome_unknown"),
    ],
)
def test_terminal_outcomes_are_not_retried(tmp_path, response, state, category):
    db = SecurityDB(tmp_path)
    record(db)
    transport = Mock(return_value=response)
    assert dispatch_once(db.notifications, transport, clock=lambda: NOW) == state
    assert dispatch_once(db.notifications, transport, clock=lambda: NOW + WINDOW) is None
    assert outcomes(db) == [(state.value, 1, category, None)]
    transport.assert_called_once()


def test_transport_exception_is_sanitized_and_monitoring_can_continue(tmp_path, checkpoint, capsys):
    db = SecurityDB(tmp_path)
    record(db)
    transport = Mock(side_effect=TimeoutError("synthetic sensitive URL and token"))
    assert dispatch_once(db.notifications, transport, clock=lambda: NOW) == DeliveryState.UNCERTAIN
    assert outcomes(db) == [("uncertain", 1, "transport_outcome_unknown", None)]
    assert record(db, threshold=None, progress=Progress(None, checkpoint)) == 2
    assert db.load_checkpoint() == checkpoint
    assert "synthetic sensitive" not in capsys.readouterr().out


def test_bounded_retries_resume_on_schedule_after_restart(tmp_path):
    db = SecurityDB(tmp_path)
    record(db)
    transport = Mock(side_effect=[
        TransportResult.RATE_LIMITED, TransportResult.UNAVAILABLE, TransportResult.UNAVAILABLE
    ])
    first_retry = NOW + timedelta(seconds=30)
    second_retry = first_retry + timedelta(seconds=120)
    assert dispatch_once(db.notifications, transport, clock=lambda: NOW) == DeliveryState.RETRYABLE_FAILURE
    assert outcomes(db) == [("retryable_failure", 1, "rate_limited", utc_text(first_retry))]

    reopened = SecurityDB(tmp_path)
    assert dispatch_once(reopened.notifications, transport, clock=lambda: first_retry - timedelta(seconds=1)) is None
    assert dispatch_once(reopened.notifications, transport, clock=lambda: first_retry) == DeliveryState.RETRYABLE_FAILURE
    assert outcomes(reopened) == [("retryable_failure", 2, "provider_unavailable", utc_text(second_retry))]
    assert dispatch_once(reopened.notifications, transport, clock=lambda: second_retry) == DeliveryState.PERMANENT_FAILURE
    assert dispatch_once(reopened.notifications, transport, clock=lambda: NOW + WINDOW) is None
    assert outcomes(reopened) == [("permanent_failure", 3, "retry_budget_exhausted", None)]
    assert transport.call_count == 3
    assert {call.args[0].notification_id for call in transport.call_args_list} == {1}


def test_stop_prevents_new_attempts_and_interruption_is_recovered_as_uncertain(tmp_path):
    db = SecurityDB(tmp_path)
    record(db)
    record(db, NOW + WINDOW)
    transport = Mock(side_effect=KeyboardInterrupt)
    assert dispatch_once(db.notifications, transport, stop_requested=lambda: True, clock=lambda: NOW) is None
    transport.assert_not_called()
    with pytest.raises(KeyboardInterrupt):
        dispatch_once(db.notifications, transport, clock=lambda: NOW)

    restarted = SecurityDB(tmp_path)
    assert dispatch_once(restarted.notifications, transport, clock=lambda: NOW + WINDOW) is None
    assert restarted.notifications.recover_interrupted(NOW + WINDOW) == 1
    assert restarted.notifications.recover_interrupted(NOW + WINDOW) == 0
    assert outcomes(restarted)[0] == ("uncertain", 1, "interrupted_attempt", None)
    assert restarted.notifications.claim(NOW + WINDOW) is None
    assert restarted.notifications.health(NOW + WINDOW).provider_hold
    assert outcomes(restarted)[1] == ("pending", 0, None, utc_text(NOW + WINDOW))
    transport.assert_called_once()


def test_failed_outcome_write_preserves_committed_detection_and_does_not_resend(
    tmp_path, checkpoint, monkeypatch
):
    db = SecurityDB(tmp_path)
    record(db, progress=Progress(None, checkpoint))
    transport = Mock(return_value=TransportResult.ACCEPTED)
    monkeypatch.setattr(db.notifications, "finish", Mock(side_effect=sqlite3.OperationalError))
    with pytest.raises(sqlite3.OperationalError):
        dispatch_once(db.notifications, transport, clock=lambda: NOW)

    reopened = SecurityDB(tmp_path)
    assert reopened.load_checkpoint() == checkpoint
    assert query(reopened, "SELECT message FROM alerts") == [(EVENT.message,)]
    assert reopened.notifications.recover_interrupted(NOW) == 1
    assert dispatch_once(reopened.notifications, transport, clock=lambda: NOW) is None
    transport.assert_called_once()


@pytest.mark.parametrize(
    ("result", "end_state", "category"),
    [
        (TransportResult.ACCEPTED, "provider_accepted", None),
        (TransportResult.UNCERTAIN, "uncertain", "transport_outcome_unknown"),
    ],
)
def test_isolated_worker_finishes_in_flight_without_blocking_monitor(
    tmp_path, checkpoint, result, end_state, category
):
    db = SecurityDB(tmp_path)
    record(db, progress=Progress(None, checkpoint))
    record(db, NOW + WINDOW)
    stop, entered, release = Event(), Event(), Event()

    def blocked_transport(_payload):
        entered.set()
        if not release.wait(5):
            raise RuntimeError("The test did not release its fake transport.")
        return result

    transport = Mock(side_effect=blocked_transport)
    worker = Thread(
        target=run_delivery, args=(SecurityDB(tmp_path).notifications, transport, stop),
        kwargs={"clock": lambda: NOW + WINDOW}, daemon=True,
    )
    worker.start()
    try:
        assert entered.wait(5)
        assert outcomes(db)[0] == ("attempted", 1, None, None)
        advanced = replace(checkpoint, offset=16)
        assert record(db, NOW + WINDOW, threshold=None, progress=Progress(checkpoint, advanced)) == 2
        assert db.load_checkpoint() == advanced
        stop.set()
        assert worker.is_alive()
    finally:
        stop.set()
        release.set()
        worker.join(timeout=5)

    assert not worker.is_alive()
    assert outcomes(db) == [
        (end_state, 1, category, None), ("pending", 0, None, utc_text(NOW + WINDOW))
    ]
    transport.assert_called_once()


def test_delivery_lifecycle_stops_on_outcome_storage_error_and_recovers_on_restart(
    tmp_path, checkpoint, monkeypatch
):
    db = SecurityDB(tmp_path)
    record(db, progress=Progress(None, checkpoint))
    record(db, NOW + WINDOW)
    clock = lambda: NOW + WINDOW
    monkeypatch.setattr(sqlite_state, "BUSY_TIMEOUT_SECONDS", 0.01)
    monkeypatch.setattr(sqlite_state, "RETRY_DELAYS", ())
    # A rollback-journal reader permits the outcome write but prevents its commit.
    with closing(sqlite3.connect(db.db_path, isolation_level=None)) as reader:
        def accept_and_hold_read_lock(_payload):
            reader.execute("BEGIN")
            reader.execute("SELECT COUNT(*) FROM alerts").fetchone()
            return TransportResult.ACCEPTED

        failing = Mock(side_effect=accept_and_hold_read_lock)
        with pytest.raises(StorageBusyError, match="during notification outcome"):
            run_delivery(db.notifications, failing, Event(), clock=clock)
    failing.assert_called_once()
    assert outcomes(db)[0] == ("attempted", 1, None, None)

    reopened = SecurityDB(tmp_path)
    assert reopened.load_checkpoint() == checkpoint
    stop = Event()
    stop.set()
    untouched = Mock()
    run_delivery(reopened.notifications, untouched, stop, clock=clock)
    untouched.assert_not_called()
    assert outcomes(reopened)[0] == ("attempted", 1, None, None)
    stop.clear()

    def stop_after_first_poll(_seconds):
        stop.set()

    monkeypatch.setattr(stop, "wait", stop_after_first_poll)
    resumed = Mock()
    run_delivery(reopened.notifications, resumed, stop, clock=clock)
    resumed.assert_not_called()
    assert reopened.notifications.health(clock()).provider_hold
    assert outcomes(reopened) == [
        ("uncertain", 1, "interrupted_attempt", None), ("pending", 0, None, utc_text(NOW + WINDOW))
    ]
    assert query(reopened, "SELECT COUNT(*) FROM alerts") == [(2,)]


@pytest.mark.parametrize("limit", ["MAX_PENDING", "MAX_RECORDS"])
def test_capacity_is_reported_without_replacing_pending_work(tmp_path, checkpoint, monkeypatch, capsys, limit):
    monkeypatch.setattr(notification_store, limit, 1)
    db = SecurityDB(tmp_path)
    record(db)
    assert record(db, NOW + WINDOW, progress=Progress(None, checkpoint)) == 1
    assert record(db, NOW + 2 * WINDOW) == 1

    assert db.load_checkpoint() == checkpoint
    assert query(db, "SELECT COUNT(*) FROM alerts") == [(3,)]
    assert outcomes(db) == [("pending", 0, None, utc_text(NOW))]
    assert capsys.readouterr().out.count("Degraded: queue capacity reached") == 1


def test_optional_enqueue_failure_rolls_back_only_intent(tmp_path, checkpoint, monkeypatch, capsys):
    db = SecurityDB(tmp_path)
    original_enqueue = database.enqueue

    def fail_after_insert(*args, **kwargs):
        original_enqueue(*args, **kwargs)
        raise sqlite3.OperationalError("synthetic sensitive path")

    monkeypatch.setattr(database, "enqueue", fail_after_insert)
    assert record(db, progress=Progress(None, checkpoint)) == 1
    assert db.load_checkpoint() == checkpoint
    assert query(db, "SELECT COUNT(*) FROM alerts") == [(1,)]
    assert outcomes(db) == []
    printed = capsys.readouterr().out
    assert "Degraded: local queue write failed" in printed
    assert "synthetic sensitive" not in printed


def test_stale_checkpoint_rolls_back_intent_and_observation(tmp_path, checkpoint):
    db = SecurityDB(tmp_path)
    db.advance_checkpoint(Progress(None, checkpoint))
    with pytest.raises(CheckpointError):
        record(db, progress=Progress(None, replace(checkpoint, offset=16)))
    assert db.load_checkpoint() == checkpoint
    assert query(db, "SELECT COUNT(*) FROM alerts") == [(0,)]
    assert outcomes(db) == []
    assert record(db, progress=Progress(checkpoint, replace(checkpoint, offset=16))) == 1
    assert len(outcomes(db)) == 1


def test_stale_work_expires_explicitly_and_outcomes_outlive_observation_retention(
    tmp_path, checkpoint, monkeypatch
):
    db = SecurityDB(tmp_path)
    record(db, progress=Progress(None, checkpoint))
    record(db, NOW + WINDOW)
    boundary = NOW + notification_store.PENDING_AGE
    assert db.purge_expired(boundary) == 2
    assert db.load_checkpoint() == checkpoint

    assert db.notifications.claim(boundary + WINDOW) is None
    monkeypatch.setattr(notification_store, "MAINTENANCE_BATCH", 1)
    expired_at = boundary + WINDOW
    assert db.notifications.maintain(expired_at) == (1, 0)
    assert outcomes(db)[0] == ("permanent_failure", 0, "expired", None)
    assert db.notifications.maintain(expired_at) == (1, 0)
    assert query(db, "SELECT observation_id FROM notification_intents ORDER BY id") == [(1,), (2,)]

    outcome_boundary = expired_at + notification_store.OUTCOME_AGE
    assert db.notifications.maintain(outcome_boundary) == (0, 0)
    assert db.notifications.maintain(outcome_boundary + timedelta(seconds=1)) == (0, 1)
    assert len(outcomes(db)) == 1
    assert db.load_checkpoint() == checkpoint


@pytest.mark.parametrize("fail_migration", [False, True])
def test_upgrade_v1_preserves_evidence_and_checkpoint_transactionally(
    tmp_path, checkpoint, monkeypatch, fail_migration
):
    db = SecurityDB(tmp_path)
    record(db, threshold=None, progress=Progress(None, checkpoint))
    with closing(sqlite3.connect(db.db_path)) as connection, connection:
        connection.execute("DROP TABLE notification_intents")
        connection.execute("DROP TABLE notification_provider")
        connection.execute("PRAGMA user_version = 1")
    before = query(db, "SELECT * FROM alerts")

    if fail_migration:
        prepare = database.prepare_notification_schema

        def fail_after_ddl(connection, *, create: bool):
            prepare(connection, create=create)
            raise sqlite3.OperationalError("simulated migration failure")

        monkeypatch.setattr(database, "prepare_notification_schema", fail_after_ddl)
        with pytest.raises(sqlite3.OperationalError, match="simulated migration failure"):
            SecurityDB(tmp_path)
        assert query(db, "PRAGMA user_version") == [(1,)]
        assert query(db, "SELECT name FROM sqlite_master WHERE name LIKE 'notification%'") == []
    else:
        reopened = SecurityDB(tmp_path)
        assert query(reopened, "PRAGMA user_version") == [(database.SCHEMA_VERSION,)]
        assert outcomes(reopened) == []
    assert query(db, "SELECT * FROM alerts") == before
    assert db.load_checkpoint() == checkpoint


def test_current_schema_rejects_missing_notification_objects(tmp_path):
    db = SecurityDB(tmp_path)
    with closing(sqlite3.connect(db.db_path)) as connection, connection:
        connection.execute("DROP INDEX notifications_family_idx")
    with pytest.raises(StorageSchemaError, match="unrecognized notification schema"):
        SecurityDB(tmp_path)

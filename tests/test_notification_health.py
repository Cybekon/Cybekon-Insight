import sqlite3
from contextlib import closing
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock

import pytest

from src import correlation, database, notification_store
from src.checkpoints import Checkpoint, Progress
from src.database import SecurityDB
from src.events import DetectionEvent
from src.notifications import DeliveryState, TransportOutcome, TransportResult, dispatch_once
from src.sqlite_state import utc_text


NOW = datetime(2026, 2, 1, tzinfo=timezone.utc)
WINDOW = timedelta(minutes=5)
ONE = DetectionEvent("ssh_failed_password", "192.0.2.11", "synthetic raw evidence", "openssh", None)
TWO = replace(ONE, rule="sql_injection_attempt", log_source="web_access")


def record(db, event=ONE, now=NOW, threshold=1, progress=None):
    return db.record_and_count(
        event, now, now - WINDOW, progress=progress, notification_threshold=threshold
    )


def query(db, sql):
    with closing(sqlite3.connect(db.db_path)) as connection:
        return connection.execute(sql).fetchall()


@pytest.mark.parametrize(
    ("outcome", "seconds", "state"),
    [
        (TransportOutcome(TransportResult.RATE_LIMITED), 30, DeliveryState.RETRYABLE_FAILURE),
        (TransportOutcome(TransportResult.RATE_LIMITED, 70), 70, DeliveryState.RETRYABLE_FAILURE),
        (TransportOutcome(TransportResult.RETRY_AFTER_EXCEEDS_LIMIT, 901), 901, DeliveryState.PERMANENT_FAILURE),
    ],
)
def test_provider_pause_blocks_other_intents_and_expires_across_restart(tmp_path, outcome, seconds, state):
    db = SecurityDB(tmp_path)
    record(db)
    record(db, TWO)
    transport = Mock(return_value=outcome)
    assert dispatch_once(db.notifications, transport, clock=lambda: NOW) == state
    reopened = SecurityDB(tmp_path)
    just_before = NOW + timedelta(seconds=seconds, microseconds=-1)
    deadline = NOW + timedelta(seconds=seconds)
    assert reopened.notifications.health(just_before).provider_pause_until == utc_text(deadline)
    assert dispatch_once(reopened.notifications, transport, clock=lambda: just_before) is None
    transport.assert_called_once()
    assert reopened.notifications.health(deadline).provider_pause_until is None
    accepted = Mock(return_value=TransportResult.ACCEPTED)
    assert dispatch_once(reopened.notifications, accepted, clock=lambda: deadline) == DeliveryState.PROVIDER_ACCEPTED
    assert accepted.call_args.args[0].notification_id == 2


def test_long_pause_outlives_expired_work(tmp_path):
    db = SecurityDB(tmp_path)
    record(db)
    record(db, TWO)
    two_days = timedelta(days=2)
    limited = TransportOutcome(TransportResult.RETRY_AFTER_EXCEEDS_LIMIT, int(two_days.total_seconds()))
    assert dispatch_once(db.notifications, lambda _: limited, clock=lambda: NOW) == DeliveryState.PERMANENT_FAILURE
    assert db.notifications.maintain(NOW + timedelta(days=1)) == (1, 0)
    assert db.notifications.health(NOW + timedelta(days=1)).expired == 1
    second_day = NOW + two_days
    record(db, TWO, second_day - timedelta(seconds=1))
    assert db.notifications.claim(second_day - timedelta(microseconds=1)) is None
    assert db.notifications.claim(second_day).payload.notification_id == 3


def test_overlong_hint_creates_durable_operator_hold(tmp_path):
    db = SecurityDB(tmp_path)
    record(db)
    record(db, TWO)
    limited = TransportOutcome(TransportResult.RETRY_AFTER_EXCEEDS_LIMIT)
    assert dispatch_once(db.notifications, lambda _: limited, clock=lambda: NOW) == DeliveryState.PERMANENT_FAILURE
    reopened = SecurityDB(tmp_path)
    assert reopened.notifications.health(NOW).provider_hold
    assert reopened.notifications.claim(NOW + WINDOW) is None
    assert query(reopened, "SELECT state FROM notification_intents ORDER BY id") == [
        ("permanent_failure",), ("pending",)
    ]


def test_provider_pause_survives_retry_budget_exhaustion(tmp_path):
    db = SecurityDB(tmp_path)
    record(db)
    limit = Mock(return_value=TransportOutcome(TransportResult.RATE_LIMITED, 45))
    second = NOW + timedelta(seconds=45)
    third = second + timedelta(seconds=120)
    assert dispatch_once(db.notifications, limit, clock=lambda: NOW) == DeliveryState.RETRYABLE_FAILURE
    assert dispatch_once(db.notifications, limit, clock=lambda: second) == DeliveryState.RETRYABLE_FAILURE
    assert dispatch_once(db.notifications, limit, clock=lambda: third) == DeliveryState.PERMANENT_FAILURE
    assert record(db, TWO, third) == 1
    assert db.notifications.claim(third + timedelta(seconds=119)) is None
    assert db.notifications.claim(third + timedelta(seconds=120)).payload.notification_id == 2


@pytest.mark.parametrize("legacy", ["pending-rate-limit", "overlong", "migration-failure"])
def test_schema_v2_migration_preserves_rows_and_conservatively_seeds_throttle(tmp_path, monkeypatch, legacy):
    db = SecurityDB(tmp_path)
    checkpoint = Checkpoint(str(tmp_path / "synthetic.log"), "1:2:0", "a" * 32, 8, "b" * 64)
    record(db, progress=Progress(None, checkpoint))
    limited = (
        TransportOutcome(TransportResult.RETRY_AFTER_EXCEEDS_LIMIT) if legacy == "overlong"
        else TransportOutcome(TransportResult.RATE_LIMITED, 70)
    )
    dispatch_once(db.notifications, lambda _: limited, clock=lambda: NOW)
    before_intents = query(db, "SELECT * FROM notification_intents")
    before_observations = query(db, "SELECT * FROM alerts")
    with closing(sqlite3.connect(db.db_path)) as connection, connection:
        connection.execute("DROP TABLE notification_provider")
        connection.execute("PRAGMA user_version = 2")

    if legacy == "migration-failure":
        prepare = database.prepare_provider_schema

        def fail_after_ddl(connection, *, create):
            prepare(connection, create=create)
            raise sqlite3.OperationalError("synthetic migration failure")

        monkeypatch.setattr(database, "prepare_provider_schema", fail_after_ddl)
        with pytest.raises(sqlite3.OperationalError, match="synthetic migration failure"):
            SecurityDB(tmp_path)
        assert query(db, "PRAGMA user_version") == [(2,)]
        assert query(db, "SELECT name FROM sqlite_master WHERE name = 'notification_provider'") == []
    else:
        reopened = SecurityDB(tmp_path)
        assert query(reopened, "PRAGMA user_version") == [(database.SCHEMA_VERSION,)]
        health = reopened.notifications.health(NOW)
        if legacy == "overlong":
            assert health.provider_hold
        else:
            assert health.provider_pause_until == utc_text(NOW + timedelta(seconds=70))
    assert query(db, "SELECT * FROM notification_intents") == before_intents
    assert query(db, "SELECT * FROM alerts") == before_observations
    assert db.load_checkpoint() == checkpoint


def test_failed_provider_throttle_write_rolls_back_outcome_and_recovery_holds_provider(tmp_path):
    db = SecurityDB(tmp_path)
    record(db)
    record(db, TWO)
    with closing(sqlite3.connect(db.db_path)) as connection, connection:
        connection.execute("""
            CREATE TRIGGER reject_throttle BEFORE INSERT ON notification_provider
            BEGIN SELECT RAISE(ABORT, 'synthetic throttle write failure'); END
        """)
        with pytest.raises(sqlite3.IntegrityError, match="synthetic throttle write failure"):
            dispatch_once(db.notifications, lambda _: TransportResult.RATE_LIMITED, clock=lambda: NOW)
        connection.execute("DROP TRIGGER reject_throttle")
    assert query(db, "SELECT state FROM notification_intents ORDER BY id") == [("attempted",), ("pending",)]
    assert query(db, "SELECT * FROM notification_provider") == []
    reopened = SecurityDB(tmp_path)
    assert reopened.notifications.recover_interrupted(NOW) == 1
    assert reopened.notifications.health(NOW).provider_hold
    assert reopened.notifications.claim(NOW) is None


def test_local_health_summarizes_suppression_without_new_rows_or_sensitive_data(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(notification_store, "MAX_PENDING", 1)
    monkeypatch.setattr(correlation, "utc_now", lambda: NOW)
    db = SecurityDB(tmp_path)
    record(db, threshold=None)
    record(db, threshold=3)
    record(db, threshold=3)
    record(db, replace(ONE, ip="192.0.2.16"))
    record(db, TWO)
    health = db.notifications.health(NOW)
    assert health.saturated
    assert dict(health.states)["pending"] == 1
    assert dict(health.admission_counts) == {
        "queued": 1, "disabled": 1, "threshold_ineligible": 1, "cooldown": 1,
        "capacity": 1, "storage_failure": 0,
    }
    db.notifications.report_monitor_health("queue")
    db.notifications.report_monitor_health("queue")
    output = capsys.readouterr().out
    assert output.count("Local health") == 1
    assert "mode=queue delivery=unavailable_in_monitor saturated=true" in output
    assert "cooldown=1 capacity=1" in output
    assert ONE.ip not in output and ONE.message not in output
    assert query(db, "SELECT COUNT(*) FROM alerts") == [(5,)]

    reopened = SecurityDB(tmp_path)
    assert not any(count for _, count in reopened.notifications.health(NOW).admission_counts)
    assert reopened.notifications.maintain(NOW + timedelta(days=1)) == (1, 0)
    after = reopened.notifications.health(NOW + timedelta(days=1))
    assert after.expired == 1
    assert dict(after.states)["permanent_failure"] == 1
    assert not after.saturated


def test_invalid_throttle_timestamp_holds_delivery_and_is_not_reported(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(correlation, "utc_now", lambda: NOW)
    db = SecurityDB(tmp_path)
    record(db)
    value = "/private/synthetic/state-path"
    with closing(sqlite3.connect(db.db_path)) as connection, connection:
        connection.execute("INSERT INTO notification_provider (slot, not_before) VALUES (1, ?)", (value,))
    assert db.notifications.claim(NOW) is None
    db.notifications.report_monitor_health("queue")
    output = capsys.readouterr().out
    assert "provider_throttle=operator_hold" in output
    assert value not in output

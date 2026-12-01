import json
import socket
import sqlite3
import subprocess
from contextlib import closing
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from http.client import HTTPSConnection
from multiprocessing import get_context
from multiprocessing.process import BaseProcess
from pathlib import Path
from threading import Event, Thread
from time import monotonic, sleep
from unittest.mock import Mock

import pytest

from src import database, notification_control
from src.checkpoints import Checkpoint, Progress
from src.database import SecurityDB
from src.delivery_lock import DeliveryBusyError, DeliveryLockError, delivery_lock
from src.delivery_supervisor import _deliver_in_child, run_supervised_delivery
from src.events import DetectionEvent
from src.notifications import DeliveryState, NotificationPayload, TransportOutcome, TransportResult, dispatch_once
from src.provider_control import HoldControlError, HoldReason, extend_pause
from src.sqlite_state import utc_text


NOW = datetime(2026, 2, 1, tzinfo=timezone.utc)
WINDOW = timedelta(minutes=5)
ONE = DetectionEvent("ssh_failed_password", "192.0.2.11", "synthetic raw evidence", "openssh", None)
TWO = replace(ONE, rule="sql_injection_attempt", log_source="web_access")


def record(db, event=ONE, now=NOW, threshold=1, progress=None):
    return db.record_and_count(event, now, now - WINDOW, progress=progress, notification_threshold=threshold)


def query(db, sql):
    with closing(sqlite3.connect(db.db_path)) as connection:
        return connection.execute(sql).fetchall()


def checkpoint_in(directory):
    return Checkpoint(str(directory / "synthetic.log"), "1:2:0", "a" * 32, 8, "b" * 64)


def start_hold(db, now=NOW):
    outcome = TransportOutcome(TransportResult.RETRY_AFTER_EXCEEDS_LIMIT)
    assert dispatch_once(db.notifications, lambda _: outcome, clock=lambda: now) == DeliveryState.PERMANENT_FAILURE
    status, attempted = db.notifications.operator_status(now)
    assert not attempted
    assert status.hold.reason == HoldReason.OVERLONG_INTERVAL
    return status.hold


def args(db, action, *options):
    return ["--state-dir", str(db.db_folder), action, *options]


def await_marker(marker):
    deadline = monotonic() + 6
    while not marker.exists() and monotonic() < deadline:
        sleep(0.02)
    assert marker.exists()


def stop_process(process):
    if process.is_alive():
        process.kill()
    process.join(timeout=5)
    assert not process.is_alive()
    process.close()


@dataclass(frozen=True)
class WaitingTransport:
    marker: Path

    def __call__(self, _payload):
        self.marker.touch()
        sleep(20)


def supervised_owner(folder, marker):
    db = SecurityDB(folder)
    run_supervised_delivery(db.notifications, WaitingTransport(marker), Event(), clock=lambda: NOW)


def orphaned_worker(lock_path, marker):
    with delivery_lock(lock_path):
        marker.touch()
        sleep(20)


def test_owner_excludes_competing_dispatch_and_recovery_while_monitor_remains_writable(tmp_path):
    db = SecurityDB(tmp_path)
    second = SecurityDB(tmp_path)
    checkpoint = checkpoint_in(tmp_path)
    record(db, progress=Progress(None, checkpoint))
    entered, leave = Event(), Event()
    results = []

    def transport(_payload):
        entered.set()
        if not leave.wait(5):
            raise RuntimeError("Synthetic delivery did not stop.")
        return TransportResult.ACCEPTED

    owner = Thread(target=lambda: results.append(dispatch_once(db.notifications, transport, clock=lambda: NOW)))
    owner.start()
    try:
        assert entered.wait(5)
        never_send = Mock()
        with pytest.raises(DeliveryBusyError):
            dispatch_once(second.notifications, never_send, clock=lambda: NOW)
        with pytest.raises(DeliveryBusyError):
            second.notifications.recover_interrupted(NOW)
        with pytest.raises(DeliveryBusyError):
            second.notifications.release_operator_hold(NOW, "a" * 32, confirm_provider_clear=True)
        never_send.assert_not_called()
        assert query(db, "SELECT state FROM notification_intents") == [("attempted",)]
        advanced = replace(checkpoint, offset=16)
        assert record(second, TWO, progress=Progress(checkpoint, advanced)) == 1
        assert second.load_checkpoint() == advanced
    finally:
        leave.set()
        owner.join(timeout=5)
    assert not owner.is_alive()
    assert results == [DeliveryState.PROVIDER_ACCEPTED]
    with second.notifications.delivery_ownership():
        assert query(second, "SELECT state FROM notification_intents ORDER BY id") == [
            ("provider_accepted",), ("pending",)
        ]


def test_abrupt_owner_exit_releases_locks_and_recovers_without_replay(tmp_path):
    db = SecurityDB(tmp_path)
    record(db)
    record(db, TWO)
    marker = tmp_path / "synthetic-worker-started"
    process = get_context("spawn").Process(target=supervised_owner, args=(tmp_path, marker))
    process.start()
    try:
        await_marker(marker)
        with pytest.raises(DeliveryBusyError):
            with delivery_lock(db.notifications.worker_lock):
                pytest.fail("The supervised child is actively holding this worker lock.")
        with pytest.raises(DeliveryBusyError):
            db.notifications.recover_interrupted(NOW)
        assert query(db, "SELECT state FROM notification_intents ORDER BY id") == [("attempted",), ("pending",)]
    finally:
        stop_process(process)

    deadline = monotonic() + 5
    while True:
        try:
            assert db.notifications.recover_interrupted(NOW) == 1
            break
        except DeliveryBusyError:
            if monotonic() >= deadline:
                raise
            sleep(0.02)
    provider, attempted = db.notifications.operator_status(NOW)
    assert not attempted and provider.hold.reason == HoldReason.ABANDONED_ATTEMPT
    db.notifications.release_operator_hold(NOW, provider.hold.identifier, confirm_provider_clear=True)
    accepted = Mock(return_value=TransportResult.ACCEPTED)
    reopened = SecurityDB(tmp_path)
    assert dispatch_once(reopened.notifications, accepted, clock=lambda: NOW) == DeliveryState.PROVIDER_ACCEPTED
    assert accepted.call_args.args[0].notification_id == 2
    assert query(reopened, "SELECT state FROM notification_intents ORDER BY id") == [
        ("uncertain",), ("provider_accepted",)
    ]


def test_release_and_recovery_refuse_surviving_worker_without_owner(tmp_path):
    db = SecurityDB(tmp_path)
    record(db)
    hold = start_hold(db)
    marker = tmp_path / "synthetic-worker-lock"
    process = get_context("spawn").Process(
        target=orphaned_worker, args=(db.notifications.worker_lock, marker)
    )
    process.start()
    try:
        await_marker(marker)
        with pytest.raises(DeliveryBusyError):
            db.notifications.release_operator_hold(NOW, hold.identifier, confirm_provider_clear=True)
        with pytest.raises(DeliveryBusyError):
            db.notifications.recover_interrupted(NOW)
    finally:
        stop_process(process)
    assert db.notifications.release_operator_hold(
        NOW, hold.identifier, confirm_provider_clear=True,
    ).identifier == hold.identifier


def test_cancelled_owner_call_prevents_late_child_submission(tmp_path):
    db = SecurityDB(tmp_path)
    marker = tmp_path / "synthetic-worker-must-not-submit"
    payload = NotificationPayload(1, "ssh_authentication", 1, 300, NOW)
    context = get_context("spawn")
    result_reader, result_writer = context.Pipe(duplex=False)
    cancel_reader, cancel_writer = context.Pipe(duplex=False)
    with result_reader, result_writer, cancel_reader, cancel_writer:
        cancel_writer.close()
        child = context.Process(
            target=_deliver_in_child,
            args=(WaitingTransport(marker), payload, result_writer, cancel_reader,
                  db.notifications.worker_lock, monotonic() + 10),
        )
        child.start()
        try:
            child.join(timeout=5)
            assert child.exitcode == 0
        finally:
            stop_process(child)
    assert not marker.exists()
    with db.notifications.delivery_ownership():
        assert db.notifications.worker_lock.is_file()


def test_lock_paths_are_stable_and_unsafe_paths_refuse_ownership(tmp_path):
    db = SecurityDB(tmp_path)
    path = db.notifications.worker_lock
    path.mkdir()
    with pytest.raises(DeliveryLockError, match="regular"):
        with db.notifications.delivery_ownership():
            pytest.fail("A directory cannot be used as a lock file.")
    path.rmdir()
    with db.notifications.delivery_ownership():
        assert path.is_file()
    with db.notifications.delivery_ownership():
        assert path.is_file()


@pytest.fixture
def operator_guard(monkeypatch):
    guard = Mock(side_effect=AssertionError("Notification operator commands must stay local."))
    monkeypatch.setattr(HTTPSConnection, "connect", guard)
    monkeypatch.setattr(socket, "getaddrinfo", guard)
    monkeypatch.setattr(socket.socket, "connect", guard)
    monkeypatch.setattr(subprocess, "Popen", guard)
    monkeypatch.setattr(BaseProcess, "start", guard)
    monkeypatch.setattr(notification_control, "utc_now", lambda: NOW)
    yield
    guard.assert_not_called()


def test_status_is_read_only_and_release_requires_explicit_review(tmp_path, operator_guard, capsys):
    db = SecurityDB(tmp_path)
    record(db)
    hold = start_hold(db)
    # Inspect also works while an owner is active, with no attempt to take ownership.
    with db.notifications.delivery_ownership():
        assert notification_control.main(args(db, "status")) == 0
    status = json.loads(capsys.readouterr().out)
    assert status["hold"] == {"identifier": hold.identifier, "reason": "overlong_interval"}
    assert status["pause_until"] is None and not status["attempted_intent"]
    with pytest.raises(SystemExit) as missing:
        notification_control.main(args(db, "release-hold", "--hold-id", hold.identifier))
    assert missing.value.code == 2
    capsys.readouterr()
    assert notification_control.main(
        args(db, "release-hold", "--hold-id", "a" * 32, "--confirm-provider-clear")
    ) == 1
    assert "No matching" in capsys.readouterr().out

    assert notification_control.main(
        args(db, "release-hold", "--hold-id", hold.identifier, "--confirm-provider-clear")
    ) == 0
    released = json.loads(capsys.readouterr().out)
    assert released == {
        "identifier": hold.identifier, "reason": "overlong_interval", "released_at": utc_text(NOW),
    }
    reopened = SecurityDB(tmp_path)
    assert notification_control.main(args(reopened, "status")) == 0
    status = json.loads(capsys.readouterr().out)
    assert status["hold"] is None and status["last_release"] == released


def test_release_stale_id_refuses_new_hold_and_keeps_finite_pause(tmp_path):
    db = SecurityDB(tmp_path)
    record(db)
    first = start_hold(db)
    db.notifications.release_operator_hold(NOW, first.identifier, confirm_provider_clear=True)
    second_time = NOW + WINDOW
    record(db, now=second_time)
    second = start_hold(db, second_time)
    assert first.identifier != second.identifier
    with pytest.raises(HoldControlError, match="No matching"):
        db.notifications.release_operator_hold(second_time, first.identifier, confirm_provider_clear=True)
    with pytest.raises(HoldControlError, match="requires"):
        db.notifications.release_operator_hold(second_time, second.identifier, confirm_provider_clear=False)

    due = second_time + timedelta(seconds=70)
    with closing(sqlite3.connect(db.db_path)) as connection, connection:
        extend_pause(connection, utc_text(due))
    provider, _ = db.notifications.operator_status(second_time)
    assert provider.pause_until == utc_text(due) and provider.hold == second
    with pytest.raises(HoldControlError, match="pause is still active"):
        db.notifications.release_operator_hold(second_time, second.identifier, confirm_provider_clear=True)
    assert db.notifications.claim(second_time) is None
    assert db.notifications.release_operator_hold(
        due, second.identifier, confirm_provider_clear=True,
    ).identifier == second.identifier
    assert query(db, "SELECT COUNT(*) FROM notification_provider") == [(1,)]


def test_control_recover_preserves_uncertain_attempt_and_records_reason(tmp_path, operator_guard, capsys):
    db = SecurityDB(tmp_path)
    record(db)
    assert db.notifications.claim(NOW) is not None
    assert notification_control.main(args(db, "status")) == 0
    assert json.loads(capsys.readouterr().out)["attempted_intent"] is True
    assert notification_control.main(args(db, "recover")) == 0
    assert "Recovered abandoned attempts: 1" in capsys.readouterr().out
    assert notification_control.main(args(db, "status")) == 0
    status = json.loads(capsys.readouterr().out)
    assert not status["attempted_intent"] and status["hold"]["reason"] == "abandoned_attempt"
    assert query(db, "SELECT state, attempts FROM notification_intents") == [("uncertain", 1)]


def test_invalid_state_is_visible_without_releasing_or_leaking_values(tmp_path, operator_guard, capsys):
    db = SecurityDB(tmp_path)
    record(db)
    hold = start_hold(db)
    private_marker = "synthetic private control record"
    with closing(sqlite3.connect(db.db_path)) as connection, connection:
        connection.execute("UPDATE notification_provider SET not_before = ?", (private_marker,))
    assert notification_control.main(args(db, "status")) == 1
    status_out = capsys.readouterr().out
    assert json.loads(status_out)["invalid"] is True
    assert private_marker not in status_out
    assert notification_control.main(args(db, "recover")) == 1
    assert notification_control.main(
        args(db, "release-hold", "--hold-id", hold.identifier, "--confirm-provider-clear")
    ) == 1
    assert private_marker not in capsys.readouterr().out
    assert query(db, "SELECT not_before FROM notification_provider") == [(private_marker,)]


def test_status_requires_existing_current_schema_without_creating_state(tmp_path, operator_guard, capsys):
    missing = tmp_path / "missing-state"
    assert notification_control.main(["--state-dir", str(missing), "status"]) == 1
    assert not missing.exists()
    assert "could not be opened safely" in capsys.readouterr().out
    db = SecurityDB(tmp_path)
    assert notification_control.main(args(db, "status")) == 0
    status = json.loads(capsys.readouterr().out)
    assert status["hold"] is None and not status["attempted_intent"]
    assert not list(tmp_path.glob("*.delivery-*.lock"))
    with closing(sqlite3.connect(db.db_path)) as connection, connection:
        connection.execute("PRAGMA user_version = 3")
    assert notification_control.main(args(db, "status")) == 1
    assert "current state schema" in capsys.readouterr().out
    assert query(db, "PRAGMA user_version") == [(3,)]
    assert not db.notifications.worker_lock.exists()


def test_damaged_database_and_invalid_cli_arguments_do_not_expose_details(tmp_path, operator_guard, capsys):
    (tmp_path / "security_events.db").write_bytes(b"synthetic unreadable database")
    assert notification_control.main(["--state-dir", str(tmp_path), "status"]) == 1
    printed = capsys.readouterr().out
    assert "unreadable or damaged" in printed
    assert str(tmp_path) not in printed
    marker = "synthetic-private-input"
    with pytest.raises(SystemExit) as invalid:
        notification_control.main(["--state-dir", str(tmp_path), "status", marker])
    assert invalid.value.code == 2
    assert marker not in capsys.readouterr().err


def test_released_uncertain_worker_intent_stays_terminal_after_restart(tmp_path):
    db = SecurityDB(tmp_path)
    record(db)
    record(db, TWO)
    outcome = Mock(return_value=TransportResult.DEADLINE_EXCEEDED)
    assert dispatch_once(db.notifications, outcome, clock=lambda: NOW) == DeliveryState.UNCERTAIN
    provider, _ = db.notifications.operator_status(NOW)
    assert provider.hold.reason == HoldReason.UNCERTAIN_OUTCOME
    db.notifications.release_operator_hold(NOW, provider.hold.identifier, confirm_provider_clear=True)
    reopened = SecurityDB(tmp_path)
    accept = Mock(return_value=TransportResult.ACCEPTED)
    assert dispatch_once(reopened.notifications, accept, clock=lambda: NOW) == DeliveryState.PROVIDER_ACCEPTED
    assert accept.call_args.args[0].notification_id == 2
    assert query(reopened, "SELECT state, attempts FROM notification_intents ORDER BY id") == [
        ("uncertain", 1), ("provider_accepted", 1)
    ]


def test_failed_release_write_preserves_hold_and_release_evidence(tmp_path):
    db = SecurityDB(tmp_path)
    record(db)
    hold = start_hold(db)
    with closing(sqlite3.connect(db.db_path)) as connection, connection:
        connection.execute("""
            CREATE TRIGGER reject_release BEFORE UPDATE ON notification_provider
            WHEN NEW.released_at IS NOT NULL
            BEGIN SELECT RAISE(ABORT, 'synthetic release write failure'); END
        """)
        with pytest.raises(sqlite3.IntegrityError, match="synthetic release write failure"):
            db.notifications.release_operator_hold(NOW, hold.identifier, confirm_provider_clear=True)
        connection.execute("DROP TRIGGER reject_release")
    reopened = SecurityDB(tmp_path)
    provider, _ = reopened.notifications.operator_status(NOW)
    assert provider.hold == hold and provider.last_release is None


@pytest.mark.parametrize("legacy", ["finite", "hold", "rollback"])
def test_v3_control_migration_preserves_existing_state(tmp_path, monkeypatch, legacy):
    db = SecurityDB(tmp_path)
    checkpoint = checkpoint_in(tmp_path)
    record(db, progress=Progress(None, checkpoint))
    stored = utc_text(NOW + WINDOW) if legacy == "finite" else None
    with closing(sqlite3.connect(db.db_path)) as connection, connection:
        connection.execute("DROP TABLE notification_provider")
        connection.execute("CREATE TABLE notification_provider (slot INTEGER PRIMARY KEY CHECK (slot = 1), not_before TEXT)")
        connection.execute("INSERT INTO notification_provider VALUES (1, ?)", (stored,))
        connection.execute("PRAGMA user_version = 3")
    before_intents = query(db, "SELECT * FROM notification_intents")
    before_alerts = query(db, "SELECT * FROM alerts")
    if legacy == "rollback":
        prepare = database.prepare_provider_schema

        def fail(connection, *, create, upgrade=False):
            prepare(connection, create=create, upgrade=upgrade)
            raise sqlite3.OperationalError("Synthetic migration failure.")

        monkeypatch.setattr(database, "prepare_provider_schema", fail)
        with pytest.raises(sqlite3.OperationalError, match="Synthetic migration failure"):
            SecurityDB(tmp_path)
        assert query(db, "PRAGMA user_version") == [(3,)]
        assert query(db, "SELECT * FROM notification_provider") == [(1, None)]
    else:
        reopened = SecurityDB(tmp_path)
        assert query(reopened, "PRAGMA user_version") == [(database.SCHEMA_VERSION,)]
        provider, _ = reopened.notifications.operator_status(NOW)
        if legacy == "finite":
            assert provider.pause_until == stored and provider.hold is None
        else:
            assert provider.hold.reason == HoldReason.LEGACY_UNKNOWN and provider.pause_until is None
    assert query(db, "SELECT * FROM notification_intents") == before_intents
    assert query(db, "SELECT * FROM alerts") == before_alerts
    assert db.load_checkpoint() == checkpoint

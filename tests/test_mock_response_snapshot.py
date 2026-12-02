import json
import multiprocessing
import os
import socket
import sqlite3
import subprocess
from contextlib import closing, contextmanager
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from unittest.mock import Mock

import pytest

from src import mock_response_lifecycle, mock_response_snapshot
from src.checkpoints import Checkpoint, Progress
from src.correlation import ThresholdDecision
from src.database import SecurityDB
from src.detector import DetectionEngine
from src.mock_response_executor import MockAction, MockEntry, MockExecutor, MockPermit
from src.mock_response_lifecycle import MockResponseLifecycle, MockStatus, MockTime
from src.mock_response_snapshot import (
    LOCK_NAME, MAX_SNAPSHOT_BYTES, SNAPSHOT_NAME, TEMP_NAME, MockSnapshotError, open_mock_journal,
)
from src.notifications import DeliveryState, TransportResult, dispatch_once
from src.provider_control import HoldReason, extend_pause, set_hold
from src.response_policy import ResponseMode, ResponsePolicy
from src.sqlite_state import utc_text


GENERATION = "1" * 32
NOW = datetime(2026, 12, 4, 12, tzinfo=timezone.utc)
ACTION = MockAction("a" * 32, 1, "192.0.2.12", NOW, 120)
PERMIT = MockPermit(ACTION, NOW + timedelta(seconds=40))
UNRELATED = MockEntry("other", "f" * 32, ACTION.kind, "192.0.2.120", None)
POLICY = ResponsePolicy(ResponseMode.SIMULATE, local_ssh_attested=True)
CRASH_EXIT = 73
WAIT_SECONDS = 12


def at(seconds=0, *, elapsed=None):
    return MockTime(NOW + timedelta(seconds=seconds), seconds if elapsed is None else elapsed)


def decision(action=ACTION):
    return POLICY.evaluate(action.target, "openssh", ThresholdDecision(1, 1))


def coordinator(journal, executor, started=None):
    return MockResponseLifecycle(journal, executor, started or at())


def fake_executor(*, permits=(PERMIT,), entries=()):
    return MockExecutor(permits=permits, entries=entries)


def synthetic_failure(*_args, **_kwargs):
    raise OSError("synthetic private storage diagnostic")


@pytest.fixture
def snapshot_dir(tmp_path):
    directory = tmp_path / "response"
    directory.mkdir(mode=0o700)
    return directory


@contextmanager
def guard_effects():
    forbidden = Mock(side_effect=AssertionError("Privileged and external effects are forbidden"))
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(subprocess, "Popen", forbidden)
        patch.setattr(os, "system", forbidden)
        patch.setattr(socket, "getaddrinfo", forbidden)
        patch.setattr(socket, "socket", forbidden)
        for name in ("posix_spawn", "setuid", "setgid"):
            if hasattr(os, name):
                patch.setattr(os, name, forbidden)
        yield forbidden
        forbidden.assert_not_called()


def test_snapshot_creation_and_reopen_preserve_consumption_and_terminal_outcome(snapshot_dir):
    fake = fake_executor(entries=(UNRELATED,))
    with guard_effects(), open_mock_journal(snapshot_dir, GENERATION, initialize=True) as journal:
        assert journal.snapshot() == ()
        lifecycle = coordinator(journal, fake)
        assert lifecycle.submit(ACTION, decision(), at()).status is MockStatus.APPLIED
        assert lifecycle.rollback(ACTION.action_id, at(2)).status is MockStatus.ROLLED_BACK
        committed = journal.snapshot()
        assert committed[0].permit == PERMIT
        assert committed[0].admitted_at == NOW
    assert lifecycle.submit(ACTION, decision(), at(3)).status is MockStatus.EVIDENCE_DEGRADED
    assert fake.snapshot() == (UNRELATED,)
    with pytest.raises(MockSnapshotError, match="requires unused state"):
        with open_mock_journal(snapshot_dir, GENERATION, initialize=True):
            pytest.fail("Existing state must be preserved")

    image = json.loads((snapshot_dir / SNAPSHOT_NAME).read_bytes())
    assert image["payload"]["version"] == 1
    assert image["payload"]["generation"] == GENERATION
    assert image["payload"]["records"][0]["expires_at"] == ACTION.expires_at.isoformat(timespec="microseconds")
    assert (snapshot_dir / LOCK_NAME).is_file()
    assert not (snapshot_dir / TEMP_NAME).exists()
    if os.name == "posix":
        assert (snapshot_dir / SNAPSHOT_NAME).stat().st_mode & 0o777 == 0o600

    with guard_effects(), open_mock_journal(snapshot_dir, GENERATION) as reopened:
        assert reopened.snapshot() == committed
        clock = at(3, elapsed=0)
        restarted = coordinator(reopened, fake, clock)
        assert restarted.submit(ACTION, decision(), clock).reason == "duplicate_request"
        assert restarted.reconcile(ACTION.action_id, clock).status is MockStatus.ROLLED_BACK
        assert fake.snapshot() == (UNRELATED,)


def write_signed(path, payload):
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("ascii")
    path.write_bytes(json.dumps({"payload": payload, "sha256": sha256(encoded).hexdigest()}).encode("ascii"))


@pytest.mark.parametrize(
    "damage",
    ["empty", "overlarge", "bad_json", "duplicate_key", "wrong_digest", "version", "generation",
     "invalid_time", "deadline", "missing_permit", "wrong_scope", "stale_permit", "duplicate_action",
     "duplicate_decision", "same_target", "invalid_phase", "invalid_pending", "record_limit"],
)
def test_untrusted_snapshot_is_rejected_and_preserved(snapshot_dir, damage):
    with open_mock_journal(snapshot_dir, GENERATION, initialize=True) as journal:
        assert coordinator(journal, fake_executor()).submit(ACTION, decision(), at()).status is MockStatus.APPLIED
    path = snapshot_dir / SNAPSHOT_NAME
    envelope = json.loads(path.read_bytes())
    payload = envelope["payload"]
    row = payload["records"][0]
    if damage == "version":
        payload["version"] = 2
    elif damage == "generation":
        payload["generation"] = "2" * 32
    elif damage == "invalid_time":
        row["updated_at"] = "2026-99-04T12:00:00.000000+00:00"
    elif damage == "deadline":
        row["expires_at"] = row["issued_at"]
    elif damage == "missing_permit":
        del row["permit_valid_until"]
    elif damage == "wrong_scope":
        row["permit_scope"] = "unexpected"
    elif damage == "stale_permit":
        row["permit_valid_until"] = row["admitted_at"]
    elif damage == "duplicate_action":
        payload["records"].append(row | {"decision_id": 2, "target": "192.0.2.20"})
    elif damage == "duplicate_decision":
        payload["records"].append(row | {"action_id": "b" * 32, "target": "192.0.2.20"})
    elif damage == "same_target":
        payload["records"].append(row | {"action_id": "b" * 32, "decision_id": 2})
    elif damage == "invalid_phase":
        row["status"] = "mock_reconciliation_required"
    elif damage == "invalid_pending":
        row["status"] = "mock_removal_pending"
    elif damage == "record_limit":
        payload["records"] *= 65
    raw_failures = {
        "empty": b"",
        "overlarge": b" " * (MAX_SNAPSHOT_BYTES + 1),
        "bad_json": b'{"payload":',
        "duplicate_key": b'{"payload":null,"payload":null,"sha256":null}',
        "wrong_digest": json.dumps(envelope | {"sha256": "0" * 64}).encode("ascii"),
    }
    if damage in raw_failures:
        path.write_bytes(raw_failures[damage])
    else:
        write_signed(path, payload)

    original = path.read_bytes()
    with pytest.raises(MockSnapshotError):
        with open_mock_journal(snapshot_dir, GENERATION):
            pytest.fail("Invalid state reached the lifecycle")
    assert path.read_bytes() == original
    assert not (snapshot_dir / TEMP_NAME).exists()


def test_missing_snapshot_requires_explicit_initialization(snapshot_dir):
    with pytest.raises(MockSnapshotError):
        with open_mock_journal(snapshot_dir, GENERATION):
            pytest.fail("An ordinary reopen must not initialize a missing snapshot")
    assert not (snapshot_dir / SNAPSHOT_NAME).exists()


def test_linked_snapshot_is_rejected_without_changing_original(snapshot_dir):
    with open_mock_journal(snapshot_dir, GENERATION, initialize=True):
        pass
    path = snapshot_dir / SNAPSHOT_NAME
    before = path.read_bytes()
    link = snapshot_dir / "synthetic-hardlink"
    os.link(path, link)
    with pytest.raises(MockSnapshotError, match="without links"):
        with open_mock_journal(snapshot_dir, GENERATION):
            pytest.fail("Linked state must be rejected")
    assert link.read_bytes() == path.read_bytes() == before


@pytest.mark.parametrize("stage", ["open_temporary", "file_sync", "replace", "directory_sync"])
def test_admission_write_failure_causes_zero_mock_mutation(snapshot_dir, monkeypatch, stage):
    fake = fake_executor()
    apply = Mock(wraps=fake.apply)
    monkeypatch.setattr(fake, "apply", apply)
    with open_mock_journal(snapshot_dir, GENERATION, initialize=True) as journal:
        path = snapshot_dir / SNAPSHOT_NAME
        original = path.read_bytes()
        with monkeypatch.context() as patch:
            if stage == "open_temporary":
                patch.setattr(mock_response_snapshot.os, "open", synthetic_failure)
            elif stage == "file_sync":
                patch.setattr(mock_response_snapshot.os, "fsync", synthetic_failure)
            elif stage == "replace":
                patch.setattr(mock_response_snapshot.os, "replace", synthetic_failure)
            else:
                patch.setattr(mock_response_snapshot, "_sync_directory", synthetic_failure)
            lifecycle = coordinator(journal, fake)
            result = lifecycle.submit(ACTION, decision(), at())
        assert result.status is MockStatus.EVIDENCE_DEGRADED
        assert result.reason == "journal_write_unconfirmed"
        assert journal.degraded and journal.snapshot() == ()
        assert lifecycle.submit(ACTION, decision(), at(1)).reason == "journal_unavailable"
        assert (path.read_bytes() == original) is (stage != "directory_sync")
        apply.assert_not_called()
    with open_mock_journal(snapshot_dir, GENERATION) as reopened:
        if stage == "directory_sync":
            assert reopened.get(ACTION.action_id).status is MockStatus.APPLY_PENDING
            assert coordinator(reopened, fake).reconcile(ACTION.action_id, at(1)).status is MockStatus.APPLY_FAILED
        else:
            assert reopened.snapshot() == ()
            assert reopened.degraded is (stage in ("file_sync", "replace"))
    apply.assert_not_called()


def test_damaged_live_image_is_never_overwritten(snapshot_dir):
    with open_mock_journal(snapshot_dir, GENERATION, initialize=True) as journal:
        path = snapshot_dir / SNAPSHOT_NAME
        path.write_bytes(b"synthetic damaged image")
        fake = fake_executor()
        result = coordinator(journal, fake).submit(ACTION, decision(), at())
        assert result.status is MockStatus.EVIDENCE_DEGRADED
        assert journal.degraded
    assert path.read_bytes() == b"synthetic damaged image"
    assert fake.snapshot() == ()


def test_outcome_persistence_failure_fences_writer_until_exact_reconciliation(snapshot_dir, monkeypatch):
    fake = fake_executor(entries=(UNRELATED,))
    with open_mock_journal(snapshot_dir, GENERATION, initialize=True) as journal:
        lifecycle = coordinator(journal, fake)
        apply = fake.apply

        with monkeypatch.context() as patch:
            def mutate_then_fail_outcome(action, now):
                assert apply(action, now)
                patch.setattr(mock_response_snapshot, "_replace_image", synthetic_failure)
                return True

            patch.setattr(fake, "apply", mutate_then_fail_outcome)
            result = lifecycle.submit(ACTION, decision(), at())
        assert result.status is MockStatus.EVIDENCE_DEGRADED
        assert journal.get(ACTION.action_id).status is MockStatus.APPLY_PENDING
        assert lifecycle.reconcile(ACTION.action_id, at(1)).status is MockStatus.EVIDENCE_DEGRADED
        assert lifecycle.rollback(ACTION.action_id, at(1)).status is MockStatus.EVIDENCE_DEGRADED
        assert fake.snapshot() == (UNRELATED, MockEntry.expected(ACTION))

    with open_mock_journal(snapshot_dir, GENERATION) as reopened:
        recovered_fake = fake_executor(permits=(), entries=fake.snapshot())
        recovered = coordinator(reopened, recovered_fake, at(2, elapsed=0))
        assert recovered.reconcile(ACTION.action_id, at(2, elapsed=0)).status is MockStatus.APPLIED
        assert reopened.get(ACTION.action_id).permit == PERMIT
        assert recovered_fake.snapshot() == fake.snapshot()


def _crash_worker(directory, boundary, connection):
    with guard_effects() as forbidden, open_mock_journal(directory, GENERATION) as journal:
        executor = fake_executor(entries=(UNRELATED,))
        lifecycle = coordinator(journal, executor)

        def interrupt(*_args):
            forbidden.assert_not_called()
            connection.send((executor.snapshot(), os.geteuid() if os.name == "posix" else None))
            os._exit(CRASH_EXIT)

        def stop_after(method):
            def invoke(*args):
                assert method(*args) is True
                interrupt()
            return invoke

        with pytest.MonkeyPatch.context() as patch:
            if boundary == "before_admission":
                patch.setattr(journal, "save", interrupt)
            elif boundary == "during_snapshot_write":
                patch.setattr(mock_response_snapshot.os, "fsync", interrupt)
            elif boundary == "after_admission":
                patch.setattr(executor, "apply", interrupt)
            elif boundary == "after_apply":
                patch.setattr(executor, "apply", stop_after(executor.apply))
            else:
                assert lifecycle.submit(ACTION, decision(), at()).status is MockStatus.APPLIED
                hook = interrupt if boundary == "during_remove" else stop_after(executor.remove)
                patch.setattr(executor, "remove", hook)
                lifecycle.rollback(ACTION.action_id, at(1))
                raise AssertionError("Expected crash before removal outcome commit")
            lifecycle.submit(ACTION, decision(), at())
            raise AssertionError("Expected crash during admission or apply")


def _hold_writer(directory, connection):
    with open_mock_journal(directory, GENERATION):
        connection.send("locked")
        connection.poll(WAIT_SECONDS)


@contextmanager
def child_process(function, directory, *args):
    if os.name == "posix" and os.geteuid() == 0:
        pytest.skip("Synthetic crash processes require an unprivileged account")
    ctx = multiprocessing.get_context("spawn")
    parent, child = ctx.Pipe()
    with parent, child:
        process = ctx.Process(target=function, args=(directory, *args, child))
        process.start()
        child.close()
        try:
            yield process, parent
        finally:
            if process.is_alive():
                process.kill()
            process.join(WAIT_SECONDS)
            assert not process.is_alive()
            process.close()


@pytest.mark.parametrize(
    ("boundary", "phase", "observed", "recovered"),
    [
        ("before_admission", None, False, None),
        ("during_snapshot_write", None, False, None),
        ("after_admission", MockStatus.APPLY_PENDING, False, MockStatus.APPLY_FAILED),
        ("after_apply", MockStatus.APPLY_PENDING, True, MockStatus.APPLIED),
        ("during_remove", MockStatus.REMOVAL_PENDING, True, MockStatus.APPLIED),
        ("after_remove", MockStatus.REMOVAL_PENDING, False, MockStatus.ROLLED_BACK),
    ],
)
def test_process_crash_reopens_exact_state_without_replay(snapshot_dir, boundary, phase, observed, recovered):
    with open_mock_journal(snapshot_dir, GENERATION, initialize=True):
        pass
    with child_process(_crash_worker, snapshot_dir, boundary) as (process, parent):
        assert parent.poll(WAIT_SECONDS), "Synthetic child did not reach its crash boundary"
        entries, uid = parent.recv()
        process.join(WAIT_SECONDS)
        assert process.exitcode == CRASH_EXIT
    if os.name == "posix":
        assert uid == os.geteuid() and uid != 0
    expected = (UNRELATED, MockEntry.expected(ACTION)) if observed else (UNRELATED,)
    assert entries == expected

    with open_mock_journal(snapshot_dir, GENERATION) as reopened:
        if phase is None:
            assert reopened.snapshot() == ()
            assert reopened.degraded is (boundary == "during_snapshot_write")
            assert (snapshot_dir / TEMP_NAME).exists() is reopened.degraded
            return
        before = reopened.get(ACTION.action_id)
        assert before.status is phase
        assert before.action.expires_at == ACTION.expires_at
        assert before.permit == PERMIT
        assert before.admitted_at == NOW
        fake = fake_executor(entries=entries)
        apply, remove = Mock(wraps=fake.apply), Mock(wraps=fake.remove)
        with pytest.MonkeyPatch.context() as patch, guard_effects():
            patch.setattr(fake, "apply", apply)
            patch.setattr(fake, "remove", remove)
            clock = at(2, elapsed=0)
            lifecycle = coordinator(reopened, fake, clock)
            assert lifecycle.submit(ACTION, decision(), clock).status is MockStatus.RECONCILIATION_REQUIRED
            assert lifecycle.reconcile(ACTION.action_id, clock).status is recovered
        apply.assert_not_called()
        remove.assert_not_called()
        assert fake.snapshot() == expected
    with open_mock_journal(snapshot_dir, GENERATION) as final:
        assert final.get(ACTION.action_id).status is recovered


def test_another_process_cannot_write_and_termination_releases_lock(snapshot_dir):
    with open_mock_journal(snapshot_dir, GENERATION, initialize=True):
        pass
    with child_process(_hold_writer, snapshot_dir) as (process, parent):
        assert parent.poll(WAIT_SECONDS) and parent.recv() == "locked"
        assert process.is_alive()
        with pytest.raises(MockSnapshotError, match="writer is unavailable"):
            with open_mock_journal(snapshot_dir, GENERATION):
                pytest.fail("A concurrent owner obtained the writer lock")
    with open_mock_journal(snapshot_dir, GENERATION) as reopened:
        assert reopened.snapshot() == ()


def test_restart_clock_regression_and_expiry_do_not_renew_action(snapshot_dir):
    fake = fake_executor(entries=(UNRELATED,))
    with open_mock_journal(snapshot_dir, GENERATION, initialize=True) as journal:
        lifecycle = coordinator(journal, fake, at(10))
        assert lifecycle.submit(ACTION, decision(), at(10)).status is MockStatus.APPLIED
    with open_mock_journal(snapshot_dir, GENERATION) as reopened:
        clock = at(5, elapsed=0)
        lifecycle = coordinator(reopened, fake, clock)
        assert lifecycle.submit(ACTION, decision(), clock).reason == "utc_clock_regressed"
        assert lifecycle.expire_due(clock) == ()
        assert reopened.get(ACTION.action_id).action.expires_at == ACTION.expires_at
    with open_mock_journal(snapshot_dir, GENERATION) as reopened:
        clock = at(125, elapsed=0)
        lifecycle = coordinator(reopened, fake, clock)
        assert lifecycle.submit(ACTION, decision(), clock).reason == "stale_action"
        assert lifecycle.expire_due(clock)[0].status is MockStatus.EXPIRED
        assert lifecycle.expire_due(clock) == ()
        assert fake.snapshot() == (UNRELATED,)
        assert reopened.get(ACTION.action_id).permit == PERMIT


def test_reopen_before_expiry_uses_remaining_budget_and_cannot_renew_grant(snapshot_dir):
    fake = fake_executor(entries=(UNRELATED,))
    with open_mock_journal(snapshot_dir, GENERATION, initialize=True) as journal:
        assert coordinator(journal, fake).submit(ACTION, decision(), at()).status is MockStatus.APPLIED
    renewed = replace(PERMIT, valid_until=NOW + timedelta(seconds=55))
    repeated_fake = fake_executor(permits=(renewed,), entries=fake.snapshot())
    with open_mock_journal(snapshot_dir, GENERATION) as reopened:
        clock = at(45, elapsed=0)
        lifecycle = coordinator(reopened, repeated_fake, clock)
        assert lifecycle.submit(ACTION, decision(), clock).reason == "duplicate_request"
        assert reopened.get(ACTION.action_id).permit == PERMIT
        assert reopened.get(ACTION.action_id).action.expires_at == ACTION.expires_at
        assert lifecycle.expire_due(at(43, elapsed=74)) == ()
        assert lifecycle.expire_due(at(43, elapsed=75))[0].status is MockStatus.EXPIRED
        assert repeated_fake.snapshot() == (UNRELATED,)


def test_capacity_retains_consumed_grants_and_recovery_records(snapshot_dir, monkeypatch):
    monkeypatch.setattr(mock_response_lifecycle, "MAX_MOCK_RECORDS", 2)
    monkeypatch.setattr(mock_response_snapshot, "MAX_MOCK_RECORDS", 2)
    second = replace(ACTION, action_id="b" * 32, decision_id=2, target="192.0.2.20")
    third = replace(ACTION, action_id="c" * 32, decision_id=3, target="192.0.2.30")
    fake = fake_executor(permits=(PERMIT, replace(PERMIT, action=second), replace(PERMIT, action=third)))
    with open_mock_journal(snapshot_dir, GENERATION, initialize=True) as journal:
        lifecycle = coordinator(journal, fake)
        lifecycle.submit(ACTION, decision(), at())
        lifecycle.rollback(ACTION.action_id, at(1))
        lifecycle.submit(second, decision(second), at(2))
    with open_mock_journal(snapshot_dir, GENERATION) as reopened:
        clock = at(3, elapsed=0)
        lifecycle = coordinator(reopened, fake, clock)
        prior = reopened.snapshot()
        assert lifecycle.submit(third, decision(third), clock).reason == "mock_journal_capacity"
        assert reopened.snapshot() == prior
        assert tuple(record.permit.action for record in prior) == (ACTION, second)
        assert fake.snapshot() == (MockEntry.expected(second),)
        assert lifecycle.expire_due(at(120, elapsed=117))[0].status is MockStatus.EXPIRED
        assert len(reopened.snapshot()) == 2


def test_response_storage_failure_is_independent_of_monitor_and_provider_state(snapshot_dir, tmp_path, monkeypatch):
    db = SecurityDB(tmp_path / "monitor")
    first = Checkpoint(str(tmp_path / "synthetic.log"), "1:42:0", "a" * 32, 0, "b" * 64)
    advanced = replace(first, offset=120)
    event = DetectionEngine().detect("Failed password for sample from 192.0.2.12 port 2200 ssh2")
    window = timedelta(minutes=5)

    def record(now, progress):
        return db.record_observation(
            event, now, now - window, progress=progress, notification_threshold=1,
            response_threshold=1, response_policy=POLICY,
        )

    record(NOW, Progress(None, first))
    with guard_effects():
        assert dispatch_once(
            db.notifications, lambda _: TransportResult.ACCEPTED, clock=lambda: NOW,
        ) is DeliveryState.PROVIDER_ACCEPTED
    with closing(sqlite3.connect(db.db_path)) as connection, connection:
        set_hold(connection, HoldReason.ABANDONED_ATTEMPT)
        extend_pause(connection, utc_text(NOW + window * 2))
        provider = connection.execute("SELECT * FROM notification_provider").fetchall()
    with open_mock_journal(snapshot_dir, GENERATION, initialize=True) as journal:
        fake = fake_executor()
        monkeypatch.setattr(mock_response_snapshot, "_replace_image", synthetic_failure)
        assert coordinator(journal, fake).submit(ACTION, decision(), at()).status is MockStatus.EVIDENCE_DEGRADED
        assert fake.snapshot() == ()

    record(NOW + window, Progress(first, advanced))
    assert db.load_checkpoint() == advanced
    with closing(sqlite3.connect(db.db_path)) as connection:
        assert connection.execute("PRAGMA user_version").fetchone() == (5,)
        assert connection.execute("SELECT COUNT(*) FROM alerts").fetchone() == (2,)
        assert connection.execute("SELECT state FROM notification_intents ORDER BY id").fetchall() == [
            ("provider_accepted",), ("pending",),
        ]
        assert connection.execute("SELECT * FROM notification_provider").fetchall() == provider

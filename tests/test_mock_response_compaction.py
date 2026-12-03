import json
import os
import sqlite3
from contextlib import closing
from dataclasses import replace
from datetime import timedelta
from threading import Event
from unittest.mock import Mock

import pytest

from src import mock_response_ipc as ipc, mock_response_snapshot as snapshot
from src.checkpoints import Checkpoint, Progress
from src.database import SecurityDB
from src.detector import DetectionEngine
from src.mock_response_executor import (
    MAX_MOCK_DECISION_ID, MAX_MOCK_RECORDS, MockEntry, MockExecutor, MockMatch, MockPermit, ordered_action_id,
)
from src.mock_response_lifecycle import MockRecord, MockStatus
from src.notifications import DeliveryState, TransportResult, dispatch_once
from src.provider_control import HoldReason, extend_pause, set_hold
from src.sqlite_state import utc_text
from test_mock_response_ipc import (
    LINUX_ONLY, WAIT, connect, dirs, exchange, frame, identity_fixture, listening, local_effect_guard, message,
    synthetic_clock,
)
from test_mock_response_snapshot import (
    ACTION, CRASH_EXIT, GENERATION, NOW, PERMIT, UNRELATED, at, child_process, coordinator,
    decision, fake_executor, guard_effects, snapshot_dir, write_signed,
)


def action(number, seconds=0, **changes):
    return replace(
        ACTION, action_id=ordered_action_id(GENERATION, number), decision_id=number,
        issued_at=at(seconds).utc, **changes,
    )


def permit(item):
    return MockPermit(item, item.issued_at + min(item.expires_at - item.issued_at, ipc.MAX_MOCK_REQUEST_AGE))


def submit(lifecycle, fake, item, seconds):
    with fake.one_use_permit(permit(item)):
        return lifecycle.submit(item, decision(item), at(seconds))


def seed(journal, item, status, *, now=NOW):
    assert journal.reserve(item, now) is None
    pending = MockRecord(item, MockStatus.APPLY_PENDING, now, permit=permit(item), admitted_at=now)
    journal.save(pending)
    if status is MockStatus.APPLY_PENDING:
        return pending
    if status is MockStatus.APPLY_FAILED:
        journal.save(replace(pending, status=status))
        return journal.get(item.action_id)
    active = replace(pending, status=MockStatus.APPLIED)
    journal.save(active)
    if status is MockStatus.APPLIED:
        return active
    removal = replace(
        active, status=MockStatus.REMOVAL_PENDING,
        removal_outcome=MockStatus.ROLLED_BACK if status is MockStatus.REMOVAL_PENDING else status,
    )
    journal.save(removal)
    if status is not MockStatus.REMOVAL_PENDING:
        journal.save(replace(removal, status=status, removal_outcome=None))
    return journal.get(item.action_id)


def open_ordered(directory, **options):
    return snapshot.open_mock_journal(directory, GENERATION, ordered=True, **options)


def test_sustained_256_actions_with_bounded_records_and_restart(snapshot_dir):
    path = snapshot_dir / snapshot.SNAPSHOT_NAME
    fake = MockExecutor(entries=(UNRELATED,))
    completed = 0
    peak_size = 0
    with guard_effects():
        for start in (1, 129):
            with open_ordered(snapshot_dir, initialize=start == 1) as journal:
                lifecycle = coordinator(journal, fake, at(start * 4))
                for number in range(start, start + 128):
                    seconds = number * 4
                    item = action(number, seconds, lifetime_seconds=2)
                    assert journal.reserve(item, at(seconds).utc) is None
                    assert submit(lifecycle, fake, item, seconds).status is MockStatus.APPLIED
                    if number % 2:
                        result = lifecycle.rollback(item.action_id, at(seconds + 1))
                        assert result.status is MockStatus.ROLLED_BACK
                    else:
                        result, = lifecycle.expire_due(at(seconds + 2))
                        assert result.status is MockStatus.EXPIRED
                    completed += 1
                    assert len(journal.snapshot()) <= MAX_MOCK_RECORDS
                    peak_size = max(peak_size, path.stat().st_size)
                assert lifecycle.status(action(1).action_id).status is MockStatus.RETIRED
                assert fake.snapshot() == (UNRELATED,)
            payload = json.loads(path.read_bytes())["payload"]
            assert payload["replay"]["reserved_through"] == completed
            assert len(json.dumps(payload["replay"])) < 160
        with open_ordered(snapshot_dir) as journal:
            lifecycle = coordinator(journal, fake, at(1100))
            first = action(1, 4, lifetime_seconds=2)
            assert submit(lifecycle, fake, first, 1100).status is MockStatus.RETIRED
            assert journal.reserve(action(1, 1100), at(1100).utc) == "decision_sequence_retired"
            assert lifecycle.status(action(256).action_id).status is MockStatus.EXPIRED
            assert lifecycle.status(action(257).action_id).reason == "unknown_action"
    assert completed == 256 and 0 < peak_size < snapshot.MAX_SNAPSHOT_BYTES


@pytest.mark.parametrize(
    ("status", "readback", "elapsed", "removed"),
    [
        (MockStatus.APPLY_PENDING, MockMatch.ABSENT, 120, False),
        (MockStatus.APPLIED, MockMatch.ABSENT, 120, False),
        (MockStatus.REMOVAL_PENDING, MockMatch.ABSENT, 120, False),
        (MockStatus.ROLLED_BACK, MockMatch.CONFLICT, 120, False),
        (MockStatus.EXPIRED, MockMatch.EXACT, 120, False),
        (MockStatus.APPLY_FAILED, MockMatch.UNKNOWN, 120, False),
        (MockStatus.ROLLED_BACK, MockMatch.ABSENT, 59, False),
        (MockStatus.APPLY_FAILED, MockMatch.ABSENT, 60, True),
        (MockStatus.EXPIRED, MockMatch.ABSENT, 120, True),
        (MockStatus.ROLLED_BACK, MockMatch.ABSENT, 120, True),
    ],
)
def test_compaction_requires_aged_terminal_evidence_and_verified_absence(
    snapshot_dir, status, readback, elapsed, removed,
):
    item = action(1)
    with open_ordered(snapshot_dir, initialize=True) as journal:
        original = seed(journal, item, status)
        inspect = Mock(return_value=readback)
        assert journal.compact(at(elapsed).utc, inspect) == int(removed)
        if original.terminal and elapsed >= 60:
            inspect.assert_called_once_with(item)
        else:
            inspect.assert_not_called()
        assert journal.snapshot() == (() if removed else (original,))
    with open_ordered(snapshot_dir) as journal:
        assert journal.retired(item.action_id) is removed
        assert journal.get(item.action_id) == (None if removed else original)
        assert journal.reserve(action(1, 120), at(120).utc) == "decision_sequence_retired"


def test_older_reservation_and_clock_regression_cannot_reopen_grant_window(snapshot_dir):
    fired = action(1)
    held = action(2, 1)
    fake = MockExecutor(entries=(UNRELATED,))
    with open_ordered(snapshot_dir, initialize=True) as journal:
        lifecycle = coordinator(journal, fake)
        assert journal.reserve(fired, NOW) is None
        assert submit(lifecycle, fake, fired, 0).status is MockStatus.APPLIED
        assert lifecycle.rollback(fired.action_id, at(1)).status is MockStatus.ROLLED_BACK
        assert journal.reserve(held, at(1).utc) is None
        assert journal.compact(at(61).utc, fake.inspect) == 1
        assert submit(lifecycle, fake, held, 60).reason == "utc_clock_regressed"
        assert submit(lifecycle, fake, held, 61).reason == "stale_action"
    with open_ordered(snapshot_dir) as journal:
        lifecycle = coordinator(journal, fake, at(10, elapsed=0))
        assert journal.clock_floor == at(61).utc
        assert journal.reserve(action(3, 10), at(10).utc) == "utc_clock_regressed"
        assert submit(lifecycle, fake, held, 10).reason == "utc_clock_regressed"
        assert lifecycle.status(held.action_id).status is MockStatus.RETIRED
        assert journal.reserve(action(2, 62), at(62).utc) == "decision_sequence_retired"
        assert fake.snapshot() == (UNRELATED,)


def test_ordered_identity_exhaustion_and_out_of_order_proposals(snapshot_dir):
    with open_ordered(snapshot_dir, initialize=True) as journal:
        assert journal.reserve(action(2), NOW) is None
        assert journal.reserve(action(1), NOW) == "decision_sequence_retired"
        bad_scope = replace(action(3), action_id=ordered_action_id("2" * 32, 3))
        assert journal.reserve(bad_scope, NOW) == "invalid_action_id"
        assert journal.reserve(action(MAX_MOCK_DECISION_ID), NOW) is None
        fake = MockExecutor()
        lifecycle = coordinator(journal, fake)
        assert submit(lifecycle, fake, action(2), 0).status is MockStatus.APPLIED
    with open_ordered(snapshot_dir) as journal:
        assert journal.retired(action(MAX_MOCK_DECISION_ID).action_id)
        assert journal.reserve(action(3), NOW) == "decision_sequence_retired"
        with pytest.raises(ValueError):
            ordered_action_id(GENERATION, MAX_MOCK_DECISION_ID + 1)


def test_bounded_live_reservations_need_exact_body_and_independent_grant(snapshot_dir):
    with open_ordered(snapshot_dir, initialize=True) as journal:
        fake = MockExecutor()
        lifecycle = coordinator(journal, fake)
        for number in range(1, ipc.MAX_PENDING_PROPOSALS + 1):
            assert journal.reserve(action(number), NOW) is None
        beyond = action(ipc.MAX_PENDING_PROPOSALS + 1)
        assert journal.reserve(beyond, NOW) == "proposal_capacity"
        assert lifecycle.submit(action(1), decision(), at()).reason == "mock_permission_missing"
        assert submit(lifecycle, fake, replace(action(1), target="192.0.2.15"), 0).reason == "action_not_reserved"
        assert submit(lifecycle, fake, beyond, 0).reason == "action_not_reserved"
        journal.discard_proposal(action(1).action_id)
        assert journal.reserve(beyond, NOW) is None
        assert journal.reserve(action(1), NOW) == "decision_sequence_retired"
    with open_ordered(snapshot_dir) as journal:
        assert journal.proposals() == ()
        assert journal.retired(beyond.action_id)


def test_full_active_snapshot_can_roll_back_and_then_recover_capacity(snapshot_dir):
    fake_entries = []
    with open_ordered(snapshot_dir, initialize=True) as journal:
        for number in range(1, MAX_MOCK_RECORDS + 1):
            item = action(number, target=f"198.51.100.{number}")
            seed(journal, item, MockStatus.APPLIED)
            fake_entries.append(MockEntry.expected(item))
    fake = MockExecutor(entries=tuple(fake_entries))
    with open_ordered(snapshot_dir) as journal:
        lifecycle = coordinator(journal, fake)
        extra = action(MAX_MOCK_RECORDS + 1, 1)
        assert journal.reserve(extra, at(1).utc) is None
        assert submit(lifecycle, fake, extra, 1).reason == "mock_journal_capacity"
        assert lifecycle.rollback(fake_entries[0].action_id, at(2)).status is MockStatus.ROLLED_BACK
        assert len(journal.snapshot()) == MAX_MOCK_RECORDS
        assert fake.snapshot() == tuple(fake_entries[1:])
        fresh = action(MAX_MOCK_RECORDS + 2, 63)
        assert journal.reserve(fresh, at(63).utc) is None
        assert submit(lifecycle, fake, fresh, 63).status is MockStatus.APPLIED
        assert lifecycle.status(fake_entries[0].action_id).status is MockStatus.RETIRED


def test_full_unresolved_snapshot_preserves_pending_records_and_permitted_recovery(snapshot_dir):
    with open_ordered(snapshot_dir, initialize=True) as journal:
        for number in range(1, MAX_MOCK_RECORDS + 1):
            seed(journal, action(number, target=f"198.51.100.{number}"), MockStatus.APPLY_PENDING)
        original = journal.snapshot()
        fake = MockExecutor(entries=(UNRELATED,))
        lifecycle = coordinator(journal, fake, at(120))
        extra = action(MAX_MOCK_RECORDS + 1, 120)
        assert journal.reserve(extra, at(120).utc) is None
        assert submit(lifecycle, fake, extra, 120).status is MockStatus.RECONCILIATION_REQUIRED
        assert journal.compact(at(120).utc, fake.inspect) == 0
        assert journal.snapshot() == original
        assert lifecycle.reconcile(action(1).action_id, at(121)).status is MockStatus.APPLY_FAILED
        assert journal.snapshot()[1:] == original[1:]
        assert fake.snapshot() == (UNRELATED,)


def legacy_state(directory):
    fake = fake_executor(entries=(UNRELATED,))
    with snapshot.open_mock_journal(directory, GENERATION, initialize=True) as journal:
        lifecycle = coordinator(journal, fake)
        assert lifecycle.submit(ACTION, decision(), at()).status is MockStatus.APPLIED
        assert lifecycle.rollback(ACTION.action_id, at(1)).status is MockStatus.ROLLED_BACK
        other = replace(ACTION, action_id="b" * 32, decision_id=8, target="192.0.2.13")
        journal.save(MockRecord(other, MockStatus.APPLY_PENDING, NOW, permit=permit(other), admitted_at=NOW))
        return journal.snapshot()


def test_explicit_migration_preserves_legacy_recovery_and_fences_old_decisions(snapshot_dir):
    legacy = legacy_state(snapshot_dir)
    original = (snapshot_dir / snapshot.SNAPSHOT_NAME).read_bytes()
    with pytest.raises(snapshot.MockSnapshotError), open_ordered(snapshot_dir):
        pytest.fail("A regular ordered reopen must decline a restored legacy snapshot")
    assert (snapshot_dir / snapshot.SNAPSHOT_NAME).read_bytes() == original
    with open_ordered(snapshot_dir, migrate=True) as journal:
        assert journal.snapshot() == legacy
        assert journal.reserve(action(8, 2), at(2).utc) == "decision_sequence_retired"
        assert journal.reserve(action(7, 2), at(2).utc) == "decision_sequence_retired"
        assert journal.compact(at(61).utc, MockExecutor(entries=(UNRELATED,)).inspect) == 1
        assert journal.retired(ACTION.action_id)
        assert journal.snapshot() == legacy[1:]
    with pytest.raises(snapshot.MockSnapshotError), snapshot.open_mock_journal(snapshot_dir, GENERATION):
        pytest.fail("Legacy mode must not downgrade an ordered snapshot")
    with open_ordered(snapshot_dir) as journal:
        lifecycle = coordinator(journal, MockExecutor(entries=(UNRELATED,)), at(62))
        assert lifecycle.status(ACTION.action_id).status is MockStatus.RETIRED
        assert lifecycle.status(legacy[1].action.action_id).status is MockStatus.RECONCILIATION_REQUIRED
        assert lifecycle.reconcile(legacy[1].action.action_id, at(62)).status is MockStatus.APPLY_FAILED


@pytest.mark.parametrize("damage", [
    "watermark_regressed", "watermark_boolean", "watermark_overflow", "clock_regressed", "clock_missing",
    "legacy_duplicate", "legacy_oversized", "legacy_invalid", "wrong_action_generation", "newer_version",
])
def test_corrupt_replay_metadata_and_newer_versions_are_preserved(snapshot_dir, damage):
    path = snapshot_dir / snapshot.SNAPSHOT_NAME
    with open_ordered(snapshot_dir, initialize=True) as journal:
        seed(journal, action(1), MockStatus.APPLY_PENDING)
    payload = json.loads(path.read_bytes())["payload"]
    replay = payload["replay"]
    if damage == "watermark_regressed":
        replay["reserved_through"] = 0
    elif damage == "watermark_boolean":
        replay["reserved_through"] = True
    elif damage == "watermark_overflow":
        replay["reserved_through"] = MAX_MOCK_DECISION_ID + 1
    elif damage == "clock_regressed":
        replay["clock_floor"] = at(-1, elapsed=0).utc.isoformat(timespec="microseconds")
    elif damage == "clock_missing":
        replay["clock_floor"] = None
    elif damage.startswith("legacy_"):
        replay["reserved_through"] = 100
        replay["legacy_ids"] = {
            "legacy_duplicate": ["a" * 32] * 2,
            "legacy_oversized": [f"{number:032x}" for number in range(MAX_MOCK_RECORDS + 1)],
            "legacy_invalid": [action(1).action_id],
        }[damage]
    elif damage == "wrong_action_generation":
        payload["records"][0]["action_id"] = ordered_action_id("2" * 32, 1)
    else:
        payload["version"] = snapshot.SNAPSHOT_VERSION + 1
    write_signed(path, payload)
    damaged = path.read_bytes()
    with pytest.raises(snapshot.MockSnapshotError), open_ordered(snapshot_dir):
        pytest.fail("Damaged ordered state opened")
    assert path.read_bytes() == damaged
    assert not (snapshot_dir / snapshot.TEMP_NAME).exists()


def _crash_worker(directory, operation, boundary, connection):
    def interrupt(*_args):
        connection.send("interrupted")
        os._exit(CRASH_EXIT)

    def stop_after(method):
        def invoke(*args):
            method(*args)
            interrupt()
        return invoke

    def arm(patch):
        if boundary == "before_write":
            patch.setattr(snapshot, "_replace_image", interrupt)
        elif boundary == "while_writing":
            if operation == "migration":
                patch.setattr(snapshot.os, "replace", interrupt)
            else:
                patch.setattr(snapshot.os, "fsync", interrupt)
        elif boundary == "after_replace":
            patch.setattr(snapshot.os, "replace", stop_after(snapshot.os.replace))
        else:
            patch.setattr(snapshot._DurableMockJournal, "_publish", stop_after(snapshot._DurableMockJournal._publish))

    with guard_effects(), pytest.MonkeyPatch.context() as patch:
        if operation == "migration":
            arm(patch)
            with open_ordered(directory, migrate=True):
                raise AssertionError("Expected migration interruption")
        with open_ordered(directory) as journal:
            if operation == "admission":
                item = action(2, 62)
                assert journal.reserve(item, at(62).utc) is None
                fake = MockExecutor(entries=(UNRELATED,))
                lifecycle = coordinator(journal, fake, at(62))
                arm(patch)
                submit(lifecycle, fake, item, 62)
            else:
                arm(patch)
                journal.compact(at(61).utc, MockExecutor(entries=(UNRELATED,)).inspect)
    raise AssertionError("Expected snapshot interruption")


@pytest.mark.parametrize(
    ("operation", "boundary", "replaced", "stale"),
    [
        ("compaction", "before_write", False, False),
        ("compaction", "while_writing", False, True),
        ("compaction", "after_replace", True, False),
        ("compaction", "after_confirm", True, False),
        ("admission", "after_replace", True, False),
        ("migration", "before_write", False, False),
        ("migration", "while_writing", False, True),
        ("migration", "after_replace", True, False),
    ],
)
def test_process_interruptions_preserve_recovery_and_replay_fence(snapshot_dir, operation, boundary, replaced, stale):
    if operation == "migration":
        expected = legacy_state(snapshot_dir)
    else:
        with open_ordered(snapshot_dir, initialize=True) as journal:
            expected = (seed(journal, action(1), MockStatus.ROLLED_BACK),)
            if operation == "admission":
                assert journal.compact(at(61).utc, MockExecutor().inspect) == 1
    with child_process(_crash_worker, snapshot_dir, operation, boundary) as (process, parent):
        assert parent.poll(WAIT) and parent.recv() == "interrupted"
        process.join(WAIT)
        assert process.exitcode == CRASH_EXIT
    assert (snapshot_dir / snapshot.TEMP_NAME).exists() is stale
    if operation == "migration":
        with snapshot.open_mock_journal(snapshot_dir, GENERATION, ordered=replaced) as journal:
            assert journal.snapshot() == expected
            assert journal.degraded is stale
        if stale:
            with pytest.raises(snapshot.MockSnapshotError), open_ordered(snapshot_dir, migrate=True):
                pytest.fail("Migration must preserve an ambiguous temporary image")
        return
    with open_ordered(snapshot_dir) as journal:
        fake = MockExecutor(entries=(UNRELATED,))
        assert journal.degraded is stale
        if operation == "admission":
            pending = journal.get(action(2).action_id)
            assert pending.status is MockStatus.APPLY_PENDING and pending.permit == permit(action(2, 62))
            lifecycle = coordinator(journal, fake, at(63))
            assert lifecycle.reconcile(pending.action.action_id, at(63)).status is MockStatus.APPLY_FAILED
        else:
            assert journal.snapshot() == (() if replaced else expected)
        assert journal.retired(action(1).action_id) is replaced
        assert fake.snapshot() == (UNRELATED,)


def _hold_ordered_writer(directory, connection):
    with open_ordered(directory):
        connection.send("locked")
        connection.poll(WAIT)


def test_ordered_snapshot_excludes_concurrent_process_writers(snapshot_dir):
    with open_ordered(snapshot_dir, initialize=True):
        pass
    with child_process(_hold_ordered_writer, snapshot_dir) as (process, parent):
        assert parent.poll(WAIT) and parent.recv() == "locked"
        assert process.is_alive()
        with pytest.raises(snapshot.MockSnapshotError, match="writer is unavailable"), open_ordered(snapshot_dir):
            pytest.fail("A concurrent owner obtained ordered state")
    with open_ordered(snapshot_dir) as journal:
        assert journal.snapshot() == ()


def test_unconfirmed_compaction_fences_admission_and_refuses_rollback_to_older_image(snapshot_dir, monkeypatch):
    path = snapshot_dir / snapshot.SNAPSHOT_NAME
    with open_ordered(snapshot_dir, initialize=True) as journal:
        expected = seed(journal, action(1), MockStatus.ROLLED_BACK)
        before = path.read_bytes()
        real_replace = snapshot._replace_image

        def fail_after_replace(*args):
            real_replace(*args)
            raise OSError("Unconfirmed synthetic write")

        monkeypatch.setattr(snapshot, "_replace_image", fail_after_replace)
        with pytest.raises(snapshot.MockSnapshotError):
            journal.compact(at(60).utc, MockExecutor().inspect)
        assert journal.degraded and journal.snapshot() == (expected,)
        with pytest.raises(snapshot.MockSnapshotError):
            journal.reserve(action(2, 61), at(61).utc)
    monkeypatch.setattr(snapshot, "_replace_image", real_replace)
    with open_ordered(snapshot_dir) as journal:
        assert journal.retired(action(1).action_id)
        path.write_bytes(before)
        with pytest.raises(snapshot.MockSnapshotError):
            journal.reserve(action(2, 61), at(61).utc)
        assert journal.degraded and path.read_bytes() == before


def test_offline_restore_of_valid_ordered_image_has_no_external_rollback_fence(snapshot_dir):
    path = snapshot_dir / snapshot.SNAPSHOT_NAME
    with open_ordered(snapshot_dir, initialize=True) as journal:
        seed(journal, action(1), MockStatus.ROLLED_BACK)
        older = path.read_bytes()
        assert journal.compact(at(60).utc, MockExecutor().inspect) == 1
        assert journal.reserve(action(2, 60), at(60).utc) is None
    latest = path.read_bytes()
    path.write_bytes(older)
    with open_ordered(snapshot_dir) as journal:
        assert journal.get(action(1).action_id).terminal and journal.clock_floor == NOW
        assert not journal.retired(action(2).action_id)
    path.write_bytes(latest)
    with open_ordered(snapshot_dir) as journal:
        assert journal.get(action(1).action_id) is None and journal.clock_floor == at(60).utc
        assert journal.retired(action(2).action_id)


def test_unconfirmed_compaction_blocks_normal_admission_and_keeps_monitor_independent(
    snapshot_dir, tmp_path, monkeypatch,
):
    db = SecurityDB(tmp_path / "monitor")
    first = Checkpoint(os.fspath(tmp_path / "synthetic.log"), "1:42:0", "a" * 32, 0, "b" * 64)
    advanced = replace(first, offset=120)
    event = DetectionEngine().detect("Failed password for sample from 192.0.2.12 port 2200 ssh2")
    window = timedelta(minutes=5)

    def observe(now, progress):
        db.record_observation(event, now, now - window, progress=progress, notification_threshold=1)

    def fail_write(*_args):
        raise OSError("Unconfirmed synthetic compaction")

    observe(NOW, Progress(None, first))
    with guard_effects():
        assert dispatch_once(
            db.notifications, lambda _: TransportResult.ACCEPTED, clock=lambda: NOW,
        ) is DeliveryState.PROVIDER_ACCEPTED
        with closing(sqlite3.connect(db.db_path)) as connection, connection:
            set_hold(connection, HoldReason.ABANDONED_ATTEMPT)
            extend_pause(connection, utc_text(NOW + window * 2))
            provider = connection.execute("SELECT * FROM notification_provider").fetchall()
        with open_ordered(snapshot_dir, initialize=True) as journal:
            for number in range(1, MAX_MOCK_RECORDS + 1):
                seed(journal, action(number, target=f"198.51.100.{number}"), MockStatus.APPLY_FAILED)
            fake = MockExecutor(entries=(UNRELATED,))
            lifecycle = coordinator(journal, fake, at(61))
            candidate = action(MAX_MOCK_RECORDS + 1, 61)
            assert journal.reserve(candidate, at(61).utc) is None
            monkeypatch.setattr(snapshot, "_replace_image", fail_write)
            assert submit(lifecycle, fake, candidate, 61).reason == "journal_write_unconfirmed"
            assert len(journal.snapshot()) == MAX_MOCK_RECORDS and journal.degraded
            assert fake.snapshot() == (UNRELATED,)
            observe(NOW + window, Progress(first, advanced))
    assert db.load_checkpoint() == advanced
    with closing(sqlite3.connect(db.db_path)) as connection:
        assert connection.execute("PRAGMA user_version").fetchone() == (5,)
        assert connection.execute("SELECT COUNT(*) FROM alerts").fetchone() == (2,)
        assert connection.execute("SELECT state FROM notification_intents ORDER BY id").fetchall() == [
            ("provider_accepted",), ("pending",),
        ]
        assert connection.execute("SELECT * FROM notification_provider").fetchall() == provider


def wire(operation, item, **fields):
    return message(operation, item, version=2, **fields)


@LINUX_ONLY
def test_ordered_ipc_keeps_roles_and_returns_retired_without_fabricating_outcome(
    dirs, synthetic_clock, identity_fixture, local_effect_guard, monkeypatch,
):
    runtime, state = dirs
    with open_ordered(state, initialize=True) as journal:
        for number in range(1, MAX_MOCK_RECORDS + 1):
            seed(journal, action(number, target=f"198.51.100.{number}"), MockStatus.APPLY_FAILED)
    synthetic_clock[0] = 120
    candidate = action(MAX_MOCK_RECORDS + 1, 120)
    early = action(1)
    compacted, client_closed = Event(), Event()
    real_compact = snapshot._DurableMockJournal.compact

    def lose_reply(journal, *args):
        count = real_compact(journal, *args)
        assert count == snapshot.MAX_COMPACTION_BATCH
        compacted.set()
        assert client_closed.wait(WAIT)
        return count

    monkeypatch.setattr(snapshot._DurableMockJournal, "compact", lose_reply)
    with listening(dirs, initialize=False, ordered=True) as path:
        assert exchange(path, message("status"), version=2)["error"] == "unsupported_version"
        assert exchange(path, wire("propose", candidate), version=2)["status"] == "mock_proposed"
        assert exchange(path, wire("approve", candidate), version=2)["error"] == "forbidden_operation"
        identity_fixture[0] += 1
        assert exchange(path, wire("inspect", candidate), version=2)["action"]["policy_version"] == 1
        assert exchange(path, wire("approve", candidate, lifetime_seconds=75), version=2)["error"] == "conflicting_request_id"
        try:
            with connect(path) as connection:
                connection.sendall(frame(wire("approve", candidate)))
                connection.shutdown(ipc.socket.SHUT_WR)
                assert compacted.wait(WAIT)
        finally:
            client_closed.set()
        assert exchange(path, wire("status", candidate), version=2)["status"] == "mock_applied"
        for operation in ("status", "inspect", "approve", "reconcile", "rollback"):
            reply = exchange(path, wire(operation, early), version=2)
            assert reply["status"] == "mock_retired" and "action" not in reply
        reply = exchange(path, wire("approve", early, request_id="changed"), version=2)
        assert reply["error"] == "invalid_request_id"
    assert not (runtime / ipc.SOCKET_NAME).exists()
    with open_ordered(state) as journal:
        assert journal.retired(early.action_id)
        assert journal.get(candidate.action_id).permit == permit(candidate)
    with listening(dirs, initialize=False, ordered=True, entries=(UNRELATED, MockEntry.expected(candidate))) as path:
        assert exchange(path, wire("status", candidate), version=2)["status"] == "mock_applied"
        assert exchange(path, wire("status", early), version=2)["status"] == "mock_retired"
        assert exchange(path, wire("approve", early, decision_id=candidate.decision_id), version=2)["error"] == "invalid_action"


@LINUX_ONLY
def test_ordered_ipc_unconfirmed_reservation_is_retired_after_restart(
    dirs, synthetic_clock, identity_fixture, local_effect_guard, monkeypatch,
):
    item = action(1)
    real_replace = snapshot._replace_image

    def fail_after_reservation(*args):
        real_replace(*args)
        raise OSError("Unconfirmed reservation publication")

    with listening(dirs, ordered=True) as path:
        monkeypatch.setattr(snapshot, "_replace_image", fail_after_reservation)
        assert exchange(path, wire("propose", item), version=2)["status"] == "mock_evidence_degraded"
        assert exchange(path, wire("status", item), version=2)["status"] == "mock_evidence_degraded"
    monkeypatch.setattr(snapshot, "_replace_image", real_replace)
    with listening(dirs, initialize=False, ordered=True) as path:
        assert exchange(path, wire("status", item), version=2)["status"] == "mock_retired"
        assert exchange(path, wire("propose", item), version=2)["status"] == "mock_retired"
        identity_fixture[0] += 1
        assert exchange(path, wire("approve", item), version=2)["status"] == "mock_retired"
    with open_ordered(dirs[1]) as journal:
        assert not journal.snapshot() and journal.retired(item.action_id)

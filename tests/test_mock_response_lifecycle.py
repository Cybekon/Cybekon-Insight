import os
import socket
import sqlite3
import subprocess
from contextlib import closing
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock

import pytest

from src import mock_response_lifecycle, response_evidence
from src.checkpoints import Checkpoint, Progress
from src.correlation import ThresholdDecision
from src.database import SecurityDB
from src.detector import DetectionEngine
from src.mock_response_executor import (
    MAX_MOCK_LIFETIME_SECONDS, MAX_MOCK_RECORDS, MockAction, MockEntry, MockExecutor, MockMatch, MockPermit,
)
from src.mock_response_lifecycle import MockJournal, MockRecord, MockResponseLifecycle, MockStatus, MockTime
from src.response_evidence import EvidenceDisposition
from src.response_policy import ResponseMode, ResponsePolicy, parse_protected_networks


NOW = datetime(2026, 12, 2, 12, tzinfo=timezone.utc)
POLICY = ResponsePolicy(ResponseMode.SIMULATE, local_ssh_attested=True)
WINDOW = timedelta(minutes=5)


def action(number=1, **overrides):
    proposed = MockAction(f"{number:032x}", number, "192.0.2.10", NOW, 120)
    return replace(proposed, **overrides)


def decision(source="192.0.2.10"):
    return POLICY.evaluate(source, "openssh", ThresholdDecision(3, 3))


def permit(proposed):
    return MockPermit(proposed, proposed.issued_at + timedelta(seconds=min(45, proposed.lifetime_seconds)))


def at(seconds=0, *, elapsed=None):
    tick = seconds if elapsed is None else elapsed
    return MockTime(NOW + timedelta(seconds=seconds), tick)


def harness(*proposed, entries=(), started=None):
    journal = MockJournal()
    executor = MockExecutor(permits=tuple(permit(item) for item in proposed), entries=entries)
    return MockResponseLifecycle(journal, executor, started or at()), journal, executor


@pytest.fixture(autouse=True)
def forbid_os_effects(monkeypatch):
    forbidden = Mock(side_effect=AssertionError("OS and network effects are forbidden for mock response"))
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(os, "system", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    for name in ("posix_spawn", "setuid", "setgid"):
        if hasattr(os, name):
            monkeypatch.setattr(os, name, forbidden)
    yield
    forbidden.assert_not_called()


@pytest.mark.parametrize(
    "overrides",
    [
        {"action_id": "INVALID"},
        {"decision_id": True},
        {"decision_id": 0},
        {"policy_version": 2},
        {"kind": "arbitrary"},
        {"target": "fe80::1%test"},
        {"target": "192.0.2.0/24"},
        {"target": "example.test"},
        {"target": "300.0.2.1"},
        {"issued_at": NOW.replace(tzinfo=None)},
        {"lifetime_seconds": 0},
        {"lifetime_seconds": MAX_MOCK_LIFETIME_SECONDS + 1},
        {"issued_at": datetime.max.replace(tzinfo=timezone.utc)},
    ],
)
def test_invalid_actions_are_rejected_at_both_boundaries(overrides):
    lifecycle, journal, executor = harness()
    request = action(**overrides)
    denied = lifecycle.submit(request, decision(), at())
    assert (denied.status, denied.reason, denied.action_id) == (MockStatus.WITHHELD, "invalid_action", None)
    assert executor.apply(request, NOW) is False
    assert executor.snapshot() == journal.snapshot() == ()


@pytest.mark.parametrize(
    "altered",
    [
        {"scope": "other-scope"},
        {"valid_until": NOW},
        {"valid_until": NOW + timedelta(minutes=10)},
        {"action": action(target="192.0.2.12")},
        {"action": action(decision_id=2)},
        {"action": action(lifetime_seconds=90)},
    ],
)
def test_fixture_permission_is_exact_and_independent(altered):
    proposed = action()
    executor = MockExecutor(permits=(replace(permit(proposed), **altered),))
    journal = MockJournal()
    lifecycle = MockResponseLifecycle(journal, executor, at())
    result = lifecycle.submit(proposed, decision(), at())
    assert (result.status, result.reason) == (MockStatus.WITHHELD, "mock_permission_missing")
    assert executor.apply(proposed, NOW) is False
    assert executor.snapshot() == journal.snapshot() == ()


def test_decision_or_permission_alone_cannot_admit_mock_action():
    proposed = action()
    lifecycle, journal, executor = harness()
    assert lifecycle.submit(proposed, decision(), at()).reason == "mock_permission_missing"
    assert journal.snapshot() == executor.snapshot() == ()

    lifecycle, journal, executor = harness(proposed)
    withheld = [
        decision("192.0.2.12"),
        ResponsePolicy().evaluate(proposed.target, "openssh", ThresholdDecision(3, 3)),
        POLICY.evaluate(proposed.target, "web_access", ThresholdDecision(3, 3)),
        POLICY.evaluate(proposed.target, "openssh", ThresholdDecision(2, 3)),
    ]
    for rejected_decision in withheld:
        assert lifecycle.submit(proposed, rejected_decision, at()).reason == "policy_ineligible"
    assert journal.snapshot() == executor.snapshot() == ()


@pytest.mark.parametrize("target", ["127.0.0.4", "::1", "fe80::abc", "2001:db8:1::7", "192.0.2.10"])
def test_executor_rechecks_protection_even_for_a_permitted_target(target):
    proposed = action(target=target)
    networks = parse_protected_networks("::ffff:192.0.2.0/120,2001:db8:1::/48")
    executor = MockExecutor(permits=(permit(proposed),), protected_networks=networks)
    journal = MockJournal()
    lifecycle = MockResponseLifecycle(journal, executor, at())
    # Synthesize a matching alleged policy decision even for built-in protected classes.
    claimed_decision = replace(decision(), address=target)
    result = lifecycle.submit(proposed, claimed_decision, at())
    assert (result.status, result.reason) == (MockStatus.WITHHELD, "protected_target")
    assert executor.apply(proposed, NOW) is False
    assert executor.snapshot() == journal.snapshot() == ()


def test_stale_and_future_requests_cannot_change_state():
    proposed = action()
    future = action(2, issued_at=NOW + timedelta(seconds=120))
    lifecycle, journal, executor = harness(proposed, future)
    assert lifecycle.submit(future, decision(), at()).reason == "stale_action"
    assert lifecycle.submit(proposed, decision(), at(60)).reason == "stale_action"
    assert journal.snapshot() == executor.snapshot() == ()


def test_exact_readback_canonicalizes_candidate_and_preserves_similar_unrelated_entry():
    proposed = action()
    unrelated = MockEntry("other", "9" * 32, proposed.kind, "192.0.2.100", None)
    lifecycle, journal, executor = harness(proposed, entries=(unrelated,))
    aliased = replace(proposed, target="::FFFF:C000:020A")
    assert lifecycle.submit(aliased, decision(), at()).status is MockStatus.APPLIED
    expected = MockEntry.expected(proposed)
    assert executor.inspect(aliased) is MockMatch.EXACT
    assert executor.apply(aliased, NOW + timedelta(seconds=1)) is True
    assert executor.snapshot() == (unrelated, expected)
    assert journal.get(proposed.action_id).action == proposed
    assert lifecycle.rollback(proposed.action_id, at(1)).status is MockStatus.ROLLED_BACK
    assert executor.snapshot() == (unrelated,)
    assert lifecycle.rollback(proposed.action_id, at(2)).status is MockStatus.ROLLED_BACK
    assert executor.snapshot() == (unrelated,)


@pytest.mark.parametrize(
    "alterations",
    [
        {"owner": "unrelated"},
        {"target": "::ffff:192.0.2.10"},
        {"kind": "different_mock_action"},
        {"expires_at": None},
        {"expires_at": NOW + timedelta(seconds=119)},
        {"expires_at": (NOW + timedelta(seconds=120)).astimezone(timezone(timedelta(hours=1)))},
        {"action_id": "a" * 32},
    ],
)
def test_restart_refuses_removal_if_any_owned_identity_field_differs(alterations):
    proposed = action()
    lifecycle, journal, executor = harness(proposed)
    lifecycle.submit(proposed, decision(), at())
    entry = replace(executor.snapshot()[0], **alterations)
    incompatible = MockExecutor(entries=(entry,))
    restarted = MockResponseLifecycle(journal, incompatible, at(150, elapsed=0))
    assert incompatible.inspect(proposed) is MockMatch.CONFLICT
    assert restarted.reconcile(proposed.action_id, at(150, elapsed=0)).status is MockStatus.RECONCILIATION_REQUIRED
    assert restarted.expire_due(at(150, elapsed=0))[0].status is MockStatus.RECONCILIATION_REQUIRED
    assert restarted.rollback(proposed.action_id, at(151, elapsed=1)).status is MockStatus.RECONCILIATION_REQUIRED
    assert incompatible.snapshot() == (entry,)
    assert journal.get(proposed.action_id).status is MockStatus.APPLIED


def test_duplicates_conflicts_and_restart_never_extend_an_existing_deadline():
    proposed = action(target="2001:db8::a")
    equivalent = action(2, target=proposed.target, issued_at=NOW + timedelta(seconds=10), lifetime_seconds=240)
    lifecycle, journal, executor = harness(proposed, equivalent)
    evidence = decision("2001:0DB8::000A")
    assert lifecycle.submit(proposed, evidence, at()).status is MockStatus.APPLIED
    assert lifecycle.submit(proposed, evidence, at(1)).reason == "duplicate_request"
    result = lifecycle.submit(equivalent, evidence, at(10))
    assert (result.status, result.action_id, result.reason) == (
        MockStatus.APPLIED, proposed.action_id, "equivalent_candidate",
    )
    assert executor.snapshot() == (MockEntry.expected(proposed),)
    assert len(journal.snapshot()) == 1

    conflict = replace(proposed, lifetime_seconds=240)
    incompatible = MockExecutor(permits=(permit(conflict),), entries=executor.snapshot())
    restarted = MockResponseLifecycle(journal, incompatible, at(20, elapsed=0))
    assert restarted.submit(conflict, evidence, at(20, elapsed=0)).reason == "conflicting_action_id"
    assert incompatible.snapshot() == (MockEntry.expected(proposed),)
    assert restarted.expire_due(at(120, elapsed=100))[0].status is MockStatus.EXPIRED
    assert restarted.expire_due(at(121, elapsed=101)) == ()


def test_terminal_decision_id_stays_idempotent_and_fresh_decision_can_use_same_target():
    proposed = action()
    same_decision = action(2, decision_id=proposed.decision_id)
    repeat = action(3, issued_at=NOW + timedelta(seconds=1))
    fresh = action(4, issued_at=NOW + timedelta(seconds=4))
    lifecycle, journal, executor = harness(proposed, same_decision, repeat, fresh)
    lifecycle.submit(proposed, decision(), at())
    assert lifecycle.submit(repeat, decision(), at(1)).reason == "equivalent_candidate"
    lifecycle.rollback(proposed.action_id, at(2))
    assert lifecycle.submit(same_decision, decision(), at(3)).status is MockStatus.ROLLED_BACK
    result = lifecycle.submit(repeat, decision(), at(3))
    assert (result.status, result.action_id, result.reason) == (
        MockStatus.ROLLED_BACK, proposed.action_id, "equivalent_candidate",
    )
    assert lifecycle.submit(fresh, decision(), at(4)).status is MockStatus.APPLIED
    assert lifecycle.rollback(proposed.action_id, at(5)).status is MockStatus.ROLLED_BACK
    assert executor.snapshot() == (MockEntry.expected(fresh),)
    assert len(journal.snapshot()) == 2


@pytest.mark.parametrize("state", ["missing", "duplicate", "orphan"])
def test_reconciliation_requires_unambiguous_inventory(state):
    proposed = action()
    next_action = action(2, target="192.0.2.11")
    lifecycle, journal, executor = harness(proposed)
    lifecycle.submit(proposed, decision(), at())
    known = executor.snapshot()[0]
    orphan = MockEntry.expected(action(3, target="192.0.2.12"))
    entries = {"missing": (), "duplicate": (known, known), "orphan": (known, orphan)}[state]
    changed = MockExecutor(permits=(permit(next_action),), entries=entries)
    restarted = MockResponseLifecycle(journal, changed, at(1, elapsed=0))
    desired = proposed.action_id if state != "orphan" else orphan.action_id
    assert restarted.reconcile(desired, at(1, elapsed=0)).status is MockStatus.RECONCILIATION_REQUIRED
    pending = restarted.submit(next_action, decision(next_action.target), at(2, elapsed=1))
    assert pending.status is MockStatus.RECONCILIATION_REQUIRED
    assert changed.snapshot() == entries
    if state != "missing":
        assert len(restarted.unexpected_owned()) == 1


def test_expiry_runs_on_restart_and_monotonic_time_survives_wall_clock_regression():
    proposed = action(lifetime_seconds=30)
    unrelated = MockEntry("other", "9" * 32, proposed.kind, "192.0.2.100", None)
    lifecycle, journal, executor = harness(proposed, entries=(unrelated,))
    assert lifecycle.submit(proposed, decision(), at()).status is MockStatus.APPLIED
    assert lifecycle.expire_due(at(10)) == ()
    assert lifecycle.submit(proposed, decision(), at(5, elapsed=15)).reason == "utc_clock_regressed"
    with pytest.raises(ValueError, match="nondecreasing"):
        lifecycle.expire_due(at(5, elapsed=14))
    assert lifecycle.expire_due(at(5, elapsed=30))[0].status is MockStatus.EXPIRED
    assert executor.snapshot() == (unrelated,)

    lifecycle, journal, executor = harness(proposed, entries=(unrelated,))
    lifecycle.submit(proposed, decision(), at())
    restarted = MockResponseLifecycle(journal, executor, at(45, elapsed=0))
    assert restarted.expire_due(at(45, elapsed=0))[0].status is MockStatus.EXPIRED
    assert executor.snapshot() == (unrelated,)


def test_forward_wall_clock_observation_cannot_be_undone_before_delayed_maintenance():
    proposed = action(lifetime_seconds=30)
    lifecycle, journal, executor = harness(proposed)
    lifecycle.submit(proposed, decision(), at())
    assert lifecycle.reconcile(proposed.action_id, at(40, elapsed=5)).status is MockStatus.APPLIED
    assert lifecycle.expire_due(at(10, elapsed=6))[0].status is MockStatus.EXPIRED
    assert executor.snapshot() == ()


def test_invalid_transitions_leave_recovery_records_intact():
    proposed = action()
    journal = MockJournal()
    pending = MockRecord(proposed, MockStatus.APPLY_PENDING, NOW)
    with pytest.raises(ValueError, match="transition"):
        journal.save(replace(pending, status=MockStatus.EXPIRED))
    journal.save(pending)
    with pytest.raises(ValueError, match="transition"):
        journal.save(replace(pending, status=MockStatus.REMOVAL_PENDING, removal_outcome=MockStatus.EXPIRED))
    with pytest.raises(ValueError, match="transition"):
        journal.save(replace(pending, status=MockStatus.APPLIED, action=replace(proposed, lifetime_seconds=20)))
    assert journal.snapshot() == (pending,)


@pytest.mark.parametrize("failure", ["refused", "no_readback", "unknown_before", "unknown_after"])
def test_mock_apply_failure_resolves_only_from_readback(failure, monkeypatch):
    proposed = action()
    lifecycle, journal, executor = harness(proposed)
    real_apply = executor.apply

    def apply(request, now):
        if failure == "refused":
            return False
        if failure == "no_readback":
            return True
        if failure == "unknown_after":
            assert real_apply(request, now)
        raise OSError("synthetic private diagnostic")

    failing = Mock(side_effect=apply)
    monkeypatch.setattr(executor, "apply", failing)
    result = lifecycle.submit(proposed, decision(), at())
    if failure == "refused":
        assert (result.status, result.reason) == (MockStatus.APPLY_FAILED, "mock_application_refused")
        return
    assert (result.status, result.reason) == (MockStatus.RECONCILIATION_REQUIRED, "mock_apply_unconfirmed")
    assert journal.get(proposed.action_id).status is MockStatus.APPLY_PENDING
    assert lifecycle.submit(proposed, decision(), at(1)).status is MockStatus.RECONCILIATION_REQUIRED
    restarted = MockResponseLifecycle(journal, executor, at(2, elapsed=0))
    expected = MockStatus.APPLIED if failure == "unknown_after" else MockStatus.APPLY_FAILED
    assert restarted.reconcile(proposed.action_id, at(2, elapsed=0)).status is expected
    failing.assert_called_once_with(proposed, NOW)


@pytest.mark.parametrize("fail_after", [False, True])
def test_mock_rollback_failure_needs_exact_reconciliation_before_explicit_retry(fail_after, monkeypatch):
    proposed = action()
    unrelated = MockEntry("other", "9" * 32, proposed.kind, "192.0.2.12", None)
    lifecycle, journal, executor = harness(proposed, entries=(unrelated,))
    lifecycle.submit(proposed, decision(), at())
    real_remove = executor.remove

    def remove(request):
        if fail_after:
            assert real_remove(request)
        raise OSError("synthetic private diagnostic")

    failing = Mock(side_effect=remove)
    monkeypatch.setattr(executor, "remove", failing)
    result = lifecycle.rollback(proposed.action_id, at(1))
    assert (result.status, result.reason) == (MockStatus.RECONCILIATION_REQUIRED, "mock_removal_unconfirmed")
    assert lifecycle.rollback(proposed.action_id, at(2)).status is MockStatus.RECONCILIATION_REQUIRED
    assert journal.get(proposed.action_id).status is MockStatus.REMOVAL_PENDING
    failing.assert_called_once_with(proposed)

    restarted = MockResponseLifecycle(journal, executor, at(3, elapsed=0))
    result = restarted.reconcile(proposed.action_id, at(3, elapsed=0))
    if fail_after:
        assert result.status is MockStatus.ROLLED_BACK
    else:
        assert (result.status, result.reason) == (MockStatus.APPLIED, "mock_removal_not_observed")
        monkeypatch.setattr(executor, "remove", real_remove)
        assert restarted.rollback(proposed.action_id, at(4, elapsed=1)).status is MockStatus.ROLLED_BACK
    assert executor.snapshot() == (unrelated,)


def test_unavailable_readback_defers_cleanup_without_removing_state(monkeypatch):
    proposed = action()
    lifecycle, journal, executor = harness(proposed)
    lifecycle.submit(proposed, decision(), at())
    state = executor.snapshot()
    monkeypatch.setattr(executor, "inspect", Mock(side_effect=OSError("synthetic readback failure")))
    remove = Mock(side_effect=AssertionError("Unconfirmed ownership reached removal"))
    monkeypatch.setattr(executor, "remove", remove)
    result = lifecycle.rollback(proposed.action_id, at(1))
    assert (result.status, result.reason) == (MockStatus.RECONCILIATION_REQUIRED, "owned_state_unconfirmed")
    assert executor.snapshot() == state
    assert journal.get(proposed.action_id).status is MockStatus.APPLIED
    remove.assert_not_called()


@pytest.mark.parametrize(
    "failure_phase",
    [MockStatus.APPLY_PENDING, MockStatus.APPLIED, MockStatus.REMOVAL_PENDING, MockStatus.ROLLED_BACK],
)
def test_unconfirmed_journal_write_blocks_initial_mutation_or_success_claim(failure_phase, monkeypatch):
    proposed = action()
    lifecycle, journal, executor = harness(proposed)
    save = journal.save

    def fail_write(record):
        if record.status is failure_phase:
            raise OSError("synthetic private evidence failure")
        save(record)

    with monkeypatch.context() as patch:
        patch.setattr(journal, "save", fail_write)
        result = lifecycle.submit(proposed, decision(), at())
        if failure_phase in (MockStatus.REMOVAL_PENDING, MockStatus.ROLLED_BACK):
            assert result.status is MockStatus.APPLIED
            result = lifecycle.rollback(proposed.action_id, at(1))
        assert (result.status, result.reason) == (MockStatus.EVIDENCE_DEGRADED, "journal_write_unconfirmed")
    if failure_phase is MockStatus.APPLY_PENDING:
        assert journal.snapshot() == executor.snapshot() == ()
    else:
        restarted = MockResponseLifecycle(journal, executor, at(2, elapsed=0))
        expected = MockStatus.ROLLED_BACK if failure_phase is MockStatus.ROLLED_BACK else MockStatus.APPLIED
        assert restarted.reconcile(proposed.action_id, at(2, elapsed=0)).status is expected
        assert bool(executor.snapshot()) is (expected is MockStatus.APPLIED)


def test_journal_capacity_preserves_terminal_history_and_unfinished_recovery(monkeypatch):
    monkeypatch.setattr(mock_response_lifecycle, "MAX_MOCK_RECORDS", 2)
    first = action()
    second = action(2, target="192.0.2.20")
    third = action(3, target="192.0.2.30")
    lifecycle, journal, executor = harness(first, second, third)
    lifecycle.submit(first, decision(first.target), at())
    lifecycle.rollback(first.action_id, at(1))
    lifecycle.submit(second, decision(second.target), at(2))
    snapshot = journal.snapshot()
    assert lifecycle.submit(third, decision(third.target), at(3)).status is MockStatus.EVIDENCE_DEGRADED
    assert journal.snapshot() == snapshot
    assert executor.snapshot() == (MockEntry.expected(second),)
    assert lifecycle.expire_due(at(120))[0].status is MockStatus.EXPIRED
    assert len(journal.snapshot()) == 2
    assert executor.snapshot() == ()


def test_executor_capacity_and_duplicate_permits_are_bounded():
    proposed = action()
    row = MockEntry("other", "9" * 32, proposed.kind, "192.0.2.12", None)
    with pytest.raises(ValueError, match="fixture capacity"):
        MockExecutor(entries=(row,) * (MAX_MOCK_RECORDS + 1))
    with pytest.raises(ValueError, match="duplicate mock permit"):
        MockExecutor(permits=(permit(proposed), permit(proposed)))
    with pytest.raises(ValueError, match="protected network"):
        MockExecutor(protected_networks=("test",))
    lifecycle, journal, executor = harness(proposed, entries=(row,) * MAX_MOCK_RECORDS)
    assert lifecycle.submit(proposed, decision(), at()).status is MockStatus.APPLY_FAILED
    assert executor.snapshot() == (row,) * MAX_MOCK_RECORDS


def test_historical_evidence_saturation_and_expiry_are_independent_of_mock_recovery(tmp_path, monkeypatch):
    monkeypatch.setattr(response_evidence, "MAX_DECISIONS", 1)
    db = SecurityDB(tmp_path)
    checkpoint = Checkpoint(str(tmp_path / "synthetic.log"), "1:42:0", "a" * 32, 0, "b" * 64)
    advanced = replace(checkpoint, offset=120)
    proposed = action()
    later = action(2, target="192.0.2.20", issued_at=NOW + WINDOW)

    def record(request, progress):
        event = DetectionEngine().detect(f"Failed password for sample from {request.target} port 2200 ssh2")
        return db.record_observation(
            event, request.issued_at, request.issued_at - WINDOW, progress=progress,
            notification_threshold=1, response_threshold=1, response_policy=POLICY,
        )

    first = record(proposed, Progress(None, checkpoint))
    second = record(later, Progress(checkpoint, advanced))
    assert first.response.disposition is EvidenceDisposition.RECORDED
    assert second.response.disposition is EvidenceDisposition.CAPACITY and second.response.decision is None
    assert db.load_checkpoint() == advanced
    with closing(sqlite3.connect(db.db_path)) as connection:
        assert connection.execute("PRAGMA user_version").fetchone() == (5,)
        assert connection.execute("SELECT COUNT(*) FROM alerts").fetchone() == (2,)
        assert connection.execute("SELECT COUNT(*) FROM notification_intents").fetchone() == (2,)
        assert connection.execute("SELECT COUNT(*) FROM response_decisions").fetchone() == (1,)

    lifecycle, journal, executor = harness(later)
    assert lifecycle.submit(proposed, first.response.decision, at()).reason == "mock_permission_missing"
    assert lifecycle.submit(later, second.response.decision, at(300)).reason == "policy_ineligible"
    assert journal.snapshot() == executor.snapshot() == ()

    lifecycle, journal, executor = harness(proposed)
    lifecycle.submit(proposed, first.response.decision, at())
    assert db.purge_expired(NOW + timedelta(days=8)) == 2
    monkeypatch.setattr(response_evidence.correlation, "utc_now", lambda: NOW + timedelta(days=8))
    db.response_maintenance.run_if_due()
    with closing(sqlite3.connect(db.db_path)) as connection:
        assert connection.execute("SELECT COUNT(*) FROM response_decisions").fetchone() == (0,)
    assert db.load_checkpoint() == advanced
    restarted = MockResponseLifecycle(journal, executor, at(180, elapsed=0))
    assert restarted.expire_due(at(180, elapsed=0))[0].status is MockStatus.EXPIRED
    assert journal.get(proposed.action_id).status is MockStatus.EXPIRED

import json
import os
import sqlite3
import sys
from contextlib import closing
from dataclasses import replace
from datetime import timedelta
from ipaddress import ip_network
from pathlib import Path
from unittest.mock import Mock

import pytest

from src import mock_response_snapshot as snapshot
from src.mock_response_ipc import MockIpcError, open_mock_ipc
from src.checkpoints import Checkpoint, Progress
from src.database import SecurityDB
from src.detector import DetectionEngine
from src.firewall_json import (
    MAX_OBSERVATION_BYTES, MAX_RECEIPT_BYTES, FirewallJsonError, MutationKind, SyntheticScope,
    build_mutation, json_bytes, observation_request, parse_observation, parse_receipt, receipt_bytes,
)
from src.mock_response_executor import MockEntry, MockMatch, MockPermit
from src.mock_response_lifecycle import MockRecord, MockStatus
from src.notifications import DeliveryState, TransportResult, dispatch_once
from src.provider_control import HoldReason, extend_pause, set_hold
from src.sqlite_state import utc_text
from src.synthetic_firewall import StructuredMockExecutor, SyntheticFirewall
from src.synthetic_firewall_worker import FixtureBehavior, SyntheticReceiptWorker
from test_mock_response_compaction import action, open_ordered, permit, wire
from test_mock_response_ipc import (
    LINUX_ONLY, dirs, exchange, identity_fixture, local_effect_guard, synthetic_clock,
)
from test_mock_response_snapshot import (
    GENERATION, NOW, POLICY, UNRELATED, at, coordinator, decision, guard_effects, snapshot_dir,
)


SCOPE = SyntheticScope(GENERATION, "d" * 32)
FIXTURE = Path(__file__).parent / "fixtures" / "synthetic_nftables_observation.json"


def pending(item, phase=MockStatus.APPLY_PENDING):
    removal = MockStatus.ROLLED_BACK if phase is MockStatus.REMOVAL_PENDING else None
    return MockRecord(item, phase, item.issued_at, removal, permit(item), item.issued_at)


class FixtureClock:
    def __init__(self):
        self.seconds = 0

    def __call__(self):
        return at(self.seconds).utc

    def sample(self):
        return at(self.seconds)


def run_approval(journal, executor, lifecycle, item, clock):
    assert journal.reserve(item, clock()) is None
    with executor.one_use_permit(permit(item)):
        return lifecycle.submit(item, decision(item), clock.sample())


def test_fixture_uses_exact_ipv4_and_ipv6_set_members_and_scope():
    observed = parse_observation(FIXTURE.read_bytes(), SCOPE, NOW)
    assert observed.revision == 8
    ipv4 = action(1)
    ipv6 = action(2, target="2001:db8::2", lifetime_seconds=60)
    assert observed.entries == (MockEntry.expected(ipv4), MockEntry.expected(ipv6))
    assert observed.match(ipv4) is MockMatch.EXACT
    assert observed.match(ipv6) is MockMatch.EXACT
    assert observed.match(replace(ipv6, lifetime_seconds=61)) is MockMatch.CONFLICT
    assert observed.match(replace(ipv6, target="2001:db8::21")) is MockMatch.CONFLICT
    assert observed.match(action(3, target="192.0.2.120")) is MockMatch.ABSENT
    assert json.loads(observation_request()) == {"nftables": [
        {"list": {"set": {"family": "inet", "table": "cybekon_insight", "name": "ssh_ipv4"}}},
        {"list": {"set": {"family": "inet", "table": "cybekon_insight", "name": "ssh_ipv6"}}},
    ]}


@pytest.mark.parametrize(
    ("target", "name"), [("192.0.2.12", "ssh_ipv4"), ("2001:db8::2", "ssh_ipv6")],
)
def test_projection_contains_one_exclusive_creation_and_a_rounded_down_timeout(target, name):
    item = action(1, target=target)
    clock = at(1.25).utc
    empty = parse_observation(SyntheticFirewall(SCOPE).observe(clock), SCOPE, clock)
    mutation = build_mutation(pending(item), empty, clock)
    assert mutation.kind is MutationKind.ADD and mutation.timeout_seconds == 118
    commands = json.loads(mutation.nft_json())["nftables"]
    assert len(commands) == 1
    assert commands[0].keys() == {"create"}
    element = commands[0]["create"]["element"]
    assert element["family"] == "inet" and element["table"] == "cybekon_insight"
    assert element["name"] == name and element["elem"]["elem"]["val"] == target
    assert element["elem"]["elem"]["timeout"] == 118
    assert item.action_id in element["elem"]["elem"]["comment"]
    with pytest.raises(FirewallJsonError, match="Invalid synthetic mutation"):
        replace(mutation, kind="flush")
    assert parse_receipt(receipt_bytes(mutation, True), mutation) is True
    assert parse_receipt(receipt_bytes(mutation, False), mutation) is False


def test_native_creation_projection_carries_no_synthetic_comparison_fields():
    empty = parse_observation(SyntheticFirewall(SCOPE).observe(NOW), SCOPE, NOW)
    record = pending(action(1))
    first = build_mutation(record, empty, NOW)
    changed = replace(empty, scope=replace(SCOPE, instance="e" * 32), revision=1)
    second = build_mutation(record, changed, NOW)

    assert first.scope != second.scope
    assert first.expected_revision != second.expected_revision
    assert first.nft_json() == second.nft_json()
    assert json.loads(receipt_bytes(second, True))["operation"] == "add"
    with pytest.raises(FirewallJsonError, match="Unverified synthetic mutation receipt"):
        parse_receipt(receipt_bytes(first, True), second)


def test_rollback_projection_contains_only_the_exact_member_key():
    observed = parse_observation(FIXTURE.read_bytes(), SCOPE, NOW)
    mutation = build_mutation(pending(action(1), MockStatus.REMOVAL_PENDING), observed, NOW)
    assert json.loads(mutation.nft_json()) == {"nftables": [
        {"delete": {"element": {
            "family": "inet", "table": "cybekon_insight", "name": "ssh_ipv4", "elem": "192.0.2.12",
        }}},
    ]}
    with pytest.raises(FirewallJsonError, match="removal was refused"):
        build_mutation(pending(action(3), MockStatus.REMOVAL_PENDING), observed, NOW)


@pytest.mark.parametrize("reason", [
    "stale", "unapproved", "wrong_action", "unowned", "noncanonical", "wrong_policy",
    "protected", "extended_deadline", "terminal", "unsupported_phase", "insufficient_budget",
])
def test_request_validation_refuses_unsafe_or_unconfirmed_intents(reason):
    item = action(1, lifetime_seconds=120)
    record = pending(item)
    now = NOW
    networks = ()
    if reason == "stale":
        now = at(60).utc
    elif reason == "unapproved":
        record = replace(record, permit=None, admitted_at=None)
    elif reason == "wrong_action":
        record = replace(record, permit=permit(action(2)))
    elif reason == "unowned":
        record = replace(record, permit=replace(record.permit, scope="other"))
    elif reason == "noncanonical":
        record = pending(replace(item, target="::ffff:192.0.2.12"))
    elif reason == "wrong_policy":
        record = pending(replace(item, policy_version=2))
    elif reason == "protected":
        networks = (ip_network("192.0.2.0/24"),)
    elif reason == "extended_deadline":
        record = replace(record, permit=MockPermit(item, item.expires_at + timedelta(seconds=1)))
    elif reason == "terminal":
        record = replace(record, status=MockStatus.APPLIED)
    elif reason == "unsupported_phase":
        record = replace(record, status="exec")
    else:
        record = pending(replace(item, lifetime_seconds=1))
        now = at(0.75).utc
    observed = parse_observation(SyntheticFirewall(SCOPE).observe(now), SCOPE, now)
    with pytest.raises(FirewallJsonError):
        build_mutation(record, observed, now, protected_networks=networks)


@pytest.mark.parametrize("damage", [
    "oversized", "invalid_utf8", "trailing", "duplicate_key", "excessive_depth", "commands", "unsupported_schema",
    "wrong_table", "wrong_family", "wrong_type", "bad_flags", "missing_set", "duplicate_set", "malformed_element",
    "mapped_address", "ambiguous_owner", "wrong_generation", "replaced_scope", "stale_sample", "duplicate_entry",
    "duplicate_target", "deadline_extension", "unknown_unit", "negative_remaining", "too_many_entries",
])
def test_untrusted_or_incomplete_readback_never_establishes_success(damage):
    document = json.loads(FIXTURE.read_bytes())
    first = document["nftables"][0]["set"]
    row = first["elem"][0]["elem"]
    if damage == "commands":
        document["nftables"].append({"list": {"ruleset": None}})
    elif damage == "unsupported_schema":
        document["synthetic"]["version"] = 2
    elif damage == "wrong_table":
        first["table"] = "unrelated"
    elif damage == "wrong_family":
        first["family"] = "ip"
    elif damage == "wrong_type":
        first["type"] = "ipv6_addr"
    elif damage == "bad_flags":
        first["flags"] = ["dynamic", "timeout"]
    elif damage == "missing_set":
        document["nftables"].pop()
    elif damage == "duplicate_set":
        document["nftables"][1] = document["nftables"][0]
    elif damage == "malformed_element":
        del row["comment"]
    elif damage == "mapped_address":
        row["val"] = "::ffff:192.0.2.12"
    elif damage == "ambiguous_owner":
        row["comment"] = "unowned"
    elif damage == "wrong_generation":
        row["comment"] = row["comment"].replace(GENERATION, "2" * 32)
    elif damage == "replaced_scope":
        document["synthetic"]["instance"] = "e" * 32
    elif damage == "stale_sample":
        document["synthetic"]["observed_at"] = at(1).utc.isoformat(timespec="microseconds")
    elif damage == "duplicate_entry":
        first["elem"].append(first["elem"][0])
    elif damage == "duplicate_target":
        first["elem"].append({"elem": row | {"comment": row["comment"].replace(".0000000000000001", ".0000000000000005")}})
    elif damage == "deadline_extension":
        row["expires"] = row["timeout"] = 121
    elif damage == "unknown_unit":
        row["expires"] = 120.0
    elif damage == "negative_remaining":
        row["expires"] = -1
    elif damage == "too_many_entries":
        first["elem"] = ["x"] * 65
    malformed = {
        "oversized": b" " * (MAX_OBSERVATION_BYTES + 1),
        "invalid_utf8": b"\xff", "trailing": FIXTURE.read_bytes() + b"{}",
        "duplicate_key": b'{"synthetic":{},"synthetic":{}}',
        "excessive_depth": b"[" * 2000 + b"]" * 2000,
    }
    with pytest.raises(FirewallJsonError):
        parse_observation(malformed.get(damage, json_bytes(document)), SCOPE, NOW)


@pytest.mark.parametrize("fault", ["wrong_id", "wrong_revision", "wrong_operation", "non_boolean", "oversize", "incomplete"])
def test_receipt_must_be_bounded_and_match_the_attempt(fault):
    view = parse_observation(SyntheticFirewall(SCOPE).observe(NOW), SCOPE, NOW)
    mutation = build_mutation(pending(action(1)), view, NOW)
    receipt = json.loads(receipt_bytes(mutation, True))
    if fault == "wrong_id":
        receipt["action_id"] = action(2).action_id
    elif fault == "wrong_revision":
        receipt["expected_revision"] += 1
    elif fault == "wrong_operation":
        receipt["operation"] = "delete"
    elif fault == "non_boolean":
        receipt["accepted"] = 1
    raw = {"oversize": b" " * (MAX_RECEIPT_BYTES + 1), "incomplete": b"{"}.get(fault, json_bytes(receipt))
    with pytest.raises(FirewallJsonError):
        parse_receipt(raw, mutation)


def test_ordered_lifecycle_uses_fake_readback_for_expiry_and_never_renews(snapshot_dir, monkeypatch):
    item = action(1, lifetime_seconds=4)
    clock, fake = FixtureClock(), SyntheticFirewall(SCOPE, unrelated=(UNRELATED,))
    attempts = Mock(wraps=fake.submit)
    monkeypatch.setattr(fake, "submit", attempts)
    with guard_effects(), open_ordered(snapshot_dir, initialize=True) as journal:
        executor = StructuredMockExecutor(journal, fake, clock=clock)
        lifecycle = coordinator(journal, executor)
        assert run_approval(journal, executor, lifecycle, item, clock).status is MockStatus.APPLIED
        assert executor.inspect(item) is MockMatch.EXACT
        record = journal.get(item.action_id)
        assert record.action.expires_at == item.expires_at and record.permit == permit(item)
        with executor.one_use_permit(permit(item)):
            assert lifecycle.submit(item, decision(item), clock.sample()).reason == "duplicate_request"
        assert executor.apply(item, clock()) is False
        assert executor.remove(item) is False
    clock.seconds = 4
    with open_ordered(snapshot_dir) as journal:
        executor = StructuredMockExecutor(journal, fake, clock=clock)
        lifecycle = coordinator(journal, executor, clock.sample())
        assert lifecycle.status(item.action_id).status is MockStatus.RECONCILIATION_REQUIRED
        expired, = lifecycle.expire_due(clock.sample())
        assert expired.status is MockStatus.EXPIRED
        clock.seconds = 64
        assert journal.compact(clock(), executor.inspect) == 1
        assert lifecycle.status(item.action_id).status is MockStatus.RETIRED
        assert journal.reserve(action(1, 64), clock()) == "decision_sequence_retired"
    attempts.assert_called_once()
    assert fake.unrelated == (UNRELATED,)


def test_structured_rollback_scoped_to_exact_owned_member(snapshot_dir, monkeypatch):
    item = action(1)
    clock = FixtureClock()
    unrelated = replace(UNRELATED, target=item.target)
    fake = SyntheticFirewall(SCOPE, unrelated=(unrelated,))
    attempts = Mock(wraps=fake.submit)
    monkeypatch.setattr(fake, "submit", attempts)
    with guard_effects(), open_ordered(snapshot_dir, initialize=True) as journal:
        executor = StructuredMockExecutor(journal, fake, clock=clock)
        lifecycle = coordinator(journal, executor)
        assert run_approval(journal, executor, lifecycle, item, clock).status is MockStatus.APPLIED
        clock.seconds = 1
        assert lifecycle.rollback(item.action_id, clock.sample()).status is MockStatus.ROLLED_BACK
        assert lifecycle.rollback(item.action_id, clock.sample()).status is MockStatus.ROLLED_BACK
        assert executor.inspect(item) is MockMatch.ABSENT
    assert [call.args[0].kind for call in attempts.call_args_list] == [MutationKind.ADD, MutationKind.REMOVE]
    assert fake.unrelated == (unrelated,)


@pytest.mark.parametrize("interruption", ["admission_write", "outcome_write", "readback", "receipt"])
def test_durable_boundaries_and_restart_use_observation_without_replay(snapshot_dir, monkeypatch, interruption):
    clock, item = FixtureClock(), action(1)
    fake = SyntheticFirewall(SCOPE, unrelated=(UNRELATED,))
    real_observe, real_submit, real_replace = fake.observe, fake.submit, snapshot._replace_image
    attempted = []
    with open_ordered(snapshot_dir, initialize=True) as journal:
        assert journal.reserve(item, NOW) is None
        executor = StructuredMockExecutor(journal, fake, clock=clock)
        lifecycle = coordinator(journal, executor)

        def submit(mutation, now):
            attempted.append(mutation)
            reply = real_submit(mutation, now)
            if interruption == "readback":
                monkeypatch.setattr(fake, "observe", lambda _: b"{}")
            return b"{" if interruption == "receipt" else reply

        def replace_at_boundary(directory, expected, image):
            entered = json.loads(image)["payload"]["records"][-1]
            phase = MockStatus.APPLY_PENDING if interruption == "admission_write" else MockStatus.APPLIED
            if entered["status"] == phase.value:
                raise OSError("Unpublished synthetic phase")
            real_replace(directory, expected, image)

        with monkeypatch.context() as patch:
            patch.setattr(fake, "submit", submit)
            if interruption in {"admission_write", "outcome_write"}:
                patch.setattr(snapshot, "_replace_image", replace_at_boundary)
            with executor.one_use_permit(permit(item)):
                outcome = lifecycle.submit(item, decision(item), clock.sample())
        monkeypatch.setattr(fake, "observe", real_observe)
        before_attempt = interruption == "admission_write"
        assert outcome.status is (
            MockStatus.EVIDENCE_DEGRADED
            if interruption in {"admission_write", "outcome_write"} else MockStatus.RECONCILIATION_REQUIRED
        )
        assert len(attempted) == int(not before_attempt)
    clock.seconds = 2
    with open_ordered(snapshot_dir) as journal:
        executor = StructuredMockExecutor(journal, fake, clock=clock)
        lifecycle = coordinator(journal, executor, clock.sample())
        if before_attempt:
            assert journal.get(item.action_id) is None
            assert lifecycle.status(item.action_id).status is MockStatus.RETIRED
        else:
            assert journal.get(item.action_id).status is MockStatus.APPLY_PENDING
            with executor.one_use_permit(permit(item)):
                assert executor.apply(item, clock()) is False
            assert lifecycle.reconcile(item.action_id, clock.sample()).status is MockStatus.APPLIED
    assert len(attempted) == int(not before_attempt)
    assert fake.unrelated == (UNRELATED,)


@pytest.mark.parametrize("phase", ["apply", "rollback"])
def test_state_changed_after_inspection_leaves_the_competing_entry_untouched(snapshot_dir, monkeypatch, phase):
    clock, item = FixtureClock(), action(1)
    fake = SyntheticFirewall(SCOPE, unrelated=(UNRELATED,))
    real_submit = fake.submit
    with open_ordered(snapshot_dir, initialize=True) as journal:
        executor = StructuredMockExecutor(journal, fake, clock=clock)
        lifecycle = coordinator(journal, executor)
        if phase == "rollback":
            assert run_approval(journal, executor, lifecycle, item, clock).status is MockStatus.APPLIED
            clock.seconds = 2
        competitor = action(2, clock.seconds)

        def race(mutation, now):
            revision = mutation.expected_revision
            if phase == "rollback":
                assert parse_receipt(real_submit(mutation, now), mutation)
                revision += 1
            rival = replace(
                mutation, kind=MutationKind.ADD, expected_revision=revision, entry=MockEntry.expected(competitor),
                timeout_seconds=120,
            )
            assert parse_receipt(real_submit(rival, now), rival)
            return real_submit(mutation, now)

        monkeypatch.setattr(fake, "submit", race)
        if phase == "apply":
            outcome = run_approval(journal, executor, lifecycle, item, clock)
        else:
            outcome = lifecycle.rollback(item.action_id, clock.sample())
        assert outcome.status is MockStatus.RECONCILIATION_REQUIRED
        assert executor.snapshot() == (MockEntry.expected(competitor),)
        assert executor.inspect(item) is MockMatch.CONFLICT
        assert journal.get(item.action_id).status is (
            MockStatus.APPLY_PENDING if phase == "apply" else MockStatus.REMOVAL_PENDING
        )
        assert fake.unrelated == (UNRELATED,)


def test_scope_replacement_and_malformed_snapshot_fence_even_terminal_status(snapshot_dir):
    clock, item = FixtureClock(), action(1)
    fake = SyntheticFirewall(SCOPE)
    with open_ordered(snapshot_dir, initialize=True) as journal:
        executor = StructuredMockExecutor(journal, fake, clock=clock)
        lifecycle = coordinator(journal, executor)
        assert run_approval(journal, executor, lifecycle, item, clock).status is MockStatus.APPLIED
        assert lifecycle.rollback(item.action_id, clock.sample()).status is MockStatus.ROLLED_BACK
        fake.scope = replace(SCOPE, instance="e" * 32)
        assert lifecycle.status(item.action_id).status is MockStatus.RECONCILIATION_REQUIRED
        assert lifecycle.status(action(2).action_id).status is MockStatus.RECONCILIATION_REQUIRED
        clock.seconds = 2
        assert run_approval(journal, executor, lifecycle, action(2, 2), clock).status is MockStatus.RECONCILIATION_REQUIRED
        assert journal.get(action(2).action_id) is None


def test_owned_inventory_change_before_final_observation_withholds_the_new_mutation(snapshot_dir, monkeypatch):
    clock, item = FixtureClock(), action(1)
    fake = SyntheticFirewall(SCOPE)
    real_observe, real_submit = fake.observe, fake.submit
    with open_ordered(snapshot_dir, initialize=True) as journal:
        executor = StructuredMockExecutor(journal, fake, clock=clock)
        lifecycle = coordinator(journal, executor)
        dispatch = Mock(wraps=fake.submit)
        monkeypatch.setattr(fake, "submit", dispatch)

        def inject(now):
            if journal.get(item.action_id) is not None:
                view = parse_observation(real_observe(now), SCOPE, now)
                rival = action(2, target="192.0.2.13")
                if view.match(rival) is MockMatch.ABSENT:
                    replacement = build_mutation(pending(rival), view, now)
                    assert parse_receipt(real_submit(replacement, now), replacement)
            return real_observe(now)

        monkeypatch.setattr(fake, "observe", inject)
        assert run_approval(journal, executor, lifecycle, item, clock).status is MockStatus.RECONCILIATION_REQUIRED
        assert journal.get(item.action_id).status is MockStatus.APPLY_PENDING
        assert executor.inspect(item) is MockMatch.UNKNOWN
        dispatch.assert_not_called()


def test_verified_refusal_does_not_create_owned_state(snapshot_dir, monkeypatch):
    clock, item = FixtureClock(), action(1)
    fake = SyntheticFirewall(SCOPE)
    monkeypatch.setattr(fake, "submit", lambda mutation, _now: receipt_bytes(mutation, False))
    with open_ordered(snapshot_dir, initialize=True) as journal:
        executor = StructuredMockExecutor(journal, fake, clock=clock)
        lifecycle = coordinator(journal, executor)
        assert run_approval(journal, executor, lifecycle, item, clock).status is MockStatus.APPLY_FAILED
        assert executor.inspect(item) is MockMatch.ABSENT


def test_lost_removal_receipt_leaves_pending_and_reconcile_verifies_absence(snapshot_dir, monkeypatch):
    clock, item = FixtureClock(), action(1)
    fake = SyntheticFirewall(SCOPE, unrelated=(UNRELATED,))
    prior = fake.submit
    with open_ordered(snapshot_dir, initialize=True) as journal:
        executor = StructuredMockExecutor(journal, fake, clock=clock)
        lifecycle = coordinator(journal, executor)
        assert run_approval(journal, executor, lifecycle, item, clock).status is MockStatus.APPLIED

        def lose(mutation, now):
            assert parse_receipt(prior(mutation, now), mutation)
            return b"{"

        monkeypatch.setattr(fake, "submit", lose)
        clock.seconds = 1
        assert lifecycle.rollback(item.action_id, clock.sample()).status is MockStatus.RECONCILIATION_REQUIRED
        assert journal.get(item.action_id).status is MockStatus.REMOVAL_PENDING
    forbidden = Mock(side_effect=AssertionError("Recovery repeated a removal"))
    monkeypatch.setattr(fake, "submit", forbidden)
    with open_ordered(snapshot_dir) as journal:
        executor = StructuredMockExecutor(journal, fake, clock=clock)
        lifecycle = coordinator(journal, executor, clock.sample())
        assert lifecycle.reconcile(item.action_id, clock.sample()).status is MockStatus.ROLLED_BACK
        assert executor.inspect(item) is MockMatch.ABSENT
    forbidden.assert_not_called()
    assert fake.unrelated == (UNRELATED,)


def test_no_mutation_for_protected_target_or_grant_that_expires_after_durable_write(snapshot_dir, monkeypatch):
    clock, item = FixtureClock(), action(1)
    fake = SyntheticFirewall(SCOPE)
    forbidden = Mock(side_effect=AssertionError("Unauthorized mutation"))
    monkeypatch.setattr(fake, "submit", forbidden)
    with open_ordered(snapshot_dir, initialize=True) as journal:
        protected = StructuredMockExecutor(journal, fake, clock=clock, protected_networks=(ip_network("192.0.2.0/24"),))
        lifecycle = coordinator(journal, protected)
        assert run_approval(journal, protected, lifecycle, item, clock).reason == "protected_target"
        assert journal.get(item.action_id) is None
        item = action(2)
        executor = StructuredMockExecutor(journal, fake, clock=clock)
        lifecycle = coordinator(journal, executor)
        original_save = journal.save

        def save_then_expire(record):
            original_save(record)
            if record.status is MockStatus.APPLY_PENDING:
                clock.seconds = 60

        monkeypatch.setattr(journal, "save", save_then_expire)
        assert run_approval(journal, executor, lifecycle, item, clock).status is MockStatus.APPLY_FAILED
        assert executor.snapshot() == ()
    forbidden.assert_not_called()


@LINUX_ONLY
def test_linux_ordered_ipc_keeps_independent_approval_and_scoped_rollback(
    dirs, identity_fixture, synthetic_clock, local_effect_guard,
):
    from test_mock_response_ipc import listening

    fake = SyntheticFirewall(SCOPE, unrelated=(UNRELATED,))
    item = action(1)
    with listening(dirs, ordered=True, synthetic_firewall=fake) as path:
        assert exchange(path, wire("propose", item), version=2)["status"] == "mock_proposed"
        assert exchange(path, wire("approve", item), version=2)["error"] == "forbidden_operation"
        identity_fixture[0] += 1
        assert exchange(path, wire("approve", item, executable="anything"), version=2)["error"] == "invalid_request"
        assert exchange(path, wire("approve", item), version=2)["status"] == "mock_applied"
        assert exchange(path, wire("rollback", item), version=2)["status"] == "mock_rolled_back"
    with open_ordered(dirs[1]) as reopened:
        assert reopened.get(item.action_id).status is MockStatus.ROLLED_BACK
        assert reopened.get(item.action_id).permit == permit(item)
    assert fake.unrelated == (UNRELATED,)


@LINUX_ONLY
@pytest.mark.parametrize("invalid", ["legacy_inventory", "scope_generation"])
def test_ipc_rejects_invalid_fixture_config_before_initializing_state(dirs, invalid):
    runtime, state = dirs
    settings = (
        {"entries": (UNRELATED,) * 65}
        if invalid == "legacy_inventory"
        else {"ordered": True, "synthetic_firewall": SyntheticFirewall(replace(SCOPE, generation="e" * 32))}
    )
    expected_error = ValueError if invalid == "legacy_inventory" else MockIpcError
    with pytest.raises(expected_error), open_mock_ipc(
        runtime, state, GENERATION, monitor_uid=os.geteuid(), operator_uid=os.geteuid() + 1,
        initialize=True, **settings,
    ):
        pytest.fail("Invalid configuration opened mock IPC")
    assert list(runtime.iterdir()) == [] and list(state.iterdir()) == []


def test_structured_backend_failure_leaves_checkpoint_and_notification_progress_independent(snapshot_dir, tmp_path):
    db = SecurityDB(tmp_path / "monitor")
    first = Checkpoint(os.fspath(tmp_path / "synthetic.log"), "1:42:0", "a" * 32, 0, "b" * 64)
    advanced = replace(first, offset=120)
    event = DetectionEngine().detect("Failed password for sample from 192.0.2.12 port 2200 ssh2")
    window = timedelta(minutes=5)

    def observe(now, progress):
        db.record_observation(event, now, now - window, progress=progress, notification_threshold=1)

    observe(NOW, Progress(None, first))
    with guard_effects():
        assert dispatch_once(
            db.notifications, lambda _: TransportResult.ACCEPTED, clock=lambda: NOW,
        ) is DeliveryState.PROVIDER_ACCEPTED
        with closing(sqlite3.connect(db.db_path)) as connection, connection:
            set_hold(connection, HoldReason.ABANDONED_ATTEMPT)
            extend_pause(connection, utc_text(NOW + window * 2))
            provider = connection.execute("SELECT * FROM notification_provider").fetchall()
        clock, fake = FixtureClock(), SyntheticFirewall(SCOPE)
        with open_ordered(snapshot_dir, initialize=True) as journal:
            executor = StructuredMockExecutor(journal, fake, clock=clock)
            fake.scope = replace(SCOPE, instance="e" * 32)
            assert run_approval(journal, executor, coordinator(journal, executor), action(1), clock).status is (
                MockStatus.RECONCILIATION_REQUIRED
            )
            observe(NOW + window, Progress(first, advanced))
    assert db.load_checkpoint() == advanced
    with closing(sqlite3.connect(db.db_path)) as connection:
        assert connection.execute("PRAGMA user_version").fetchone() == (5,)
        assert connection.execute("SELECT COUNT(*) FROM alerts").fetchone() == (2,)
        assert connection.execute("SELECT state FROM notification_intents ORDER BY id").fetchall() == [
            ("provider_accepted",), ("pending",),
        ]
        assert connection.execute("SELECT * FROM notification_provider").fetchall() == provider


@pytest.mark.skipif(sys.platform != "win32" and os.geteuid() == 0, reason="Requires unprivileged synthetic child")
def test_worker_lost_reply_after_fake_effect_needs_reconciliation(snapshot_dir):
    worker = SyntheticReceiptWorker(FixtureBehavior.INCOMPLETE, timeout_seconds=2)
    clock, item = FixtureClock(), action(1)
    fake = SyntheticFirewall(SCOPE, worker=worker)
    try:
        with open_ordered(snapshot_dir, initialize=True) as journal:
            executor = StructuredMockExecutor(journal, fake, clock=clock)
            lifecycle = coordinator(journal, executor)
            assert run_approval(journal, executor, lifecycle, item, clock).status is MockStatus.RECONCILIATION_REQUIRED
            assert journal.get(item.action_id).status is MockStatus.APPLY_PENDING
            assert executor.inspect(item) is MockMatch.EXACT
            assert lifecycle.reconcile(item.action_id, clock.sample()).status is MockStatus.APPLIED
    finally:
        worker.close()

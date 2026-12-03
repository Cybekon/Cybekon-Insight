import json
import multiprocessing
import os
import socket
import sqlite3
import stat
import struct
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from ipaddress import ip_network
from pathlib import Path
from threading import Event
from time import monotonic
from unittest.mock import Mock

import pytest

from src import mock_response_ipc as ipc, mock_response_snapshot as snapshot
from src.checkpoints import Checkpoint, Progress
from src.database import SecurityDB
from src.detector import DetectionEngine
from src.mock_response_executor import MAX_MOCK_RECORDS, MOCK_SCOPE, MockAction, MockEntry, MockExecutor, MockPermit
from src.mock_response_lifecycle import MockJournal, MockRecord, MockStatus, MockTime
from src.notifications import DeliveryState, TransportResult, dispatch_once
from src.provider_control import HoldReason, extend_pause, set_hold
from src.response_policy import ResponseMode, ResponsePolicy
from src.sqlite_state import utc_text


GENERATION = "1" * 32
NOW = datetime(2026, 12, 4, 12, tzinfo=timezone.utc)
ACTION = MockAction("a" * 32, 1, "192.0.2.12", NOW, 120)
UNRELATED = MockEntry("other", "f" * 32, ACTION.kind, "192.0.2.120", None)
POLICY = ResponsePolicy(ResponseMode.SIMULATE, local_ssh_attested=True)
WAIT = 8
CRASH_EXIT = 79
LINUX_ONLY = pytest.mark.skipif(
    sys.platform != "linux" or not hasattr(socket, "SO_PEERCRED") or os.geteuid() == 0,
    reason="Requires unprivileged Linux Unix sockets and SO_PEERCRED",
)


def message(operation, action=ACTION, /, **overrides):
    fields = {
        "version": 1, "operation": operation, "action_id": action.action_id,
        "request_id": f"{operation}:{action.action_id}",
    }
    if operation in {"approve", "propose"}:
        fields.update(
            target=action.target, decision_id=action.decision_id, policy_version=action.policy_version,
            issued_at=action.issued_at.isoformat(timespec="microseconds"),
            lifetime_seconds=action.lifetime_seconds, scope=MOCK_SCOPE,
            decision="simulation_eligible", source="openssh",
        )
    return fields | overrides


def encode(body):
    return body if isinstance(body, bytes) else json.dumps(body).encode()


def frame(body):
    body = encode(body)
    return struct.pack("!I", len(body)) + body


def unpack(data, *, version=1):
    size, = struct.unpack("!I", data[:4])
    assert 0 < size <= ipc.MAX_RESPONSE_BYTES and len(data) == size + 4
    result = json.loads(data[4:])
    assert result["version"] == version and result["mock_only"] is True
    return result


def at(seconds=0, *, elapsed=None):
    return MockTime(NOW + timedelta(seconds=seconds), seconds if elapsed is None else elapsed)


@pytest.mark.parametrize("operation", ["propose", "approve", "status", "inspect", "reconcile", "rollback"])
def test_protocol_v1_exact_field_sets(operation):
    request = ipc._parse_request(encode(message(operation)))
    assert (request.operation, request.action_id, request.request_id) == (
        operation, ACTION.action_id, f"{operation}:{ACTION.action_id}",
    )
    assert request.action == (ACTION if operation in {"propose", "approve"} else None)


@pytest.mark.parametrize(
    ("changes", "error"),
    [
        ({"version": 2}, "unsupported_version"),
        ({"version": True}, "invalid_request"),
        ({"operation": "run"}, "unsupported_operation"),
        ({"role": "operator"}, "invalid_request"),
        ({"uid": 1000, "gid": 1000, "pid": 42}, "invalid_request"),
        ({"approval": {"scope": MOCK_SCOPE}}, "invalid_request"),
        ({"target": ["192.0.2.12"]}, "invalid_request"),
        ({"scope": "live"}, "invalid_scope"),
        ({"source": "web_access"}, "policy_ineligible"),
        ({"decision": "monitor_only"}, "policy_ineligible"),
        ({"target": "::ffff:192.0.2.12"}, "invalid_action"),
        ({"target": "2001:0DB8::1"}, "invalid_action"),
        ({"target": "192.0.2.12/32"}, "invalid_action"),
        ({"target": "192.0.2.12\n"}, "invalid_action"),
        ({"target": None}, "invalid_action"),
        ({"target": "example.invalid"}, "invalid_action"),
        ({"action_id": "A" * 32}, "invalid_action"),
        ({"request_id": "approve:" + "b" * 32}, "invalid_request_id"),
        ({"request_id": False}, "invalid_request_id"),
        ({"decision_id": True}, "invalid_action"),
        ({"decision_id": 0}, "invalid_action"),
        ({"decision_id": 2**63}, "invalid_action"),
        ({"policy_version": 2}, "invalid_action"),
        ({"lifetime_seconds": 0}, "invalid_action"),
        ({"lifetime_seconds": 301}, "invalid_action"),
        ({"lifetime_seconds": True}, "invalid_action"),
        ({"lifetime_seconds": 1.5}, "invalid_request"),
        ({"issued_at": "2026-12-04T12:00:00Z"}, "invalid_action"),
        ({"issued_at": "9999-12-31T23:59:59.000000+00:00"}, "invalid_action"),
    ],
)
def test_protocol_rejects_malformed_and_spoofed_action_fields(changes, error):
    with pytest.raises(ipc._Rejected, match=f"^{error}$"):
        ipc._parse_request(encode(message("approve", **changes)))


@pytest.mark.parametrize("body", [
    b"", b"not-json", b"[]", b"\xff", b'{"a":NaN}', b'{"a":100000000000000000000}',
    b'{"version":1,"v\\u0065rsion":1}', b"[" * 1500 + b"]" * 1500,
    b'{"a":' * 300 + b"0" + b"}" * 300, b" " * (ipc.MAX_REQUEST_BYTES + 1),
])
def test_protocol_bounds_parser_depth_numbers_and_duplicate_keys(body):
    with pytest.raises(ipc._Rejected, match="^invalid_request$"):
        ipc._parse_request(body)


def test_protocol_requires_all_fields_and_accepts_canonical_ipv6():
    fields = message("propose", replace(ACTION, target="2001:db8::1"))
    assert ipc._parse_request(encode(fields)).action.target == "2001:db8::1"
    del fields["decision_id"]
    with pytest.raises(ipc._Rejected, match="^invalid_request$"):
        ipc._parse_request(encode(fields))


def test_unsupported_platform_fails_before_touching_paths(monkeypatch, tmp_path):
    create = Mock(side_effect=AssertionError("Unsupported platform touched socket"))
    monkeypatch.setattr(ipc.sys, "platform", "win32")
    monkeypatch.setattr(ipc.socket, "socket", create)
    with pytest.raises(ipc.MockIpcError, match="requires Linux peer credentials"):
        with ipc.open_mock_ipc(tmp_path, tmp_path, GENERATION, monitor_uid=11, operator_uid=12):
            pytest.fail("Unsupported platform opened the endpoint")
    create.assert_not_called()
    assert list(tmp_path.iterdir()) == []


@pytest.fixture
def coordinator(monkeypatch):
    sample = [at()]
    monkeypatch.setattr(ipc, "_clock", lambda: sample[0])
    monkeypatch.setattr(ipc, "monotonic", lambda: sample[0].elapsed)
    journal, executor = MockJournal(), MockExecutor(entries=(UNRELATED,))
    service = ipc._Service(None, journal, executor, POLICY, 11, 12)

    def dispatch(operation, role, action=ACTION, *, now=None, **changes):
        request = ipc._parse_request(encode(message(operation, action, **changes)))
        sample[0] = now or sample[0]
        service._deadline = ipc.monotonic() + 1
        try:
            return unpack(service._dispatch(request, role, sample[0]))
        except ipc._Rejected as rejected:
            return unpack(ipc._response(request, error=str(rejected)))

    return dispatch, journal, executor


def test_independent_approval_requires_one_exact_fresh_proposal(coordinator):
    send, journal, fake = coordinator
    assert send("approve", "operator")["error"] == "unknown_proposal"
    assert send("propose", "operator")["error"] == "forbidden_operation"
    assert send("propose", "monitor")["status"] == "mock_proposed"
    assert send("status", "monitor")["status"] == "mock_proposed"
    assert send("inspect", "monitor")["error"] == "forbidden_operation"
    assert send("inspect", "operator")["action"]["target"] == ACTION.target
    assert send("approve", "monitor")["error"] == "forbidden_operation"
    for changed in (
        replace(ACTION, target="192.0.2.2"), replace(ACTION, lifetime_seconds=121),
        replace(ACTION, decision_id=2), replace(ACTION, issued_at=NOW + timedelta(seconds=1)),
    ):
        assert send("propose", "monitor", changed)["error"] == "conflicting_request_id"
        assert send("approve", "operator", changed)["error"] == "conflicting_request_id"
    assert not journal.snapshot() and fake.snapshot() == (UNRELATED,)
    assert send("approve", "operator", now=at(2))["status"] == "mock_applied"
    record = journal.get(ACTION.action_id)
    assert record.permit == MockPermit(ACTION, at(60).utc)
    assert record.admitted_at == at(2).utc and record.action.expires_at == at(120).utc
    assert send("approve", "operator", now=at(65))["status"] == "mock_applied"
    assert send("propose", "monitor", replace(ACTION, decision_id=2))["error"] == "conflicting_request_id"
    assert journal.get(ACTION.action_id) == record
    assert fake.authorize(ACTION, NOW) == (None, "mock_permission_missing")


def test_proposals_are_bounded_and_stale_grants_cannot_be_renewed(coordinator):
    send, journal, fake = coordinator
    for index in range(ipc.MAX_PENDING_PROPOSALS):
        action = replace(ACTION, action_id=f"{index:032x}", decision_id=index + 10)
        assert send("propose", "monitor", action)["status"] == "mock_proposed"
    assert send("propose", "monitor")["error"] == "proposal_capacity"
    first = replace(ACTION, action_id="0" * 32, decision_id=10)
    assert send("propose", "monitor", first, now=at(59))["status"] == "mock_proposed"
    assert send("approve", "operator", first, now=at(60))["error"] == "stale_action"
    assert send("propose", "monitor", now=at(60))["error"] == "stale_action"
    fresh = replace(ACTION, issued_at=at(60).utc, lifetime_seconds=1)
    assert send("propose", "monitor", fresh, now=at(60))["status"] == "mock_proposed"
    assert send("approve", "operator", fresh, now=at(61))["error"] == "stale_action"
    assert not journal.snapshot() and fake.snapshot() == (UNRELATED,)


def test_monotonic_proposal_deadline_survives_wall_clock_stall(coordinator):
    send, journal, fake = coordinator
    assert send("propose", "monitor")["status"] == "mock_proposed"
    assert send("approve", "operator", now=at(elapsed=60))["error"] == "stale_action"
    assert send("propose", "monitor", now=at(elapsed=61))["error"] == "stale_action"
    assert not journal.snapshot() and fake.snapshot() == (UNRELATED,)


@pytest.fixture
def dirs():
    with tempfile.TemporaryDirectory(prefix="ci20-") as root:
        runtime = Path(root) / "run"
        state = Path(root) / "state"
        runtime.mkdir(mode=0o700)
        state.mkdir(mode=0o700)
        yield runtime, state


def connect(path):
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    connection.settimeout(WAIT)
    try:
        connection.connect(os.fspath(path))
    except BaseException:
        connection.close()
        raise
    return connection


def read_reply(connection, *, version=1):
    data = b""
    try:
        while chunk := connection.recv(4096):
            data += chunk
            assert len(data) <= ipc.MAX_RESPONSE_BYTES + 4
    except ConnectionResetError:
        if not data:
            return None
        raise
    return unpack(data, version=version) if data else None


def exchange(path, body=None, *, wire=None, version=1):
    with connect(path) as connection:
        if body is not None or wire is not None:
            connection.sendall(frame(body) if wire is None else wire)
        connection.shutdown(socket.SHUT_WR)
        return read_reply(connection, version=version)


@contextmanager
def listening(
    dirs, *, initialize=True, entries=(UNRELATED,), policy=POLICY, roles=None, ordered=False, synthetic_firewall=None,
):
    runtime, state = dirs
    if roles is None:
        roles = (os.geteuid(), os.geteuid() + 1)
    ready, stop = Event(), Event()

    def open_and_serve():
        with ipc.open_mock_ipc(
            runtime, state, GENERATION, monitor_uid=roles[0], operator_uid=roles[1],
            policy=policy, entries=entries if synthetic_firewall is None else (), initialize=initialize,
            ordered=ordered, synthetic_firewall=synthetic_firewall,
        ) as service:
            ready.set()
            service.serve(stop)

    with ThreadPoolExecutor(max_workers=1) as pool:
        task = pool.submit(open_and_serve)
        try:
            if not ready.wait(WAIT):
                task.result(timeout=WAIT)
                pytest.fail("Mock IPC was not ready")
            yield runtime / ipc.SOCKET_NAME
        finally:
            stop.set()
            task.result(timeout=WAIT)
    assert not (runtime / ipc.SOCKET_NAME).exists()


@pytest.fixture
def identity_fixture(monkeypatch):
    role_uid = [os.geteuid()]
    monkeypatch.setattr(ipc, "_peer_credentials", lambda _connection: (123, role_uid[0], 456))
    return role_uid


@pytest.fixture
def synthetic_clock(monkeypatch):
    seconds = [0]
    monkeypatch.setattr(ipc, "_clock", lambda: at(seconds[0], elapsed=ipc.monotonic()))
    return seconds


@pytest.fixture
def local_effect_guard(monkeypatch):
    real_socket = socket.socket
    forbidden = Mock(side_effect=AssertionError("External or privileged application call"))
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(os, "system", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    for name in ("posix_spawn", "setuid", "setgid", "setgroups"):
        if hasattr(os, name):
            monkeypatch.setattr(os, name, forbidden)

    def local_socket(family, kind, *args, **kwargs):
        assert family == socket.AF_UNIX and kind == socket.SOCK_STREAM
        return real_socket(family, kind, *args, **kwargs)

    monkeypatch.setattr(socket, "socket", local_socket)
    yield
    forbidden.assert_not_called()


@LINUX_ONLY
def test_socket_role_scope_rollback_expiry_and_exact_persistence(
    dirs, identity_fixture, synthetic_clock, local_effect_guard,
):
    with listening(dirs) as path:
        assert stat.S_ISSOCK(path.lstat().st_mode) and stat.S_IMODE(path.lstat().st_mode) == 0o660
        assert exchange(path, message("propose"))["status"] == "mock_proposed"
        assert exchange(path, message("approve", role="operator"))["error"] == "invalid_request"
        assert exchange(path, message("approve"))["error"] == "forbidden_operation"
        assert exchange(path, message("reconcile"))["error"] == "forbidden_operation"
        assert exchange(path, message("rollback"))["error"] == "forbidden_operation"
        identity_fixture[0] += 1
        assert exchange(path, message("inspect"))["action"]["expires_at"] == at(120).utc.isoformat(
            timespec="microseconds",
        )
        assert exchange(path, message("approve"))["status"] == "mock_applied"
        assert exchange(path, message("status"))["status"] == "mock_applied"
        assert exchange(path, message("rollback"))["status"] == "mock_rolled_back"
        assert exchange(path, message("rollback"))["status"] == "mock_rolled_back"
        second = replace(ACTION, action_id="b" * 32, decision_id=2, target="2001:db8::2", lifetime_seconds=2)
        identity_fixture[0] -= 1
        assert exchange(path, message("propose", second))["status"] == "mock_proposed"
        identity_fixture[0] += 1
        assert exchange(path, message("approve", second))["status"] == "mock_applied"
        synthetic_clock[0] = 2
        # A first response may race the maintenance tick. The next one must observe expiry.
        exchange(path, message("status", second))
        assert exchange(path, message("status", second))["status"] == "mock_expired"
    with snapshot.open_mock_journal(dirs[1], GENERATION) as reopened:
        first_record, second_record = reopened.snapshot()
        assert first_record.status is MockStatus.ROLLED_BACK
        assert first_record.permit == MockPermit(ACTION, at(60).utc)
        assert second_record.status is MockStatus.EXPIRED
        assert second_record.permit == MockPermit(second, at(2).utc)


@LINUX_ONLY
@pytest.mark.parametrize(
    ("target", "policy", "reason"),
    [
        ("192.0.2.12", ResponsePolicy(), "policy_ineligible"),
        ("127.0.0.1", POLICY, "protected_target"),
        ("192.0.2.12", replace(POLICY, protected_networks=(ip_network("192.0.2.0/28"),)), "protected_target"),
    ],
)
def test_socket_protects_targets_and_requires_local_simulation_opt_in(dirs, synthetic_clock, target, policy, reason):
    with listening(dirs, policy=policy) as path:
        assert exchange(path, message("propose", replace(ACTION, target=target)))["error"] == reason
    with snapshot.open_mock_journal(dirs[1], GENERATION) as reopened:
        assert reopened.snapshot() == ()


def _peer_client(path, parent):
    with parent, connect(path) as connection:
        server = ipc._peer_credentials(connection)
        connection.sendall(frame(message("approve")))
        connection.shutdown(socket.SHUT_WR)
        parent.send((server, read_reply(connection)))


@LINUX_ONLY
def test_kernel_observes_real_child_pid_uid_and_gid(dirs, monkeypatch):
    observed = []
    real_peer = ipc._peer_credentials

    def capture(connection):
        credentials = real_peer(connection)
        observed.append(credentials)
        return credentials

    monkeypatch.setattr(ipc, "_peer_credentials", capture)
    ctx = multiprocessing.get_context("spawn")
    with listening(dirs) as path:
        with child(ctx, _peer_client, path) as (process, parent):
            assert parent.poll(WAIT)
            server, reply = parent.recv()
            process.join(WAIT)
            assert process.exitcode == 0
            assert observed == [(process.pid, os.geteuid(), os.getegid())]
            assert server == (os.getpid(), os.geteuid(), os.getegid())
            assert os.geteuid() != 0 and reply["error"] == "forbidden_operation"


@LINUX_ONLY
def test_unlisted_kernel_peer_rejected_before_receiving_request(dirs):
    uid = os.geteuid()
    with listening(dirs, roles=(uid + 1, uid + 2)) as path:
        with connect(path) as connection:
            assert read_reply(connection)["error"] == "unauthorized_peer"


@LINUX_ONLY
@pytest.mark.parametrize(
    ("wire", "error"),
    [
        (b"\x00\x00", "invalid_frame"),
        (struct.pack("!I", 12) + b"{}", "invalid_frame"),
        (struct.pack("!I", 0), "invalid_frame_size"),
        (struct.pack("!I", ipc.MAX_REQUEST_BYTES + 1), "invalid_frame_size"),
        (frame(message("propose")) + b"x", "invalid_frame"),
        (frame(b'{"version":1,"version":2}'), "invalid_request"),
        (frame(message("propose", version=2)), "unsupported_version"),
    ],
)
def test_partial_oversized_trailing_and_malformed_frames_leave_service_usable(dirs, synthetic_clock, wire, error):
    with listening(dirs) as path:
        for _ in range(3):
            assert exchange(path, wire=wire) == {"version": 1, "mock_only": True, "error": error}
        assert exchange(path, message("propose"))["status"] == "mock_proposed"


@LINUX_ONLY
def test_stalled_client_cannot_replenish_absolute_deadline_or_block_queued_peer(dirs, synthetic_clock, monkeypatch):
    monkeypatch.setattr(ipc, "REQUEST_SECONDS", 0.3)
    accepted = Event()
    real_read = ipc._read_frame

    def signal(connection, deadline):
        accepted.set()
        return real_read(connection, deadline)

    monkeypatch.setattr(ipc, "_read_frame", signal)
    with listening(dirs) as path, connect(path) as stalled:
        stalled.sendall(b"\x00")
        assert accepted.wait(WAIT)
        with connect(path) as queued:
            queued.sendall(frame(message("propose")))
            queued.shutdown(socket.SHUT_WR)
            stalled.settimeout(0.1)
            for byte in (b"\x00", b"\x00", b"\x01", b"{"):
                try:
                    stalled.recv(1)
                    break
                except TimeoutError:
                    try:
                        stalled.sendall(byte)
                    except (BrokenPipeError, ConnectionResetError):
                        break
                except ConnectionResetError:
                    break
            stalled.settimeout(WAIT)
            assert read_reply(stalled) is None
            assert read_reply(queued)["status"] == "mock_proposed"


@LINUX_ONLY
def test_shutdown_closes_stalled_connection_and_releases_writer(dirs, monkeypatch):
    entered_read = Event()
    real_read = ipc._read_frame
    monkeypatch.setattr(ipc, "REQUEST_SECONDS", 0.3)

    def signal(connection, deadline):
        entered_read.set()
        return real_read(connection, deadline)

    monkeypatch.setattr(ipc, "_read_frame", signal)
    with closing(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)) as connection:
        connection.settimeout(WAIT)
        with listening(dirs) as path:
            connection.connect(os.fspath(path))
            connection.sendall(b"\x00")
            assert entered_read.wait(WAIT)
        assert read_reply(connection) is None
    with snapshot.open_mock_journal(dirs[1], GENERATION) as reopened:
        assert reopened.snapshot() == ()


@LINUX_ONLY
def test_processing_deadline_after_admission_leaves_pending_without_mutation(
    dirs, identity_fixture, synthetic_clock, monkeypatch,
):
    started = monotonic
    offset = [0]
    real_commit = snapshot._DurableMockJournal._commit
    applied = Mock(side_effect=AssertionError("Mutation passed the processing deadline"))
    monkeypatch.setattr(ipc, "monotonic", lambda: started() + offset[0])
    monkeypatch.setattr(MockExecutor, "apply", applied)

    def delayed_commit(journal, record):
        real_commit(journal, record)
        if record.status is MockStatus.APPLY_PENDING:
            offset[0] += 2

    monkeypatch.setattr(snapshot._DurableMockJournal, "_commit", delayed_commit)
    with listening(dirs) as path:
        assert exchange(path, message("propose"))["status"] == "mock_proposed"
        identity_fixture[0] += 1
        assert exchange(path, message("approve")) is None
        assert exchange(path, message("status"))["status"] == "mock_reconciliation_required"
        assert exchange(path, message("reconcile"))["status"] == "mock_apply_failed"
        assert exchange(path, message("approve"))["status"] == "mock_apply_failed"
    applied.assert_not_called()


@LINUX_ONLY
@pytest.mark.parametrize("phase", [MockStatus.APPLY_PENDING, MockStatus.APPLIED])
def test_persistence_faults_fence_ipc_and_prevent_unconfirmed_admissions(
    dirs, identity_fixture, synthetic_clock, monkeypatch, phase,
):
    real_replace = snapshot._replace_image
    real_apply = MockExecutor.apply
    applied = []

    def fail_write(directory, expected, image):
        records = json.loads(image)["payload"]["records"]
        if records and records[-1]["status"] == phase.value:
            raise OSError("private failure text")
        real_replace(directory, expected, image)

    def apply(executor, action, now):
        result = real_apply(executor, action, now)
        applied.append(executor.snapshot())
        return result

    monkeypatch.setattr(snapshot, "_replace_image", fail_write)
    monkeypatch.setattr(MockExecutor, "apply", apply)
    with listening(dirs) as path:
        assert exchange(path, message("propose"))["status"] == "mock_proposed"
        identity_fixture[0] += 1
        failed = exchange(path, message("approve"))
        assert failed["status"] == "mock_evidence_degraded" and failed["reason"] == "journal_write_unconfirmed"
        assert exchange(path, message("status"))["status"] == "mock_evidence_degraded"
    before_outcome = phase is MockStatus.APPLIED
    assert applied == ([(UNRELATED, MockEntry.expected(ACTION))] if before_outcome else [])
    monkeypatch.setattr(snapshot, "_replace_image", real_replace)
    with listening(dirs, initialize=False, entries=applied[0] if applied else (UNRELATED,)) as path:
        reply = exchange(path, message("reconcile"))
        assert reply["status"] == ("mock_applied" if before_outcome else "mock_withheld")
    assert len(applied) == int(before_outcome)


@LINUX_ONLY
def test_ipc_persistence_failure_leaves_monitor_and_provider_state_independent(
    dirs, identity_fixture, synthetic_clock, local_effect_guard, monkeypatch,
):
    db = SecurityDB(dirs[1].parent / "monitor")
    db_path = db.db_path
    checkpoint = Checkpoint(str(dirs[1].parent / "synthetic.log"), "1:42:0", "a" * 32, 0, "b" * 64)
    advanced = replace(checkpoint, offset=120)
    event = DetectionEngine().detect("Failed password for sample from 192.0.2.12 port 2200 ssh2")
    window = timedelta(minutes=5)

    def record(now, progress):
        db.record_observation(
            event, now, now - window, progress=progress, notification_threshold=1,
            response_threshold=1, response_policy=ResponsePolicy(),
        )

    def fail_commit(*_args):
        raise OSError("private synthetic storage diagnostic")

    record(NOW, Progress(None, checkpoint))
    assert dispatch_once(
        db.notifications, lambda _: TransportResult.ACCEPTED, clock=lambda: NOW,
    ) is DeliveryState.PROVIDER_ACCEPTED
    with closing(sqlite3.connect(db_path)) as connection, connection:
        set_hold(connection, HoldReason.ABANDONED_ATTEMPT)
        extend_pause(connection, utc_text(NOW + window * 2))
        provider_state = connection.execute("SELECT * FROM notification_provider").fetchall()
    with listening(dirs) as path:
        assert exchange(path, message("propose"))["status"] == "mock_proposed"
        monkeypatch.setattr(snapshot, "_replace_image", fail_commit)
        identity_fixture[0] += 1
        assert exchange(path, message("approve"))["status"] == "mock_evidence_degraded"
        record(NOW + window, Progress(checkpoint, advanced))
        assert db.load_checkpoint() == advanced
        with closing(sqlite3.connect(db_path)) as connection:
            assert connection.execute("PRAGMA user_version").fetchone() == (5,)
            assert connection.execute("SELECT COUNT(*) FROM alerts").fetchone() == (2,)
            assert connection.execute("SELECT state FROM notification_intents ORDER BY id").fetchall() == [
                ("provider_accepted",), ("pending",),
            ]
            assert connection.execute("SELECT * FROM notification_provider").fetchall() == provider_state


@contextmanager
def child(ctx, target, *args):
    parent, sender = ctx.Pipe(duplex=False)
    with parent, sender:
        process = ctx.Process(target=target, args=(*args, sender))
        process.start()
        sender.close()
        try:
            yield process, parent
        finally:
            if process.is_alive():
                process.kill()
            process.join(WAIT)
            assert not process.is_alive()
            process.close()


def _crash_service(dirs, boundary, sender):
    runtime, state = dirs
    uid = os.geteuid()
    roles = iter((uid, uid + 1))
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(ipc, "_peer_credentials", lambda _connection: (os.getpid(), next(roles), os.getegid()))
        patch.setattr(ipc, "_clock", lambda: at(elapsed=ipc.monotonic()))
        with ipc.open_mock_ipc(
            runtime, state, GENERATION, monitor_uid=uid, operator_uid=uid + 1,
            policy=POLICY, entries=(UNRELATED,), initialize=True,
        ) as service:
            def crash():
                sender.send((os.geteuid(), service._executor.snapshot()))
                os._exit(CRASH_EXIT)

            def save(record):
                if boundary == "before_admission":
                    crash()
                save_record(record)
                if (boundary, record.status) in {
                    ("after_admission", MockStatus.APPLY_PENDING), ("after_outcome", MockStatus.APPLIED),
                }:
                    crash()

            def apply(action, now):
                applied = apply_action(action, now)
                assert applied is True
                if boundary == "after_apply":
                    crash()
                return applied

            save_record = service._journal.save
            apply_action = service._executor.apply
            patch.setattr(service._journal, "save", save)
            patch.setattr(service._executor, "apply", apply)
            sender.send("ready")
            service.serve(Event())


@LINUX_ONLY
@pytest.mark.parametrize(
    ("boundary", "phase", "final"),
    [
        ("before_admission", None, MockStatus.WITHHELD),
        ("after_admission", MockStatus.APPLY_PENDING, MockStatus.APPLY_FAILED),
        ("after_apply", MockStatus.APPLY_PENDING, MockStatus.APPLIED),
        ("after_outcome", MockStatus.APPLIED, MockStatus.APPLIED),
    ],
)
def test_child_exit_before_reply_preserves_exact_restart_semantics(
    dirs, identity_fixture, synthetic_clock, monkeypatch, boundary, phase, final,
):
    ctx = multiprocessing.get_context("spawn")
    path = dirs[0] / ipc.SOCKET_NAME
    with child(ctx, _crash_service, dirs, boundary) as (process, parent):
        assert parent.poll(WAIT) and parent.recv() == "ready"
        assert exchange(path, message("propose"))["status"] == "mock_proposed"
        assert exchange(path, message("approve")) is None
        assert parent.poll(WAIT)
        uid, entries = parent.recv()
        process.join(WAIT)
        assert process.exitcode == CRASH_EXIT and uid == os.geteuid() and uid != 0
    assert path.is_socket()
    assert entries == ((UNRELATED, MockEntry.expected(ACTION)) if final is MockStatus.APPLIED else (UNRELATED,))
    with snapshot.open_mock_journal(dirs[1], GENERATION) as reopened:
        record = reopened.get(ACTION.action_id)
        if phase is None:
            assert record is None
        else:
            assert record.status is phase and record.permit == MockPermit(ACTION, at(60).utc)
            assert record.action.expires_at == at(120).utc
    # Startup leaves a crash remnant for an operator who has verified the owner stopped.
    with pytest.raises(ipc.MockIpcError):
        with ipc.open_mock_ipc(dirs[0], dirs[1], GENERATION, monitor_uid=uid, operator_uid=uid + 1):
            pytest.fail("Stale endpoint was implicitly replaced")
    assert path.is_socket()
    path.unlink()
    unexpected_mutation = Mock(side_effect=AssertionError("Restart replayed a mock mutation"))
    monkeypatch.setattr(MockExecutor, "apply", unexpected_mutation)
    monkeypatch.setattr(MockExecutor, "remove", unexpected_mutation)
    identity_fixture[0] += 1
    with listening(dirs, initialize=False, entries=entries) as restarted:
        status = exchange(restarted, message("status"))
        expected = MockStatus.RECONCILIATION_REQUIRED if phase is MockStatus.APPLY_PENDING else final
        assert status["status"] == expected.value
        assert exchange(restarted, message("reconcile"))["status"] == final.value
        duplicate = exchange(restarted, message("approve"))
        if phase is None:
            assert duplicate["error"] == "unknown_proposal"
        else:
            assert duplicate["status"] == final.value
    unexpected_mutation.assert_not_called()


@LINUX_ONLY
@pytest.mark.parametrize("boundary", ["admission", "mutation", "outcome"])
def test_disconnected_reply_channel_cannot_replay_or_renew(
    dirs, identity_fixture, synthetic_clock, monkeypatch, boundary,
):
    reached, disconnect = Event(), Event()
    real_commit, real_apply = snapshot._DurableMockJournal._commit, MockExecutor.apply
    applied = []

    def wait_for_disconnect():
        reached.set()
        assert disconnect.wait(WAIT)

    def commit(journal, record):
        real_commit(journal, record)
        if (boundary, record.status) in {
            ("admission", MockStatus.APPLY_PENDING), ("outcome", MockStatus.APPLIED),
        }:
            wait_for_disconnect()

    def apply(executor, action, now):
        result = real_apply(executor, action, now)
        applied.append(executor.snapshot())
        if boundary == "mutation":
            wait_for_disconnect()
        return result

    monkeypatch.setattr(snapshot._DurableMockJournal, "_commit", commit)
    monkeypatch.setattr(MockExecutor, "apply", apply)
    with listening(dirs) as path:
        assert exchange(path, message("propose"))["status"] == "mock_proposed"
        identity_fixture[0] += 1
        with connect(path) as lost_before_admission:
            lost_before_admission.sendall(frame(message("approve"))[:-1])
        assert exchange(path, message("status"))["status"] == "mock_proposed"
        try:
            with connect(path) as connection:
                connection.sendall(frame(message("approve")))
                connection.shutdown(socket.SHUT_WR)
                assert reached.wait(WAIT)
        finally:
            disconnect.set()
        assert exchange(path, message("status"))["status"] == "mock_applied"
        synthetic_clock[0] = 65
        assert exchange(path, message("approve"))["status"] == "mock_applied"
        assert exchange(path, message("approve", lifetime_seconds=150))["error"] == "conflicting_request_id"
    assert applied == [(UNRELATED, MockEntry.expected(ACTION))]
    with snapshot.open_mock_journal(dirs[1], GENERATION) as journal:
        assert journal.get(ACTION.action_id).action.expires_at == at(120).utc


@LINUX_ONLY
def test_full_snapshot_refuses_admission_and_keeps_recovery_records(dirs, identity_fixture, synthetic_clock):
    with snapshot.open_mock_journal(dirs[1], GENERATION, initialize=True) as journal:
        for index in range(1, MAX_MOCK_RECORDS + 1):
            action = replace(ACTION, action_id=f"{index:032x}", decision_id=index, target=f"192.0.2.{index}")
            pending = MockRecord(action, MockStatus.APPLY_PENDING, NOW, permit=MockPermit(action, at(60).utc),
                                 admitted_at=NOW)
            journal.save(pending)
            if index != MAX_MOCK_RECORDS:
                journal.save(replace(pending, status=MockStatus.APPLY_FAILED))
    candidate = replace(ACTION, decision_id=100, target="192.0.2.100")
    with listening(dirs, initialize=False) as path:
        assert exchange(path, message("propose", candidate))["status"] == "mock_proposed"
        identity_fixture[0] += 1
        refused = exchange(path, message("approve", candidate))
        assert refused["status"] == "mock_reconciliation_required"
        last = replace(ACTION, action_id=f"{MAX_MOCK_RECORDS:032x}")
        assert exchange(path, message("status", last))["status"] == "mock_reconciliation_required"
        assert exchange(path, message("reconcile", last))["status"] == "mock_apply_failed"
        identity_fixture[0] -= 1
        assert exchange(path, message("propose", candidate))["status"] == "mock_proposed"
        identity_fixture[0] += 1
        assert exchange(path, message("approve", candidate))["reason"] == "mock_journal_capacity"
    assert (dirs[1] / snapshot.SNAPSHOT_NAME).stat().st_size <= snapshot.MAX_SNAPSHOT_BYTES
    with snapshot.open_mock_journal(dirs[1], GENERATION) as journal:
        assert len(journal.snapshot()) == MAX_MOCK_RECORDS
        assert all(record.terminal and record.permit for record in journal.snapshot())
        assert journal.get(candidate.action_id) is None


@LINUX_ONLY
def test_ipc_reconciliation_preserves_lookalike_and_unrelated_entries(
    dirs, identity_fixture, synthetic_clock, monkeypatch,
):
    pending = MockRecord(
        ACTION, MockStatus.APPLY_PENDING, NOW, permit=MockPermit(ACTION, at(60).utc), admitted_at=NOW,
    )
    with snapshot.open_mock_journal(dirs[1], GENERATION, initialize=True) as journal:
        journal.save(pending)
    lookalike = replace(MockEntry.expected(ACTION), expires_at=at(121).utc)
    unexpected_mutation = Mock(side_effect=AssertionError("Unverified state was mutated"))
    monkeypatch.setattr(MockExecutor, "apply", unexpected_mutation)
    monkeypatch.setattr(MockExecutor, "remove", unexpected_mutation)
    identity_fixture[0] += 1
    with listening(dirs, initialize=False, entries=(UNRELATED, lookalike)) as path:
        for operation in ("status", "reconcile", "rollback"):
            assert exchange(path, message(operation))["status"] == "mock_reconciliation_required"
    unexpected_mutation.assert_not_called()
    with snapshot.open_mock_journal(dirs[1], GENERATION) as journal:
        assert journal.snapshot() == (pending,)


@LINUX_ONLY
@pytest.mark.parametrize("artifact", ["file", "symlink", "socket", "unsafe_parent", "linked_parent", "long_path"])
def test_socket_refuses_unsafe_or_occupied_paths_without_unlinking(dirs, artifact):
    runtime, state = dirs
    uid = os.geteuid()
    path = runtime / ipc.SOCKET_NAME
    original = state / "unrelated"
    original.write_text("synthetic")
    if artifact == "file":
        path.write_text("occupied")
    elif artifact == "symlink":
        path.symlink_to(original)
    elif artifact == "socket":
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stale:
            stale.bind(os.fspath(path))
    elif artifact == "unsafe_parent":
        runtime.chmod(0o770)
    elif artifact == "linked_parent":
        alias = runtime.parent / "alias"
        alias.symlink_to(runtime, target_is_directory=True)
        runtime = alias
    else:
        runtime = runtime / ("x" * 100)
        runtime.mkdir(mode=0o700)
    before = path.lstat() if os.path.lexists(path) else None
    with pytest.raises(ipc.MockIpcError):
        with ipc.open_mock_ipc(runtime, state, GENERATION, monitor_uid=uid, operator_uid=uid + 1, initialize=True):
            pytest.fail("Opened an unsafe mock socket")
    if before is not None:
        assert os.path.samestat(before, path.lstat())
    assert original.read_text() == "synthetic"
    assert not (state / snapshot.SNAPSHOT_NAME).exists()


@LINUX_ONLY
def test_cleanup_preserves_replacement_and_second_listener_cannot_acquire_writer(dirs):
    runtime, state = dirs
    uid = os.geteuid()
    second = runtime.parent / "other-run"
    second.mkdir(mode=0o700)
    path = runtime / ipc.SOCKET_NAME
    with ipc.open_mock_ipc(runtime, state, GENERATION, monitor_uid=uid, operator_uid=uid + 1, initialize=True):
        with pytest.raises(ipc.MockIpcError):
            with ipc.open_mock_ipc(second, state, GENERATION, monitor_uid=uid, operator_uid=uid + 1):
                pytest.fail("Second endpoint acquired the journal writer")
        assert not (second / ipc.SOCKET_NAME).exists()
        path.rename(runtime / "original.sock")
        path.write_text("replacement")
    assert path.read_text() == "replacement"
    assert (runtime / "original.sock").is_socket()


@LINUX_ONLY
def test_same_uid_cannot_hold_both_roles(dirs):
    uid = os.geteuid()
    with pytest.raises(ipc.MockIpcError, match="distinct"):
        with ipc.open_mock_ipc(*dirs, GENERATION, monitor_uid=uid, operator_uid=uid, initialize=True):
            pytest.fail("Configured both roles on the same kernel UID")
    assert not (dirs[0] / ipc.SOCKET_NAME).exists()

import os
import socket
import sqlite3
import sys
from array import array
from contextlib import closing, contextmanager, nullcontext
from http.client import HTTPConnection
from threading import Event, Thread
from time import monotonic, sleep

import pytest

from src import management_api as api, management_coordination as coordination
from src import management_ipc as ipc, management_reader as worker
from src.database import SecurityDB
from src.management_coordination import ReplyCoordinator, forward_reply
from src.management_state import ManagementState


_LINUX = sys.platform == "linux" and hasattr(socket, "SO_PEERCRED") and os.getuid() != 0
_TOKEN = b"ab" * 32

_LOCAL_ROLES = (
    "api:x:801:811::/nonexistent:/usr/sbin/nologin\n",
    "monitor:x:802:812::/nonexistent:/usr/sbin/nologin\n",
    "reader:x:803:813::/nonexistent:/usr/sbin/nologin\n",
)


def test_reader_resolves_dedicated_local_accounts():
    assert worker._local_identities(_LOCAL_ROLES, "api", "monitor", 803) == ((801, 811), (802, 812), 813)


@pytest.mark.parametrize("records", [
    _LOCAL_ROLES[1:],
    _LOCAL_ROLES[:2],
    _LOCAL_ROLES + (_LOCAL_ROLES[0],),
    _LOCAL_ROLES + ("alias:x:0803:814::/nonexistent:/usr/sbin/nologin\n",),
    ("api:x:+801:811::/nonexistent:/usr/sbin/nologin\n", *_LOCAL_ROLES[1:]),
    ("api:x:4294967295:811::/nonexistent:/usr/sbin/nologin\n", *_LOCAL_ROLES[1:]),
    (*_LOCAL_ROLES[:2], "reader:x:803:bad::/nonexistent:/usr/sbin/nologin\n"),
])
def test_reader_rejects_missing_ambiguous_or_malformed_local_accounts(records):
    with pytest.raises((KeyError, ValueError)):
        worker._local_identities(records, "api", "monitor", 803)


@pytest.mark.parametrize("operation", ipc.SUMMARY_OPERATIONS)
def test_summary_operations_have_no_parameters(operation):
    assert ipc.parse_request(ipc.json_bytes({"v": 1, "op": operation})) == (operation, {})


@pytest.mark.parametrize("packet", [
    b'{"v":1,"v":1,"op":"health"}', b'{"v":true,"op":"health"}', b'{"v":2,"op":"health"}',
    b'{"v":1,"op":"health","path":"other.db"}', b'{"v":1,"op":"health","sql":"SELECT message FROM alerts"}',
    b'{"v":1,"op":"checkpoint"}', b'{"v":1,"op":"observations","limit":1.0,"before_id":null,"filters":{}}',
    b'{"v":1,"op":"observations","limit":1,"before_id":9223372036854775808,"filters":{}}',
    b'{"v":1,"op":"decisions","limit":50,"before_id":null,"filters":{"outcome":"unknown"}}',
    b'{"v":1,"op":"notifications","limit":1,"before_id":null,"filters":{"state":[]}}',
])
def test_only_versioned_allowlisted_requests_parse(packet):
    with pytest.raises(ValueError):
        ipc.parse_request(packet)


def test_exact_cursor_and_filters():
    fields = {"limit": 50, "before_id": ipc.MAX_ROW_ID, "filters": {"state": "pending"}}
    assert ipc.parse_request(ipc.json_bytes({"v": 1, "op": "notifications", **fields})) == (
        "notifications", fields,
    )


@contextmanager
def listener_at(path):
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener:
        listener.bind(str(path))
        listener.listen(4)
        yield listener


@contextmanager
def running(listener, reader):
    stop = Event()
    owner = Thread(target=reader.serve, args=(listener, stop.is_set))
    owner.start()
    try:
        yield
    finally:
        stop.set()
        owner.join(1)
        assert not owner.is_alive()


@pytest.mark.skipif(not _LINUX, reason="Requires Linux peer credentials and descriptor passing.")
@pytest.mark.parametrize("generation,deadline,expected", [(7, 75_000_000, True), (6, 75_000_000, False),
                                                         (7, 1, False), (7, 150_000_001, False)])
def test_coordinator_owns_enqueue_and_rejects_stale_or_out_of_budget_replies(
    tmp_path, generation, deadline, expected,
):
    endpoint = tmp_path / "r.sock"
    with listener_at(endpoint) as listener, socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as api_peer:
        api_peer.connect(str(endpoint))
        accepted, _ = listener.accept()
        peer, reader = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with peer, reader, accepted:
            peer.setblocking(False)
            peer.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            coordinator = ReplyCoordinator(
                tmp_path / "c.sock", endpoint, (os.getuid(), os.getgid()), (os.getuid(), os.getgid()),
                lambda epoch, _: 90_000_000 if epoch == 7 else None, lambda: 1,
            )
            coordinator.peer = peer
            packet = bytes((ipc.VERSION, ipc.OK)) + b'{"ok":true}'
            forward_reply(reader, accepted, generation, deadline, packet)
            accepted.close()
            api_peer.setblocking(False)
            with pytest.raises(BlockingIOError):
                api_peer.recv(128)
            coordinator.service()
            coordinated = bytes((ipc.VERSION, ipc.COORDINATED_OK)) + ipc.AUTHORITY_EXPIRY.pack(90_000_000) + packet[2:]
            assert api_peer.recv(128) == (coordinated if expected else b"")


@pytest.mark.skipif(not _LINUX, reason="Requires Linux peer credentials and descriptor passing.")
def test_coordinator_rejects_a_reply_socket_from_another_listener(tmp_path):
    with listener_at(tmp_path / "x.sock") as listener, socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
        client.connect(str(tmp_path / "x.sock"))
        accepted, _ = listener.accept()
        peer, reader = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with peer, reader, accepted:
            peer.setblocking(False)
            peer.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            coordinator = ReplyCoordinator(
                tmp_path / "c.sock", tmp_path / "r.sock", (os.getuid(), os.getgid()), (os.getuid(), os.getgid()),
                lambda *_: 90_000_000, lambda: 1,
            )
            coordinator.peer = peer
            forward_reply(reader, accepted, 7, 75_000_000, bytes((ipc.VERSION, ipc.OK)) + b"{}")
            accepted.close()
            coordinator.service()
            client.settimeout(0.1)
            assert client.recv(128) == b""


@pytest.mark.skipif(not _LINUX, reason="Requires Linux per-packet credentials.")
def test_coordinator_rejects_descriptor_from_an_unexpected_reader(tmp_path):
    endpoint = tmp_path / "r.sock"
    with listener_at(endpoint) as listener, socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
        client.connect(str(endpoint))
        accepted, _ = listener.accept()
        peer, unexpected = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with peer, unexpected, accepted:
            peer.setblocking(False)
            peer.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            coordinator = ReplyCoordinator(
                tmp_path / "c.sock", endpoint, (os.getuid(), os.getgid()), (os.getuid() + 1, os.getgid()),
                lambda *_: 90_000_000, lambda: 1,
            )
            coordinator.peer = peer
            forward_reply(unexpected, accepted, 7, 75_000_000, bytes((ipc.VERSION, ipc.OK)) + b"{}")
            accepted.close()
            coordinator.service()
            client.settimeout(0.1)
            assert client.recv(128) == b""


@pytest.mark.skipif(not _LINUX, reason="Requires Linux native management socket transport.")
def test_reader_hands_authenticated_api_reply_to_monitor(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from src.management_publication import _tick

    management_path, coordination_path = tmp_path / "r.sock", tmp_path / "c.sock"
    identity = (os.getuid(), os.getgid())
    systemd_peer = (os.getpid(), *identity)
    monkeypatch.setattr(ipc, "_SYSTEMD_PEER", systemd_peer)
    monkeypatch.setattr(coordination, "_SYSTEMD_PEER", systemd_peer)
    monkeypatch.setattr(ipc, "trusted_socket", lambda path, group: path.lstat())
    monkeypatch.setattr(coordination, "trusted_socket", lambda path, group: path.lstat())
    SecurityDB(tmp_path)
    state = ManagementState(tmp_path)
    reader = worker.ManagementReader(state, *identity, authorize=lambda: nullcontext(lambda: 7))
    owner = ReplyCoordinator(coordination_path, management_path, identity, identity,
                             lambda epoch, _: _tick() + 1_000_000_000 if epoch == 7 else None, _tick)
    stop = Event()
    with listener_at(management_path) as api_listener, listener_at(coordination_path) as coordinator_listener:
        owner.service()
        with ThreadPoolExecutor(max_workers=2) as pool:
            serving = pool.submit(reader.serve, api_listener, stop.is_set,
                                  coordination=coordinator_listener, monitor_identity=identity)
            try:
                request = pool.submit(ipc.ReaderClient(management_path, require_coordination=True).request, "health")
                owner.wait(0.08)
                assert request.result(timeout=0.3) == state.health()
            finally:
                stop.set()
                owner.close()
                assert serving.result(timeout=1) == 0


@pytest.mark.skipif(not _LINUX, reason="Requires native Unix peer credentials.")
@pytest.mark.parametrize("coordinated", [False, True])
def test_api_requires_coordinator_and_rejects_late_receipt(tmp_path, monkeypatch, coordinated):
    from src.management_publication import _tick

    endpoint = tmp_path / "r.sock"
    monkeypatch.setattr(ipc, "_SYSTEMD_PEER", (os.getpid(), os.getuid(), os.getgid()))
    monkeypatch.setattr(ipc, "trusted_socket", lambda path, group: path.lstat())
    with listener_at(endpoint) as listener:
        def responder():
            conn, _ = listener.accept()
            with conn:
                conn.recv(512)
                header = bytes((ipc.VERSION, ipc.COORDINATED_OK if coordinated else ipc.OK))
                if coordinated:
                    header += ipc.AUTHORITY_EXPIRY.pack(_tick() - 1)
                conn.send(header + b"{}")

        server = Thread(target=responder)
        server.start()
        try:
            with pytest.raises(ipc.StateUnavailable):
                ipc.ReaderClient(endpoint, require_coordination=True).request("health")
        finally:
            server.join(timeout=1)
            assert not server.is_alive()


@pytest.fixture
def local_reader(tmp_path, monkeypatch):
    if not _LINUX:
        pytest.skip("Requires non-root Linux Unix peer credentials.")
    path = tmp_path / "r.sock"
    # Real target ownership and systemd PID are checked separately in Lane B.
    monkeypatch.setattr(ipc, "trusted_socket", lambda path, group: path.lstat())
    monkeypatch.setattr(ipc, "_SYSTEMD_PEER", (os.getpid(), os.getuid(), os.getgid()))
    reader = worker.ManagementReader(ManagementState(tmp_path), os.getuid(), os.getgid())
    with listener_at(path) as listener:
        yield listener, reader, ipc.ReaderClient(path)


def test_inherited_listener_requires_expected_path_type_and_state(local_reader, tmp_path):
    listener, _, client = local_reader
    listener.set_inheritable(True)
    worker._validate_listener(listener, client.path)
    assert not listener.get_inheritable()
    with pytest.raises(ValueError):
        worker._validate_listener(listener, tmp_path / "wrong.sock")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
        with pytest.raises(ValueError):
            worker._validate_listener(stream, client.path)
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as unopened:
        with pytest.raises(ValueError):
            worker._validate_listener(unopened, client.path)


def test_http_authentication_precedes_reader_and_health_pair_fits_burst(local_reader, tmp_path, monkeypatch):
    listener, reader, client = local_reader
    SecurityDB(tmp_path)
    calls = []
    query = reader._query

    def traced(operation, parameters):
        calls.append(operation)
        return query(operation, parameters)

    monkeypatch.setattr(reader, "_query", traced)
    with running(listener, reader), api.ManagementServer(client.request, _TOKEN, 0) as server:
        def get(route, authenticated=True):
            headers = {"Authorization": "Bearer " + _TOKEN.decode()} if authenticated else {}
            with closing(HTTPConnection("127.0.0.1", server.server_address[1], timeout=2)) as http:
                http.request("GET", "/api/v1/" + route, headers=headers)
                server.handle_request()
                response = http.getresponse()
                return response.status, ipc._decode(response.read())

        assert get("health", False)[0] == 401
        assert get("observations?limit=51")[0] == 400
        assert calls == []
        health_status, health = get("health")
        assert health_status == 200 and health["monitor_liveness"] == "unknown"
        assert get("overview") == (200, {"latest_observation": None, "latest_decision": None,
                                       "latest_notification": None})
        assert get("health") == (503, {"error": "state_unavailable"})
        assert calls == ["health", "overview"]


def test_source_connection_closes_before_reply_and_ids_are_exact(local_reader, tmp_path, monkeypatch):
    listener, reader, client = local_reader
    db = SecurityDB(tmp_path)
    with closing(sqlite3.connect(db.db_path)) as writer, writer:
        writer.execute("INSERT INTO alerts (id, message) VALUES (?, ?)", (ipc.MAX_ROW_ID, "synthetic raw marker"))
    send = worker.send_packet

    def verify_closed(connection, reply, deadline):
        with closing(sqlite3.connect(db.db_path, timeout=0)) as writer:
            writer.execute("BEGIN EXCLUSIVE")
        assert b"synthetic raw marker" not in reply
        send(connection, reply, deadline)

    monkeypatch.setattr(worker, "send_packet", verify_closed)
    with running(listener, reader):
        result = client.request("observations", limit=1, before_id=None, filters={})
    assert result["items"][0]["id"] == ipc.MAX_ROW_ID
    assert result["next_before_id"] is None


def test_wrong_kernel_peer_is_rejected_before_io(local_reader, monkeypatch):
    listener, reader, client = local_reader
    reads = []

    def unexpected(*args):
        reads.append(args)
        raise OSError

    with running(listener, reader):
        monkeypatch.setattr(ipc, "_SYSTEMD_PEER", (os.getpid(), os.getuid() + 1, os.getgid()))
        with pytest.raises(ipc.StateUnavailable):
            client.request("health")
    monkeypatch.setattr(ipc, "_SYSTEMD_PEER", (os.getpid(), os.getuid(), os.getgid()))
    monkeypatch.setattr(reader, "api_identity", (os.getuid() + 1, os.getgid()))
    monkeypatch.setattr(worker, "receive_packet", unexpected)
    with running(listener, reader), pytest.raises(ipc.StateUnavailable):
        client.request("health")
    assert not reads


def test_oversized_and_ancillary_packets_do_not_query_or_leak_descriptors(local_reader, monkeypatch):
    listener, reader, client = local_reader

    def unexpected(*args):
        pytest.fail("Invalid packet reached SQLite.")

    monkeypatch.setattr(reader, "_query", unexpected)
    before = len(os.listdir("/proc/self/fd"))
    with running(listener, reader):
        for ancillary in (False, True):
            with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as connection:
                connection.settimeout(0.5)
                connection.connect(str(client.path))
                if ancillary:
                    fd = os.open("/dev/null", os.O_RDONLY)
                    try:
                        connection.sendmsg([b'{"v":1,"op":"health"}'], [
                            (socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", [fd]).tobytes()),
                        ])
                    finally:
                        os.close(fd)
                else:
                    connection.send(b"x" * (ipc.REQUEST_BYTES + 1))
                assert connection.recv(3) == bytes((ipc.VERSION, ipc.BAD_REQUEST))
    assert len(os.listdir("/proc/self/fd")) == before


def test_read_failure_and_worker_restart_do_not_substitute_empty_results(local_reader, tmp_path):
    listener, reader, client = local_reader
    with running(listener, reader), pytest.raises(ipc.StateUnavailable):
        client.request("overview")

    db = SecurityDB(tmp_path)
    with running(listener, reader), closing(sqlite3.connect(db.db_path)) as writer:
        writer.execute("BEGIN EXCLUSIVE")
        with pytest.raises(ipc.StateUnavailable):
            client.request("overview")
    # The listener survived, but an absent worker can't supply a response.
    with pytest.raises(ipc.StateUnavailable):
        client.request("overview")
    restarted = worker.ManagementReader(ManagementState(tmp_path), os.getuid(), os.getgid())
    with running(listener, restarted):
        assert client.request("health")["database"] == "readable"
    assert db.load_checkpoint() is None


def test_slow_peer_releases_slot_and_response_limit_is_explicit(local_reader, tmp_path, monkeypatch):
    listener, reader, client = local_reader
    SecurityDB(tmp_path)
    with running(listener, reader), socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as idle:
        idle.settimeout(.5)
        idle.connect(str(client.path))
        assert idle.recv(1) == b""
        assert client.request("health")["database"] == "readable"
        monkeypatch.setattr(reader, "_query", lambda *_: {"body": "x" * ipc.RESPONSE_BYTES})
        with pytest.raises(ipc.ResponseLimit):
            client.request("health")


def test_client_discards_response_if_validation_crosses_deadline(local_reader, tmp_path, monkeypatch):
    listener, reader, client = local_reader
    SecurityDB(tmp_path)
    decode = ipc._decode

    def late(data):
        result = decode(data)
        if "database" in result:
            sleep(ipc.CLIENT_SECONDS)
        return result

    monkeypatch.setattr(ipc, "_decode", late)
    with running(listener, reader):
        started = monotonic()
        with pytest.raises(ipc.StateUnavailable):
            client.request("health")
        assert monotonic() - started >= ipc.CLIENT_SECONDS

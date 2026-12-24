import os
import socket
import sqlite3
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timezone

import pytest

from src.checkpoints import Checkpoint, Progress
from src.database import SecurityDB
from src.events import DetectionEvent
from src.log_files import file_identity
from src.management_handoff import handoff, source_seal
from src.management_handoff_broker import (
    FIRST_GENERATION, Fenced, Ledger, consume_over_relay, read_frame, send_frame, serve_once,
)
from src.management_ipc import StateUnavailable
from src.management_publication import PublicationWriter, PublishedState
from src.monitor import _anchors, _digest
from src.response_policy import ResponseMode, ResponsePolicy

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Requires Linux peer and OFD locks.")
_NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)
_EVENT = DetectionEvent("ssh_failed_password", "192.0.2.10", "synthetic note", "openssh", None)


@pytest.fixture
def candidate(tmp_path, monkeypatch):
    # The rules for installed directory ancestors are tested separately.
    monkeypatch.setattr("src.management_publication._directory", lambda *_: None)
    raw, output, host = (tmp_path / name for name in ("raw", "output", "host"))
    for directory in (raw, output, host):
        directory.mkdir(mode=0o700)
    output.chmod(0o2750)
    log = tmp_path / "input"
    log.write_bytes(b"synthetic event\n")
    with log.open("rb") as stream:
        offset = log.stat().st_size
        checkpoint = Checkpoint(str(log), file_identity(log.stat()), "1" * 32, offset,
                                _digest(*_anchors(stream, offset)))
    original = PublicationWriter(raw, output, os.getegid())
    with original.supervise():
        database = SecurityDB(raw)
        database.record_observation(_EVENT, _NOW, _NOW, progress=Progress(None, checkpoint),
                                    notification_threshold=1, response_threshold=1,
                                    response_policy=ResponsePolicy(ResponseMode.MONITOR))
        original.publish_if_due()
    ledger = Ledger(host / "approval.sqlite")
    ledger.initialize()
    ledger.quarantine("example")
    ledger.enroll_fenced_target("example", "cold-a")
    request = dict(target="example", incarnation="cold-a", candidate="a" * 64,
                   seal=source_seal(original.source)[0], approval="permit-a")
    ledger.approve(request)
    return raw, output, log, ledger, request


def test_native_relay_rejects_reuse_and_monitor_refresh_stays_in_range(candidate):
    raw, output, log, ledger, ticket = candidate
    publisher = PublicationWriter(raw, output, os.getegid(), allow_initial=False)
    state = PublishedState(output, os.geteuid(), os.getegid())
    # Use Linux's short abstract namespace for disposable sockets so pytest's
    # temporary-directory paths cannot exceed sockaddr_un's path bound.
    address = f"\0cybekon-handoff-test-{os.getpid()}"
    with socket.socket(socket.AF_UNIX) as listener, ThreadPoolExecutor(max_workers=1) as pool:
        listener.bind(address)
        listener.listen(1)
        listener.settimeout(2)
        server = pool.submit(serve_once, listener, ledger, os.geteuid(), "example")
        with publisher.supervise():
            publisher.publish_if_due()
            assert publisher.generation is None
            handoff(publisher, log, ticket,
                    lambda request: consume_over_relay(address, os.geteuid(), request), lambda: True)
            server.result(timeout=2)
            assert publisher.generation == FIRST_GENERATION
            with state.authorize() as current:
                assert current() == FIRST_GENERATION
            with closing(sqlite3.connect(publisher.source)) as source:
                assert source.execute("SELECT count(*) FROM alerts").fetchone() == (1,)
            db = SecurityDB(raw, allow_migration=False)
            db.record_observation(_EVENT, _NOW, _NOW, notification_threshold=1, response_threshold=1,
                                  response_policy=ResponsePolicy(ResponseMode.MONITOR))
            publisher._next = 0
            publisher.publish_if_due()
            with state.authorize() as current:
                assert FIRST_GENERATION < current() < publisher._serial_stop
            assert publisher._high["observations"] == 2
            publisher.fence()
            publisher._serial = publisher._serial_stop - 1
            publisher._regrant()
            assert publisher.generation is None
    with PublicationWriter(raw, output, os.getegid()).supervise(), pytest.raises(StateUnavailable):
        with state.authorize():
            pytest.fail("A bare restart cannot restore authority.")
    with pytest.raises(Fenced):
        ledger.consume(ticket | {"nonce": "2" * 64})


def test_lineage_and_late_loss_of_quiescence_fence(candidate):
    raw, output, log, ledger, ticket = candidate
    publisher = PublicationWriter(raw, output, os.getegid(), allow_initial=False)
    checked = 0

    def quiescent():
        nonlocal checked
        checked += 1
        return checked < 3

    def consume(request):
        receipt = ledger.consume(request)
        return receipt["start"], receipt["stop"]

    original = log.read_bytes()
    log.write_bytes(b"rewritten event\n")
    with publisher.supervise():
        with pytest.raises(Fenced, match="lineage"):
            handoff(publisher, log, ticket, consume, lambda: True)
        assert ledger.allocation(ticket["approval"]) is None
        log.write_bytes(original)
        with pytest.raises(Fenced, match="stopped"):
            handoff(publisher, log, ticket, consume, quiescent)
        assert ledger.allocation(ticket["approval"]) == FIRST_GENERATION
        assert publisher.generation is None


def test_ledger_consumption_survives_reopen_and_incarnation_changes(candidate):
    _, _, _, ledger, ticket = candidate
    barrier = threading.Barrier(2)

    def try_consume(index):
        barrier.wait(timeout=2)
        try:
            return Ledger(ledger.path).consume(ticket | {"nonce": f"{index:064x}"})
        except Fenced:
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(try_consume, range(2)))
    assert sum(result is not None for result in results) == 1
    ledger.quarantine("example")
    ledger.enroll_fenced_target("example", "cold-b")
    next_ticket = ticket | {"incarnation": "cold-b", "approval": "permit-b"}
    ledger.approve(next_ticket)
    with pytest.raises(Fenced):
        ledger.consume(ticket | {"nonce": "3" * 64})
    assert ledger.consume(next_ticket | {"nonce": "4" * 64})["start"] > FIRST_GENERATION


def test_unix_stream_relay_supports_fragmented_proxy_transport():
    reader, writer = socket.socketpair()
    with reader, writer, ThreadPoolExecutor(max_workers=1) as pool:
        result = pool.submit(read_frame, reader)
        for fragment in (b"\x00\x00", b"\x00", b'\x07{"b', b'":1', b"}"):
            writer.sendall(fragment)
        assert result.result(timeout=1) == {"b": 1}
        send_frame(reader, {"ok": True})
        assert read_frame(writer) == {"ok": True}
        writer.sendall(b"\xff\xff\xff\xff")
        with pytest.raises(Fenced):
            read_frame(reader)


def test_durable_mode_never_grants_on_fresh_state(candidate, tmp_path):
    _, _, _, _, _ = candidate
    raw, out = tmp_path / "new", tmp_path / "new-output"
    out.mkdir()
    with (publisher := PublicationWriter(raw, out, os.getegid(), allow_initial=False)).supervise():
        SecurityDB(raw)
        publisher.publish_if_due()
        assert publisher.generation is None

def test_monitor_cli_grants_only_during_explicit_start(candidate, monkeypatch, capsys):
    import json
    from types import SimpleNamespace

    from src import management_handoff_broker, management_publication, monitor_cli

    raw, output, log, ledger, ticket = candidate
    ticket_file = log.with_name("ticket.json")
    ticket_file.write_text(json.dumps(ticket))
    monkeypatch.setenv("LOG_FILE_PATH", str(log))
    monkeypatch.setenv("EVENT_RETENTION_DAYS", "365")
    users = {
        "reader": SimpleNamespace(pw_uid=9990, pw_gid=9990),
        "api": SimpleNamespace(pw_uid=9991, pw_gid=9991),
        "broker": SimpleNamespace(pw_uid=9992, pw_gid=9992),
    }
    monkeypatch.setattr("pwd.getpwnam", users.__getitem__)

    def fixture_writer(source, directory, group, **options):
        assert group == users["reader"].pw_gid
        # The unprivileged test can only create files with its actual group.
        return PublicationWriter(source, directory, os.getegid(), **options)

    monkeypatch.setattr(management_publication, "PublicationWriter", fixture_writer)
    monkeypatch.setattr(monitor_cli, "tail_file", lambda *args, **kwargs: (record for record in ()))

    def consume(path, uid, request):
        assert path == log.with_name("relay")
        assert uid == users["broker"].pw_uid
        receipt = ledger.consume(request)
        return receipt["start"], receipt["stop"]

    monkeypatch.setattr(management_handoff_broker, "consume_over_relay", consume)
    base = [
        "--state-dir", str(raw), "--publication-dir", str(output),
        "--reader-user", "reader", "--api-user", "api",
        "--reader-socket", str(log.with_name("reader")),
        "--coordination-socket", str(log.with_name("coordinator")),
        "--durable-publication",
    ]
    assert monitor_cli.run_cli(base) == 0
    assert ledger.allocation(ticket["approval"]) is None
    assert "grant acquired" not in capsys.readouterr().out
    attempt = base + [
        "--handoff-ticket", str(ticket_file), "--handoff-relay", str(log.with_name("relay")),
        "--handoff-peer-user", "broker",
    ]
    assert monitor_cli.run_cli(attempt) == 0
    assert ledger.allocation(ticket["approval"]) == FIRST_GENERATION
    assert "grant acquired" in capsys.readouterr().out
    assert monitor_cli.run_cli(attempt) == 2
    assert "remains fenced" in capsys.readouterr().err

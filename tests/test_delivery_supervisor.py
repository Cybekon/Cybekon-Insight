import os
import sqlite3
import sys
from contextlib import closing
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from multiprocessing import active_children, get_context
from pathlib import Path
from threading import Event, Thread
from time import monotonic, sleep
from unittest.mock import Mock

import pytest

from src import delivery_supervisor
from src.checkpoints import Checkpoint, Progress
from src.database import SecurityDB
from src.delivery_supervisor import SupervisedTransport, run_supervised_delivery
from src.events import DetectionEvent
from src.notifications import DeliveryState, NotificationPayload, TransportOutcome, TransportResult, dispatch_once


NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
WINDOW = timedelta(minutes=5)
PAYLOAD = NotificationPayload(1, "ssh_authentication", 1, 300, NOW)
WORKER_NAME = "cybekon-notification-attempt"
EVENT = DetectionEvent("ssh_failed_password", "192.0.2.12", "synthetic raw evidence", "openssh", None)


def active_workers():
    return {child.pid for child in active_children() if child.name == WORKER_NAME}


@dataclass(frozen=True)
class SyntheticTransport:
    marker: Path
    phase: str = "accept"
    secret: str = "synthetic IPC password"

    def __call__(self, payload):
        assert self.secret not in " ".join(sys.argv)
        assert vars(payload).keys() == vars(PAYLOAD).keys()
        self.marker.write_text(str(os.getpid()), encoding="ascii")
        if self.phase == "accept":
            return TransportResult.ACCEPTED
        if self.phase == "throttle":
            return TransportOutcome(TransportResult.RATE_LIMITED, 70)
        if self.phase == "interrupt":
            os._exit(7)
        if self.phase == "raise":
            raise RuntimeError(self.secret)
        if self.phase == "slow-body":
            while True:
                # Progress continues, so an inactivity timeout would never expire.
                with self.marker.open("a", encoding="ascii") as output:
                    output.write("\nprogress")
                sleep(0.02)
        # Model stalled DNS, an interrupted request, or a request with no final acknowledgement.
        sleep(30)


def run_synthetic_owner(marker: Path) -> None:
    SupervisedTransport(SyntheticTransport(marker, "slow-body"), timeout_seconds=12)(PAYLOAD)


def query(db, sql):
    with closing(sqlite3.connect(db.db_path)) as connection:
        return connection.execute(sql).fetchall()


@pytest.mark.parametrize(
    ("phase", "result"),
    [
        ("accept", TransportOutcome(TransportResult.ACCEPTED)),
        ("throttle", TransportOutcome(TransportResult.RATE_LIMITED, 70)),
        ("interrupt", TransportResult.WORKER_INTERRUPTED),
        ("raise", TransportResult.WORKER_INTERRUPTED),
    ],
)
def test_spawned_worker_returns_only_fixed_outcome_and_is_reaped(tmp_path, phase, result, capfd):
    marker = tmp_path / "synthetic-worker"
    transport = SupervisedTransport(SyntheticTransport(marker, phase), timeout_seconds=5)
    before = active_workers()
    assert transport(PAYLOAD) == result
    assert int(marker.read_text(encoding="ascii")) != os.getpid()
    assert active_workers() == before
    assert "synthetic IPC password" not in repr(capfd.readouterr())


@pytest.mark.parametrize("phase", ["stalled-dns", "send-stalled", "accepted-no-ack", "slow-body"])
def test_overall_deadline_terminates_unresponsive_or_progressing_worker(tmp_path, phase):
    marker = tmp_path / "last-synthetic-stage"
    transport = SupervisedTransport(SyntheticTransport(marker, phase), timeout_seconds=1.5)
    before = active_workers()
    started = monotonic()
    assert transport(PAYLOAD) is TransportResult.DEADLINE_EXCEEDED
    elapsed = monotonic() - started
    assert 1.3 <= elapsed < 4
    recorded = marker.read_text(encoding="ascii")
    if phase == "slow-body":
        assert "\nprogress" in recorded
    assert active_workers() == before


def test_startup_time_is_charged_to_attempt(tmp_path):
    marker = tmp_path / "must-not-submit"
    transport = SupervisedTransport(SyntheticTransport(marker), timeout_seconds=0.001)
    before = active_workers()
    assert transport(PAYLOAD) is TransportResult.DEADLINE_EXCEEDED
    assert not marker.exists()
    assert active_workers() == before


def test_worker_start_failure_sanitizes_errors_and_releases_resources(monkeypatch, tmp_path, capsys):
    context = get_context("spawn")
    process = context.Process()
    start = Mock(side_effect=OSError("synthetic private data"))
    monkeypatch.setattr(process, "start", start)
    monkeypatch.setattr(context, "Process", Mock(return_value=process))
    monkeypatch.setattr(delivery_supervisor, "get_context", lambda _method: context)
    marker = tmp_path / "must-not-submit"
    assert SupervisedTransport(SyntheticTransport(marker))(PAYLOAD) is TransportResult.WORKER_UNAVAILABLE
    start.assert_called_once_with()
    assert process._closed
    assert not marker.exists()
    assert "synthetic private data" not in repr(capsys.readouterr())


def test_stuck_native_launcher_is_bounded_and_excludes_replacement(monkeypatch, tmp_path):
    context = get_context("spawn")
    process = context.Process()
    entered, release = Event(), Event()

    def stall_before_process_exists():
        entered.set()
        release.wait(5)
        raise OSError("synthetic process creation failure")

    monkeypatch.setattr(process, "start", stall_before_process_exists)
    factory = Mock(return_value=process)
    monkeypatch.setattr(context, "Process", factory)
    monkeypatch.setattr(delivery_supervisor, "get_context", lambda _method: context)
    monkeypatch.setattr(delivery_supervisor, "_CLEANUP_SECONDS", 0.1)
    transport = SupervisedTransport(SyntheticTransport(tmp_path / "synthetic"), timeout_seconds=0.2)
    started = monotonic()
    try:
        assert transport(PAYLOAD) is TransportResult.DEADLINE_EXCEEDED
        assert entered.is_set()
        assert monotonic() - started < 2
        assert transport(PAYLOAD) is TransportResult.WORKER_UNAVAILABLE
        factory.assert_called_once()
    finally:
        release.set()
    limit = monotonic() + 2
    while not process._closed and monotonic() < limit:
        sleep(0.01)
    assert process._closed


def test_unconfirmed_child_cleanup_keeps_slot_closed(monkeypatch, tmp_path):
    child = Mock(pid=123)
    child.is_alive.return_value = True
    child.kill.side_effect = PermissionError("synthetic termination failure")
    context = get_context("spawn")
    never_spawn = Mock()
    monkeypatch.setattr(context, "Process", never_spawn)
    monkeypatch.setattr(delivery_supervisor, "get_context", lambda _method: context)
    transport = SupervisedTransport(SyntheticTransport(tmp_path / "synthetic"))
    transport._child = child
    assert transport(PAYLOAD) is TransportResult.WORKER_UNAVAILABLE
    child.kill.assert_called_once()
    child.close.assert_not_called()
    assert transport._child is child
    never_spawn.assert_not_called()


def test_worker_concurrency_is_bounded_and_deadline_cleanup_allows_later_work(tmp_path):
    marker = tmp_path / "worker-running"
    transport = SupervisedTransport(SyntheticTransport(marker, "stalled-dns"), timeout_seconds=2)
    before = active_workers()
    results = []
    owner = Thread(target=lambda: results.append(transport(PAYLOAD)), daemon=True)
    owner.start()
    started = monotonic()
    try:
        while not marker.exists() and monotonic() - started < 1.8:
            sleep(0.02)
        assert marker.exists()
        assert transport(PAYLOAD) is TransportResult.WORKER_UNAVAILABLE
        assert len(active_workers() - before) == 1
    finally:
        owner.join(timeout=4)
    assert not owner.is_alive()
    assert results == [TransportResult.DEADLINE_EXCEEDED]
    assert active_workers() == before
    assert transport(PAYLOAD) is TransportResult.DEADLINE_EXCEEDED
    assert active_workers() == before


def test_child_stops_progress_after_abrupt_owner_exit(tmp_path):
    marker = tmp_path / "synthetic-progress"
    owner = get_context("spawn").Process(target=run_synthetic_owner, args=(marker,))
    owner.start()
    limit = monotonic() + 6
    try:
        while (not marker.exists() or marker.stat().st_size < 24) and monotonic() < limit:
            sleep(0.02)
        assert marker.exists() and marker.stat().st_size >= 24
    finally:
        if owner.is_alive():
            owner.kill()
        owner.join(timeout=3)
        assert not owner.is_alive()
        owner.close()
    sleep(0.3)
    last_progress = marker.stat().st_size
    sleep(0.3)
    assert marker.stat().st_size == last_progress


def test_supervised_deadline_is_terminal_and_preserves_checkpoint(tmp_path):
    db = SecurityDB(tmp_path / "state")
    checkpoint = Checkpoint(str(tmp_path / "synthetic.log"), "1:2:0", "a" * 32, 8, "b" * 64)
    db.record_and_count(EVENT, NOW, NOW - WINDOW, progress=Progress(None, checkpoint), notification_threshold=1)
    marker = tmp_path / "synthetic-submission"
    transport = SupervisedTransport(SyntheticTransport(marker, "accepted-no-ack"), timeout_seconds=2)
    results = []
    owner = Thread(
        target=lambda: results.append(dispatch_once(db.notifications, transport, clock=lambda: NOW)), daemon=True
    )
    owner.start()
    limit = monotonic() + 1.8
    try:
        while not marker.exists() and monotonic() < limit:
            sleep(0.02)
        assert marker.exists()
        assert query(db, "SELECT state FROM notification_intents") == [("attempted",)]
        advanced = replace(checkpoint, offset=16)
        assert db.record_and_count(EVENT, NOW, NOW - WINDOW, progress=Progress(checkpoint, advanced)) == 2
    finally:
        owner.join(timeout=4)
    assert not owner.is_alive()
    assert results == [DeliveryState.UNCERTAIN]
    restarted = SecurityDB(tmp_path / "state")
    assert query(restarted, "SELECT state, attempts, failure_category FROM notification_intents") == [
        ("uncertain", 1, "delivery_deadline_exceeded")
    ]
    assert restarted.load_checkpoint() == advanced
    assert query(restarted, "SELECT COUNT(*) FROM alerts") == [(2,)]
    assert restarted.notifications.health(NOW).provider_hold
    should_not_resend = Mock()
    assert dispatch_once(restarted.notifications, should_not_resend, clock=lambda: NOW + WINDOW) is None
    should_not_resend.assert_not_called()


def test_supervised_delivery_owner_wakes_on_stop_and_keeps_committed_acceptance(tmp_path):
    db = SecurityDB(tmp_path / "state")
    db.record_and_count(EVENT, NOW, NOW - WINDOW, notification_threshold=1)
    stop = Event()
    transport = SyntheticTransport(tmp_path / "worker")
    before = active_workers()
    owner = Thread(
        target=run_supervised_delivery, args=(db.notifications, transport, stop),
        kwargs={"clock": lambda: NOW, "timeout_seconds": 5}, daemon=True,
    )
    owner.start()
    limit = monotonic() + 5
    try:
        status = query(db, "SELECT state FROM notification_intents")
        while status != [("provider_accepted",)] and monotonic() < limit:
            sleep(0.02)
            status = query(db, "SELECT state FROM notification_intents")
        assert status == [("provider_accepted",)]
    finally:
        stop.set()
        owner.join(timeout=5)
    assert not owner.is_alive()
    assert active_workers() == before

import multiprocessing
import os
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from time import monotonic

import pytest

from src.firewall_json import MAX_RECEIPT_BYTES, SyntheticScope, build_mutation, parse_observation
from src.synthetic_firewall import SyntheticFirewall, SyntheticFirewallError
from src.synthetic_firewall_worker import FixtureBehavior, SyntheticReceiptWorker, SyntheticWorkerError
from test_mock_response_snapshot import GENERATION, NOW
from test_synthetic_firewall import action, pending


UNPRIVILEGED = pytest.mark.skipif(
    os.name == "posix" and os.geteuid() == 0, reason="Requires an unprivileged synthetic child",
)


@UNPRIVILEGED
@pytest.mark.parametrize(
    ("behavior", "error"),
    [
        (FixtureBehavior.REPLY, None),
        (FixtureBehavior.STALL, "deadline exceeded"),
        (FixtureBehavior.EXIT, "interrupted"),
        (FixtureBehavior.INCOMPLETE, "incomplete or oversized"),
        (FixtureBehavior.OVERSIZED, "incomplete or oversized"),
    ],
)
def test_fixed_worker_receipt_deadline_and_cleanup(behavior, error):
    worker = SyntheticReceiptWorker(behavior, timeout_seconds=0.4 if behavior is FixtureBehavior.STALL else 3)
    sample = b'{"accepted":true}'
    try:
        if error is None:
            assert worker.exchange(sample) == sample
        else:
            with pytest.raises(SyntheticWorkerError, match=error):
                worker.exchange(sample)
        assert worker._child is None
    finally:
        worker.close()


@pytest.mark.parametrize("data", [b"", b"x" * (MAX_RECEIPT_BYTES + 1), "command", {"exec": "anything"}])
def test_worker_rejects_non_bytes_and_oversized_input_without_launch(data):
    worker = SyntheticReceiptWorker()
    try:
        with pytest.raises(SyntheticWorkerError, match="input size"):
            worker.exchange(data)
        assert worker._child is None
    finally:
        worker.close()


def test_worker_start_failure_leaves_no_child(monkeypatch):
    spawn_type = multiprocessing.get_context("spawn").Process

    def fail(_process):
        raise OSError("Private test diagnostic")

    monkeypatch.setattr(spawn_type, "start", fail)
    worker = SyntheticReceiptWorker()
    try:
        with pytest.raises(SyntheticWorkerError, match="startup or cleanup failed"):
            worker.exchange(b"{}")
        assert worker._child is None
    finally:
        worker.close()


@UNPRIVILEGED
def test_late_start_excludes_replacement_until_the_child_is_reaped(monkeypatch):
    spawn_type = multiprocessing.get_context("spawn").Process
    start = spawn_type.start
    entered, release = Event(), Event()

    def delayed(process):
        entered.set()
        assert release.wait(5)
        start(process)

    monkeypatch.setattr(spawn_type, "start", delayed)
    worker = SyntheticReceiptWorker(timeout_seconds=0.2)
    begin = monotonic()
    try:
        with pytest.raises(SyntheticWorkerError, match="deadline exceeded"):
            worker.exchange(b"{}")
        assert entered.is_set() and monotonic() - begin < 5
        with pytest.raises(SyntheticWorkerError, match="busy"):
            worker.exchange(b"{}")
    finally:
        release.set()
        worker.close()
    assert worker._child is None
    with pytest.raises(SyntheticWorkerError, match="closed"):
        worker.exchange(b"{}")


def test_transport_rejects_concurrent_observation_and_mutation_while_receipt_is_in_flight(monkeypatch):
    scope = SyntheticScope(GENERATION, "e" * 32)
    worker = SyntheticReceiptWorker()
    fake = SyntheticFirewall(scope, worker=worker)
    view = parse_observation(fake.observe(NOW), scope, NOW)
    addition = build_mutation(pending(action(1)), view, NOW)
    other = build_mutation(pending(action(2, target="192.0.2.13")), view, NOW)
    entered, release = Event(), Event()

    def hold(reply):
        entered.set()
        assert release.wait(5)
        return reply

    monkeypatch.setattr(worker, "exchange", hold)
    with ThreadPoolExecutor(max_workers=1) as pool:
        result = pool.submit(fake.submit, addition, NOW)
        try:
            assert entered.wait(5)
            with pytest.raises(SyntheticFirewallError, match="busy"):
                fake.observe(NOW)
            with pytest.raises(SyntheticFirewallError, match="busy"):
                fake.submit(other, NOW)
        finally:
            release.set()
        assert b'"accepted":true' in result.result(timeout=5)
    worker.close()
    observed = parse_observation(fake.observe(NOW), scope, NOW)
    assert observed.entries == (addition.entry,)
    assert worker._child is None

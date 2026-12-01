import json
import os
from collections.abc import Callable
from contextlib import ExitStack
from datetime import datetime
from multiprocessing import get_context, parent_process
from multiprocessing.connection import Connection, wait
from multiprocessing.context import BaseContext
from multiprocessing.process import BaseProcess
from pathlib import Path
from threading import Event, Lock, Thread
from time import monotonic

from src.correlation import utc_now
from src.delivery_lock import DeliveryBusyError, delivery_lock
from src.notification_store import NotificationStore
from src.notifications import (
    NotificationPayload, Transport, TransportOutcome, TransportResult, run_delivery, transport_outcome,
)


ATTEMPT_TIMEOUT_SECONDS = 15
_CLEANUP_SECONDS = 1
_DEADLINE_EXIT = 124
_RESULT_BYTES = 256
_CANCEL_POLL_SECONDS = 0.05


def _watch_owner(owner: int, cancellation: Connection, deadline: float) -> None:
    try:
        wait([owner, cancellation], max(0, deadline - monotonic()))
    finally:
        # Either the owner exited or this worker reached its own deadline.
        os._exit(_DEADLINE_EXIT)


def _deliver_in_child(
    transport: Transport, payload: NotificationPayload, output: Connection,
    cancellation: Connection, worker_lock: Path | None, deadline: float,
) -> None:
    with output:
        try:
            with ExitStack() as guards:
                try:
                    if worker_lock is not None:
                        guards.enter_context(delivery_lock(worker_lock))
                except DeliveryBusyError:
                    outcome = TransportOutcome(TransportResult.WORKER_UNAVAILABLE)
                else:
                    owner = parent_process()
                    if owner is None or monotonic() >= deadline or wait([owner.sentinel, cancellation], 0):
                        return
                    Thread(
                        target=_watch_owner, args=(owner.sentinel, cancellation, deadline), daemon=True,
                    ).start()
                    outcome = transport_outcome(transport(payload))
            report = [outcome.result.value, outcome.retry_after_seconds]
            output.send_bytes(json.dumps(report).encode("ascii"))
        except BaseException:
            # Child exceptions must not print transport details or credentials.
            return


def _reap(process: BaseProcess) -> bool:
    """Keep the handle when exit cannot be confirmed so no replacement can start."""
    try:
        if process.pid is not None and process.is_alive():
            try:
                process.kill()
            except ProcessLookupError:
                pass
            process.join(_CLEANUP_SECONDS)
        if process.pid is not None and process.is_alive():
            return False
        process.close()
    except OSError:
        return False
    return True


class SupervisedTransport:
    """Run a trusted, spawn-compatible transport in one short-lived child at a time."""

    def __init__(
        self, transport: Transport, *, timeout_seconds: float = ATTEMPT_TIMEOUT_SECONDS,
        worker_lock: Path | None = None,
    ) -> None:
        if not 0 < timeout_seconds <= ATTEMPT_TIMEOUT_SECONDS:
            raise ValueError("Invalid notification attempt deadline.")
        self._transport = transport
        self._timeout = timeout_seconds
        self._worker_lock = worker_lock
        self._lock = Lock()
        self._child: BaseProcess | None = None

    def __call__(self, payload: NotificationPayload) -> TransportResult | TransportOutcome:
        if not self._lock.acquire(blocking=False):
            return TransportResult.WORKER_UNAVAILABLE
        deadline = monotonic() + self._timeout
        context = get_context("spawn")
        try:
            stop_reader, stop_writer = context.Pipe(duplex=False)
        except OSError:
            self._lock.release()
            return TransportResult.WORKER_UNAVAILABLE
        cancelled, finished = Event(), Event()
        result: TransportResult | TransportOutcome = TransportResult.WORKER_INTERRUPTED

        def launch() -> None:
            nonlocal result
            try:
                if self._child is not None and not _reap(self._child):
                    result = TransportResult.WORKER_UNAVAILABLE
                else:
                    self._child = None
                    result = self._attempt(context, payload, deadline, cancelled, stop_reader)
            except BaseException:
                result = TransportResult.WORKER_INTERRUPTED
            finally:
                stop_reader.close()
                self._lock.release()
                finished.set()

        # Native process creation can block. Its launcher retains ownership of a
        # late handle and excludes replacement workers until cleanup completes.
        try:
            Thread(target=launch, daemon=True).start()
        except Exception:
            stop_reader.close()
            stop_writer.close()
            self._lock.release()
            return TransportResult.WORKER_UNAVAILABLE
        try:
            if finished.wait(max(0, deadline - monotonic()) + _CLEANUP_SECONDS):
                return result
            return TransportResult.DEADLINE_EXCEEDED
        finally:
            # A late child checks this pipe after taking the worker lock and
            # before calling the transport, even if its owner process is alive.
            stop_writer.close()
            cancelled.set()

    def _attempt(
        self, context: BaseContext, payload: NotificationPayload, deadline: float,
        cancelled: Event, stop_reader: Connection,
    ) -> TransportResult | TransportOutcome:
        if monotonic() >= deadline or cancelled.is_set():
            return TransportResult.DEADLINE_EXCEEDED
        try:
            reader, writer = context.Pipe(duplex=False)
        except OSError:
            return TransportResult.WORKER_UNAVAILABLE
        with reader, writer:
            child = context.Process(
                target=_deliver_in_child,
                args=(self._transport, payload, writer, stop_reader, self._worker_lock, deadline),
                daemon=True,
                name="cybekon-notification-attempt",
            )
            self._child = child
            try:
                try:
                    child.start()
                except Exception:
                    return TransportResult.WORKER_UNAVAILABLE
                writer.close()

                remaining = deadline - monotonic()
                while remaining > 0 and not cancelled.is_set() and child.is_alive():
                    child.join(min(remaining, _CANCEL_POLL_SECONDS))
                    remaining = deadline - monotonic()
                if monotonic() >= deadline or child.exitcode == _DEADLINE_EXIT or child.is_alive():
                    return TransportResult.DEADLINE_EXCEEDED
                if child.exitcode != 0:
                    return TransportResult.WORKER_INTERRUPTED

                # The child has exited. Its one bounded result cannot block this read.
                try:
                    if not reader.poll(0):
                        return TransportResult.WORKER_INTERRUPTED
                    category, delay = json.loads(reader.recv_bytes(_RESULT_BYTES))
                    outcome = TransportOutcome(TransportResult(category), delay)
                except (EOFError, OSError, TypeError, ValueError):
                    return TransportResult.WORKER_INTERRUPTED
                return outcome if monotonic() < deadline else TransportResult.DEADLINE_EXCEEDED
            finally:
                if _reap(child):
                    self._child = None


def run_supervised_delivery(
    store: NotificationStore,
    transport: Transport,
    stop: Event,
    *,
    clock: Callable[[], datetime] = utc_now,
    timeout_seconds: float = ATTEMPT_TIMEOUT_SECONDS,
) -> None:
    """Run from the single authorized delivery owner's context, outside the monitor."""
    supervised = SupervisedTransport(transport, timeout_seconds=timeout_seconds, worker_lock=store.worker_lock)
    run_delivery(store, supervised, stop, clock=clock)

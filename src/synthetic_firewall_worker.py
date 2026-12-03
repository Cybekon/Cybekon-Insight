"""Supervise one fixed synthetic receipt worker without an executable runner."""

import os
from enum import Enum
from math import isfinite
from multiprocessing import get_context, parent_process
from multiprocessing.connection import wait
from multiprocessing.process import BaseProcess
from threading import Event, Lock, Thread
from time import monotonic

from src.firewall_json import MAX_RECEIPT_BYTES


_CLEANUP_SECONDS = 1.0
_MAX_TIMEOUT_SECONDS = 5.0
_SYNTHETIC_TIMEOUT_EXIT = 124


class FixtureBehavior(str, Enum):
    REPLY = "reply"
    STALL = "stall"
    EXIT = "exit"
    INCOMPLETE = "incomplete"
    OVERSIZED = "oversized"


class SyntheticWorkerError(OSError):
    """The bounded synthetic worker could not confirm a reply."""


def _reply_in_child(behavior: FixtureBehavior, payload: bytes, buffer, length, deadline: float) -> None:
    owner = parent_process()
    if owner is None or monotonic() >= deadline or wait([owner.sentinel], 0):
        os._exit(_SYNTHETIC_TIMEOUT_EXIT)
    if behavior is FixtureBehavior.STALL:
        wait([owner.sentinel], max(0, deadline - monotonic()))
        os._exit(_SYNTHETIC_TIMEOUT_EXIT)
    if behavior is FixtureBehavior.EXIT:
        os._exit(73)
    if behavior is FixtureBehavior.INCOMPLETE:
        return
    if behavior is FixtureBehavior.OVERSIZED:
        length.value = MAX_RECEIPT_BYTES + 1
        return
    buffer[:len(payload)] = payload
    length.value = len(payload)


def _reap(child: BaseProcess) -> bool:
    try:
        if child.pid is not None and child.is_alive():
            try:
                child.kill()
            except ProcessLookupError:
                pass
            child.join(_CLEANUP_SECONDS)
        if child.pid is not None and child.is_alive():
            return False
        child.close()
    except OSError:
        return False
    return True


class SyntheticReceiptWorker:
    """Use a fixed child target and read bounded shared memory only after exit."""

    def __init__(
        self, behavior: FixtureBehavior = FixtureBehavior.REPLY, *, timeout_seconds: float = 1.0,
    ) -> None:
        if not isinstance(behavior, FixtureBehavior) or (
            type(timeout_seconds) not in (int, float)
            or not isfinite(timeout_seconds) or not 0 < timeout_seconds <= _MAX_TIMEOUT_SECONDS
        ):
            raise ValueError("Invalid synthetic worker settings.")
        self._behavior = behavior
        self._timeout = timeout_seconds
        self._lock = Lock()
        self._child: BaseProcess | None = None
        self._closed = False

    def exchange(self, receipt: bytes) -> bytes:
        if type(receipt) is not bytes or not 0 < len(receipt) <= MAX_RECEIPT_BYTES:
            raise SyntheticWorkerError("Invalid synthetic worker input size.")
        if not self._lock.acquire(blocking=False):
            raise SyntheticWorkerError("Synthetic worker is busy.")
        if self._closed:
            self._lock.release()
            raise SyntheticWorkerError("Synthetic worker is closed.")
        deadline = monotonic() + self._timeout
        finished = Event()
        result: bytes | None = None
        failure = "Synthetic worker was interrupted."

        def launch() -> None:
            nonlocal result, failure
            try:
                result = self._exchange(receipt, deadline)
            except SyntheticWorkerError as error:
                failure = str(error)
            except Exception:
                failure = "Synthetic worker startup or cleanup failed."
            finally:
                self._lock.release()
                finished.set()

        try:
            Thread(target=launch, daemon=True, name="cybekon-synthetic-launcher").start()
        except Exception:
            self._lock.release()
            raise SyntheticWorkerError("Synthetic worker launcher failed.") from None
        # A late native startup retains the lock until the launcher can reap the handle.
        if not finished.wait(max(0, deadline - monotonic()) + _CLEANUP_SECONDS):
            raise SyntheticWorkerError("Synthetic worker deadline exceeded.")
        if result is None:
            raise SyntheticWorkerError(failure)
        return result

    def _exchange(self, receipt: bytes, deadline: float) -> bytes:
        if self._child is not None:
            if not _reap(self._child):
                raise SyntheticWorkerError("Previous synthetic worker exit is unconfirmed.")
            self._child = None
        if monotonic() >= deadline:
            raise SyntheticWorkerError("Synthetic worker deadline exceeded.")
        context = get_context("spawn")
        buffer = context.RawArray("B", MAX_RECEIPT_BYTES)
        length = context.RawValue("i", -1)
        child = context.Process(
            target=_reply_in_child, args=(self._behavior, receipt, buffer, length, deadline),
            daemon=True, name="cybekon-synthetic-firewall",
        )
        self._child = child
        try:
            child.start()
            child.join(max(0, deadline - monotonic()))
            if child.is_alive() or monotonic() >= deadline or child.exitcode == _SYNTHETIC_TIMEOUT_EXIT:
                raise SyntheticWorkerError("Synthetic worker deadline exceeded.")
            if child.exitcode != 0:
                raise SyntheticWorkerError("Synthetic worker was interrupted.")
            size = length.value
            if not 0 < size <= MAX_RECEIPT_BYTES:
                raise SyntheticWorkerError("Synthetic worker output was incomplete or oversized.")
            return bytes(buffer[:size])
        finally:
            if _reap(child):
                self._child = None
            else:
                raise SyntheticWorkerError("Synthetic worker cleanup is unconfirmed.")

    def close(self) -> None:
        if not self._lock.acquire(timeout=_CLEANUP_SECONDS):
            raise SyntheticWorkerError("Synthetic worker cleanup is unconfirmed.")
        try:
            self._closed = True
            if self._child is not None:
                if not _reap(self._child):
                    raise SyntheticWorkerError("Synthetic worker cleanup is unconfirmed.")
                self._child = None
        finally:
            self._lock.release()

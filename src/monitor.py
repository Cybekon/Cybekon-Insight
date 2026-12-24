import os
import stat
import time
from collections.abc import Callable, Generator, Iterator
from contextlib import ExitStack
from dataclasses import dataclass, replace
from hashlib import sha256
from pathlib import Path
from typing import BinaryIO
from uuid import uuid4

from .checkpoints import Checkpoint, Progress
from .log_files import file_identity, open_log


MAX_RECORD_BYTES = 64 * 1024
_READ_BYTES = 16 * 1024
_ANCHOR_BYTES = 256


@dataclass(frozen=True)
class LogRecord:
    text: str | None
    progress: Progress


def _anchors(stream: BinaryIO, offset: int) -> tuple[bytes, bytes]:
    size = min(offset, _ANCHOR_BYTES)
    stream.seek(0)
    head = stream.read(size)
    if offset <= _ANCHOR_BYTES:
        return head, head
    stream.seek(offset - size)
    return head, stream.read(size)


def _digest(head: bytes, tail: bytes) -> str:
    return sha256(head + tail).hexdigest()


class _Reader:
    def __init__(self, stream: BinaryIO, checkpoint: Checkpoint, head: bytes, tail: bytes):
        self.stream = stream
        self.checkpoint = checkpoint
        self.position = checkpoint.offset
        self.head = head
        self.tail = tail
        self.pending = bytearray()
        self.oversized = False

    @property
    def incomplete(self) -> bool:
        return self.position != self.checkpoint.offset or bool(self.checkpoint.skip_fragment)

    def continuous(self) -> bool:
        return (
            os.fstat(self.stream.fileno()).st_size >= self.position
            and _anchors(self.stream, self.position) == (self.head, self.tail)
        )

    def read_chunk(self) -> bytes:
        self.stream.seek(self.position)
        return self.stream.read(_READ_BYTES)

    def _record_text(self) -> str | None:
        if self.checkpoint.skip_fragment:
            print("[MONITOR] Skipped the continuation of a pre-existing partial record.")
            return None
        if self.oversized:
            print(f"[MONITOR] Skipped a record exceeding {MAX_RECORD_BYTES} bytes.")
            return None
        payload = self.pending[:-1].removesuffix(b"\r")
        try:
            return payload.decode("utf-8")
        except UnicodeDecodeError:
            print("[MONITOR] Replaced invalid UTF-8 in a complete log record.")
            return payload.decode("utf-8", errors="replace")

    def records(self, chunk: bytes, stopping: Callable[[], bool]) -> Iterator[LogRecord]:
        start = 0
        while start < len(chunk) and not stopping():
            newline = chunk.find(b"\n", start)
            end = len(chunk) if newline < 0 else newline + 1
            part = chunk[start:end]
            self.position += len(part)
            self.head = (self.head + part[:_ANCHOR_BYTES])[:_ANCHOR_BYTES]
            self.tail = (self.tail + part[-_ANCHOR_BYTES:])[-_ANCHOR_BYTES:]
            if not self.checkpoint.skip_fragment and not self.oversized:
                if len(self.pending) + len(part) <= MAX_RECORD_BYTES:
                    self.pending.extend(part)
                else:
                    self.pending.clear()
                    self.oversized = True

            if newline >= 0:
                next_checkpoint = replace(
                    self.checkpoint,
                    offset=self.position,
                    anchor=_digest(self.head, self.tail),
                    skip_fragment=False,
                )
                yield LogRecord(self._record_text(), Progress(self.checkpoint, next_checkpoint))
                self.checkpoint = next_checkpoint
                self.pending.clear()
                self.oversized = False
            start = end


def _try_open(path: Path) -> BinaryIO | None:
    try:
        return open_log(path)
    except FileNotFoundError:
        return None


def _resume(stream: BinaryIO, saved: Checkpoint) -> _Reader | None:
    info = os.fstat(stream.fileno())
    if file_identity(info) != saved.identity or info.st_size < saved.offset:
        return None
    head, tail = _anchors(stream, saved.offset)
    if len(head) != min(saved.offset, _ANCHOR_BYTES) or len(tail) != len(head):
        return None
    if _digest(head, tail) != saved.anchor:
        return None
    if bool(tail and not tail.endswith(b"\n")) != saved.skip_fragment:
        return None
    return _Reader(stream, saved, head, tail)


def checkpoint_matches(path: Path, checkpoint: Checkpoint) -> bool:
    """Verify that the current input can resume directly at a committed checkpoint."""
    if checkpoint.source != str(path):
        return False
    with open_log(path) as stream:
        return (_resume(stream, checkpoint) is not None
                and file_identity(path.stat()) == checkpoint.identity)


def _rotated_reader(
    path: Path, saved: Checkpoint, stopping: Callable[[], bool]
) -> _Reader | None:
    try:
        siblings = os.scandir(path.parent)
    except FileNotFoundError:
        return None
    except PermissionError:
        print("[MONITOR] Cannot search this directory for the previous log generation.")
        return None

    prefix = os.path.normcase(path.name + ".")
    with siblings:
        for entry in siblings:
            if stopping():
                return None
            if not os.path.normcase(entry.name).startswith(prefix):
                continue
            sibling = Path(entry.path)
            try:
                info = sibling.lstat()
            except FileNotFoundError:
                continue
            if not stat.S_ISREG(info.st_mode) or not info.st_ino:
                continue
            if file_identity(info) != saved.identity:
                continue
            with ExitStack() as candidate:
                stream = _try_open(sibling)
                if stream is None:
                    continue
                candidate.enter_context(stream)
                reader = _resume(stream, saved)
                if reader is not None:
                    print(
                        "[MONITOR] Recovering the previous generation "
                        f"at byte {saved.offset}.",
                        flush=True,
                    )
                    candidate.pop_all()  # The tailer now owns this descriptor.
                    return reader
    return None


def _new_reader(
    stream: BinaryIO,
    source: str,
    previous: Checkpoint | None,
    advance: Callable[[Progress], None],
    *,
    start_at_end: bool = False,
) -> _Reader:
    info = os.fstat(stream.fileno())
    offset = info.st_size if start_at_end else 0
    head, tail = _anchors(stream, offset)
    if len(tail) != min(offset, _ANCHOR_BYTES) or len(head) != len(tail):
        # A concurrent truncation invalidated EOF before it could be saved.
        offset, head, tail = 0, b"", b""
    checkpoint = Checkpoint(
        source, file_identity(info), uuid4().hex, offset, _digest(head, tail),
        skip_fragment=bool(tail and not tail.endswith(b"\n")),
    )
    advance(Progress(previous, checkpoint))
    return _Reader(stream, checkpoint, head, tail)


def _announce_ready(reader: _Reader) -> None:
    print(f"[MONITOR] Monitoring ready at byte {reader.checkpoint.offset}.", flush=True)


def _initial_reader(
    path: Path,
    source: str,
    saved: Checkpoint | None,
    advance: Callable[[Progress], None],
    pause: Callable[[float], None],
    stopping: Callable[[], bool],
) -> tuple[_Reader, bool] | None:
    same_source = saved if saved is not None and saved.source == source else None
    waiting = False
    while not stopping():
        with ExitStack() as candidate:
            stream = _try_open(path)
            if stream is not None:
                candidate.enter_context(stream)
                if stopping():
                    break
                if same_source is not None:
                    reader = _resume(stream, same_source)
                    if reader is not None:
                        print(f"[MONITOR] Resumed at byte {same_source.offset}.")
                        _announce_ready(reader)
                        candidate.pop_all()
                        return reader, True

            if same_source is not None and (stream is not None or not waiting):
                rotated = _rotated_reader(path, same_source, stopping)
                if rotated is not None:
                    return rotated, False

            if stopping():
                break
            if stream is not None:
                if same_source is not None:
                    print("[MONITOR] Previous checkpoint is stale or its file is unavailable.")
                reader = _new_reader(
                    stream, source, saved, advance, start_at_end=same_source is None
                )
                if not stopping():
                    _announce_ready(reader)
                candidate.pop_all()
                return reader, True

        if not waiting:
            print("[MONITOR] Waiting for the configured log file.", flush=True)
            waiting = True
        pause(1)
    return None


def _path_identity(path: Path) -> str | None:
    try:
        return file_identity(path.stat())
    except FileNotFoundError:
        return None


def tail_file(
    filename: str,
    saved: Checkpoint | None,
    advance: Callable[[Progress], None],
    *,
    on_idle: Callable[[], None] | None = None,
    idle_wait: Callable[[float], None] | None = None,
    stop_requested: Callable[[], bool] | None = None,
) -> Generator[LogRecord, None, None]:
    """Follow one regular file. Callers commit each yielded progression before resuming."""
    path = Path(os.path.abspath(filename))
    source = os.path.normcase(str(path))

    def stopping() -> bool:
        return stop_requested is not None and stop_requested()

    def pause(seconds: float) -> None:
        if not stopping() and on_idle is not None:
            on_idle()
        if not stopping():
            (idle_wait or time.sleep)(seconds)

    initial = _initial_reader(path, source, saved, advance, pause, stopping)
    if initial is None:
        return
    reader, active = initial
    waiting = False
    try:
        while not stopping():
            if not reader.continuous():
                print("[MONITOR] Log truncation or rewrite detected. Restarting from byte zero.")
                if reader.incomplete:
                    print("[MONITOR] Discarded an incomplete record after truncation or rewrite.")
                reader = _new_reader(reader.stream, source, reader.checkpoint, advance)
                if active:
                    _announce_ready(reader)

            chunk = reader.read_chunk()
            if chunk:
                if not reader.incomplete or reader.continuous():
                    yield from reader.records(chunk, stopping)
                continue

            identity = _path_identity(path)
            if identity is None:
                active = False
                if not waiting:
                    print(
                        "[MONITOR] Waiting for the configured log; keeping the previous file open.",
                        flush=True,
                    )
                    waiting = True
                pause(1)
                continue

            if identity != reader.checkpoint.identity:
                with ExitStack() as candidate:
                    stream = _try_open(path)
                    if stream is not None:
                        candidate.enter_context(stream)
                        if file_identity(os.fstat(stream.fileno())) != reader.checkpoint.identity:
                            # The old writer may have completed a last append during reopen.
                            if not reader.continuous():
                                continue
                            chunk = reader.read_chunk()
                            if chunk:
                                if not reader.incomplete or reader.continuous():
                                    yield from reader.records(chunk, stopping)
                                continue
                            if reader.incomplete:
                                print("[MONITOR] Discarded an incomplete record at rotation.")
                            next_reader = _new_reader(stream, source, reader.checkpoint, advance)
                            reader.stream.close()
                            reader = next_reader
                            candidate.pop_all()
                            print("[MONITOR] Following replacement log from byte zero.")
                            _announce_ready(reader)
                            active = True
                            waiting = False
                            continue
            elif not active:
                if waiting:
                    print("[MONITOR] Configured log path reappeared.")
                _announce_ready(reader)
                active = True
                waiting = False

            pause(0.1)
    finally:
        reader.stream.close()

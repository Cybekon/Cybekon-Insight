"""Bounded Lane B publication and Linux reader authority."""

import os
import sqlite3
import stat
import struct
import time
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from pathlib import Path

from .database import STATE_FILENAME
from .management_handoff_broker import FIRST_GENERATION, RANGE_SIZE, STOP_GENERATION
from .management_ipc import MAX_ROW_ID, StateUnavailable
from .management_state import ManagementState, _FEEDS
from .publication_guard import MARKER, writer


_NAME = "publication.sqlite"
_AUTHORITY = ".generation"
_AGE_NS = 1_000_000_000
_INTERVAL_NS = 250_000_000
_CAPTURE_NS = 75_000_000
_PAGE_SIZE = 4096
_MAX_PAGES = 64 * 1024 * 1024 // _PAGE_SIZE
_INITIAL_LIMIT = 1024
_APPEND_LIMIT = 256
_CHANGE_LIMIT = 1024
_LOCK = struct.Struct("@hhqqi4x")
_LAYOUT = {
    "observations": ("alerts", """
        id INTEGER PRIMARY KEY, timestamp TEXT, rule_name TEXT,
        rule_family TEXT, ip_address TEXT, log_source TEXT
    """, 6),
    "decisions": ("response_decisions", """
        observation_id INTEGER PRIMARY KEY, decided_at TEXT, rule_family TEXT,
        source_address TEXT, mode TEXT, decision TEXT, reason TEXT, outcome TEXT,
        observation_count INTEGER, threshold INTEGER, window_seconds INTEGER
    """, 11),
    "notifications": ("notification_intents", """
        id INTEGER PRIMARY KEY, observation_id INTEGER, rule_family TEXT, created_at TEXT,
        updated_at TEXT, next_attempt_at TEXT, state TEXT, attempts INTEGER, failure_category TEXT
    """, 9),
}


def _tick() -> int:
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


def _lock_file(fd: int, generation: int, *, grant: bool) -> None:
    import fcntl

    # Linux LP64 struct flock. OFD locks survive unrelated descriptor closes
    # and are released when the publisher's final descriptor is closed.
    if struct.calcsize("@l") != 8 or not hasattr(fcntl, "F_OFD_SETLK"):
        raise StateUnavailable("Publication requires Linux 64-bit OFD locks.")
    lock = _LOCK.pack(fcntl.F_WRLCK if grant else fcntl.F_UNLCK, os.SEEK_SET, generation, 1, 0)
    fcntl.fcntl(fd, fcntl.F_OFD_SETLK, lock)


def _read_generation(fd: int) -> int:
    import fcntl

    if struct.calcsize("@l") != 8 or not hasattr(fcntl, "F_OFD_GETLK"):
        raise StateUnavailable("Publication requires Linux 64-bit OFD locks.")
    probe = _LOCK.pack(fcntl.F_RDLCK, os.SEEK_SET, 1, 0, 0)
    held, _, generation, count, pid = _LOCK.unpack(fcntl.fcntl(fd, fcntl.F_OFD_GETLK, probe))
    if held != fcntl.F_WRLCK or generation < 1 or count != 1 or pid != -1:
        raise StateUnavailable("Publisher is unavailable.")
    return generation


def _directory(path: Path, uid: int, gid: int) -> None:
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("Invalid publication path.")
    for parent in path.parents:
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, uid) or info.st_mode & 0o022:
            raise ValueError("Unsafe publication ancestor.")
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or (info.st_uid, info.st_gid) != (uid, gid)
            or stat.S_IMODE(info.st_mode) != 0o2750):
        raise ValueError("Unsafe publication directory.")


@contextmanager
def _exclusive_owner(path: Path, *, create: bool = False) -> Iterator[None]:
    import fcntl

    flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
    if create:
        flags |= os.O_CREAT
    with os.fdopen(os.open(path, flags, 0o600), "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
            raise ValueError("Unsafe publication ownership file.")
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


class PublicationWriter:
    """Own one live grant. A restored or previously opted-in source starts fenced."""

    def __init__(self, source_dir: Path, directory: Path, group: int, *, allow_initial: bool = True):
        self.source = source_dir / STATE_FILENAME
        self.directory = directory
        self.group = group
        self._allow_initial = allow_initial
        self._authority: int | None = None
        self.generation: int | None = None
        self._serial = 0
        self._serial_stop = FIRST_GENERATION
        self._created = 0
        self._origin: os.stat_result | None = None
        self._next = 0
        self._eligible = False
        self._high = dict.fromkeys(_LAYOUT, 0)
        self._pending: dict[str, set[int]] = {}
        self._transaction: dict[str, set[int]] | None = None

    @property
    def tracking_changes(self) -> bool:
        return self._transaction is not None

    @contextmanager
    def supervise(self) -> Iterator[None]:
        _directory(self.directory, os.geteuid(), self.group)
        if (self.directory == self.source.parent or self.directory in self.source.parents
                or self.source.parent in self.directory.parents):
            raise ValueError("State and publication directories must be separate.")
        with _exclusive_owner(self.directory / ".owner", create=True), self._supervise_source():
            yield

    @contextmanager
    def _supervise_source(self) -> Iterator[None]:
        self._eligible = False
        raw = self.source.parent
        if not raw.is_absolute() or ".." in raw.parts:
            raise ValueError("Invalid source directory.")
        raw.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = raw.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("Lane B requires a private source directory.")
        marker = raw / MARKER
        # Keep the writer guard after shutdown. Restored state requires a separately reviewed handoff.
        if self.source.exists() and not marker.exists():
            raise ValueError("Initial Lane B publication requires fresh state.")
        try:
            fd = os.open(marker, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, "wb") as stream:
                os.fsync(stream.fileno())
            self._sync_directory(raw)
            self._eligible = self._allow_initial and not self.source.exists()
        with _exclusive_owner(marker):
            token = writer.set(self)
            try:
                yield
            finally:
                self.fence()
                if self._authority is not None:
                    os.close(self._authority)
                    self._authority = None
                writer.reset(token)

    @staticmethod
    def _sync_directory(path: Path) -> None:
        fd = os.open(path, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def fence(self) -> None:
        if self.generation is not None:
            generation, self.generation = self.generation, None
            try:
                _lock_file(self._authority, generation, grant=False)
            except OSError:
                self._eligible = False
                fd, self._authority = self._authority, None
                os.close(fd)

    def stop_publication(self) -> None:
        self._eligible = False
        self._transaction = None
        self.fence()

    def before_write(self, affects_publication: bool, kind: str | None) -> None:
        self._transaction = None
        if affects_publication:
            self.fence()
            if kind == "maintenance" and self._eligible:
                self._transaction = {}
            elif kind != "append" and not (kind == "schema" and self._origin is None):
                self.stop_publication()
        if self._origin is not None:
            try:
                if os.path.samestat(self.source.lstat(), self._origin):
                    return
            except OSError:
                pass
            self.stop_publication()
            raise sqlite3.OperationalError("Lane B source identity changed.")

    def track_keys(self, feed: str, rows: Iterator[tuple]) -> None:
        keys = self._transaction.setdefault(feed, set())
        for (key,) in rows:
            if type(key) is not int or len(keys) >= _CHANGE_LIMIT:
                self.stop_publication()
                return
            keys.add(key)

    def after_write(self, affects_publication: bool, kind: str | None) -> None:
        changes, self._transaction = self._transaction, None
        if not self._eligible or not affects_publication or kind == "schema":
            return
        if changes:
            for name, keys in changes.items():
                self._pending.setdefault(name, set()).update(keys)
            if sum(map(len, self._pending.values())) > _CHANGE_LIMIT:
                self.stop_publication()
                return
        self._regrant()

    def expires_at(self, generation: int, deadline: int) -> int | None:
        now = _tick()
        if generation == self.generation and now < deadline and 0 <= now - self._created < _AGE_NS:
            return self._created + _AGE_NS
        return None

    def _regrant(self) -> None:
        if (not self._eligible or self._authority is None or self._pending
                or not 0 <= _tick() - self._created < _AGE_NS):
            return
        if self._serial + 1 >= self._serial_stop:
            self.stop_publication()
            return
        self._serial += 1
        try:
            _lock_file(self._authority, self._serial, grant=True)
            self.generation = self._serial
        except OSError:
            self.stop_publication()

    def adopt_handoff(self, staged_writer, origin, high, created, start, stop) -> None:
        if (writer.get() is not self or self._authority is not None or self._eligible
                or staged_writer._authority is None
                or not FIRST_GENERATION <= start < stop <= STOP_GENERATION
                or (start - FIRST_GENERATION) % RANGE_SIZE or stop - start != RANGE_SIZE):
            raise StateUnavailable("Invalid publication handoff.")
        self._authority, staged_writer._authority = staged_writer._authority, None
        self._serial, self._serial_stop = start - 1, stop
        self._origin, self._high, self._created = origin, high, created
        self._next = created + _INTERVAL_NS
        self._eligible = True
        self._regrant()
        if self.generation is None:
            self.stop_publication()
            raise StateUnavailable("Publication handoff could not grant authority.")

    def _prepare_image(self, image: Path) -> None:
        self._authority = os.open(self.directory / _AUTHORITY, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o640)
        if os.fstat(self._authority).st_gid != self.group:
            raise PermissionError("Invalid publication authority group.")
        os.fchmod(self._authority, 0o640)
        fd = os.open(image, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o640)
        try:
            if os.fstat(fd).st_gid != self.group:
                raise PermissionError("Invalid publication image group.")
            os.fchmod(fd, 0o640)
        finally:
            os.close(fd)
        with closing(sqlite3.connect(image, timeout=0)) as output:
            output.execute(f"PRAGMA page_size = {_PAGE_SIZE}")
            with output:
                for table, columns, _ in _LAYOUT.values():
                    output.execute(f"CREATE TABLE {table} ({columns})")
                output.execute("CREATE TABLE authority (created INTEGER NOT NULL)")
                output.execute("INSERT INTO authority VALUES(0)")
        self._sync_directory(self.directory)

    def _capture(self, source: sqlite3.Connection, output: sqlite3.Connection, limit: int,
                 check: Callable[[], None]) -> dict[str, int]:
        updated = dict(self._high)
        count = 0
        for name, (query, project) in _FEEDS.items():
            table, _, width = _LAYOUT[name]
            key_column = "observation_id" if name == "decisions" else "id"
            insert = f"INSERT OR REPLACE INTO {table} VALUES ({', '.join('?' for _ in range(width))})"
            select = query.replace("BETWEEN 1 AND ?", "BETWEEN ? AND ?")
            keys = sorted(self._pending.get(name, ()))
            for start in range(0, len(keys), _APPEND_LIMIT):
                check()
                chunk = keys[start:start + _APPEND_LIMIT]
                placeholders = ", ".join("?" for _ in chunk)
                by_key = query.replace("BETWEEN 1 AND ?", f"IN ({placeholders})")
                rows = source.execute(by_key, (*chunk, len(chunk))).fetchall()
                found = {row[0] for row in rows}
                output.executemany(f"DELETE FROM {table} WHERE {key_column} = ?",
                                   ((key,) for key in chunk if key not in found))
                output.executemany(insert, (tuple(project(row).values()) for row in rows))
            if self._high[name] == MAX_ROW_ID:
                continue
            rows = source.execute(select, (self._high[name] + 1, MAX_ROW_ID, limit - count + 1)).fetchall()
            count += len(rows)
            if count > limit:
                self.stop_publication()
                raise StateUnavailable("Publication delta exceeds its capacity.")
            if rows:
                updated[name] = rows[0][0]
                output.executemany(insert, (tuple(project(row).values()) for row in rows))
            check()
        return updated

    def publish_if_due(self) -> None:
        if not self._eligible or _tick() < self._next:
            return
        start = _tick()
        self._next = start + _INTERVAL_NS
        image = self.directory / _NAME
        initial = self._authority is None
        self.fence()

        def check() -> None:
            if _tick() >= start + _CAPTURE_NS:
                raise StateUnavailable("Publication capture exceeded its budget.")

        try:
            identity = self.source.lstat()
            if self._origin is None:
                self._origin = identity
            if not os.path.samestat(identity, self._origin):
                self.stop_publication()
                return
            if initial:
                self._prepare_image(image)
            with closing(sqlite3.connect(image.as_uri() + "?mode=rw", uri=True, timeout=0)) as output:
                output.execute(f"PRAGMA max_page_count = {_MAX_PAGES}")
                output.set_progress_handler(lambda: _tick() >= start + _CAPTURE_NS, 1000)
                with output:
                    output.execute("BEGIN IMMEDIATE")
                    with ManagementState(self.source.parent)._read() as source:
                        if initial and source.execute("SELECT 1 FROM sqlite_schema WHERE type = 'trigger'").fetchone():
                            raise StateUnavailable("Publication requires a source without triggers.")
                        updated = self._capture(source, output, _INITIAL_LIMIT if initial else _APPEND_LIMIT, check)
                    output.execute("UPDATE authority SET created = ?", (start,))
                    check()
            if not os.path.samestat(self.source.lstat(), identity):
                self.stop_publication()
                return
            self._high, self._created = updated, start
            self._pending.clear()
        except sqlite3.OperationalError as error:
            if initial or getattr(error, "sqlite_errorcode", None) not in (
                sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED, sqlite3.SQLITE_INTERRUPT,
            ):
                self.stop_publication()
        except (OSError, sqlite3.Error, StateUnavailable):
            self.stop_publication()
        self._regrant()


class PublishedState(ManagementState):
    """Management queries over a sanitized generation with a live writer lock."""

    def __init__(self, directory: Path, publisher_uid: int, reader_gid: int):
        super().__init__(directory)
        _directory(directory, publisher_uid, reader_gid)
        self.publisher_uid = publisher_uid
        self.reader_gid = reader_gid
        self.path = directory / _NAME

    @contextmanager
    def _read(self) -> Iterator[sqlite3.Connection]:
        with closing(sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True, timeout=0)) as db:
            db.execute("PRAGMA trusted_schema = OFF")
            db.execute("PRAGMA query_only = ON")
            deadline = _tick() + 100_000_000
            db.set_progress_handler(lambda: _tick() >= deadline, 1000)
            yield db

    @contextmanager
    def authorize(self) -> Iterator[Callable[[], int]]:
        authority = self.directory / _AUTHORITY
        with os.fdopen(os.open(authority, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            info = os.fstat(stream.fileno())
            image = self.path.lstat()
            if any(not stat.S_ISREG(item.st_mode) or (item.st_uid, item.st_gid) != (self.publisher_uid, self.reader_gid)
                   or stat.S_IMODE(item.st_mode) != 0o640 or item.st_nlink != 1 for item in (info, image)):
                raise StateUnavailable("Unsafe publication file.")
            if not 0 < image.st_size <= _PAGE_SIZE * _MAX_PAGES:
                raise StateUnavailable("Unsafe publication size.")
            generation = _read_generation(stream.fileno())

            def live() -> None:
                if (not os.path.samestat(authority.lstat(), info) or not os.path.samestat(self.path.lstat(), image)
                        or _read_generation(stream.fileno()) != generation):
                    raise StateUnavailable("Publication changed.")

            live()
            with self._read() as db:
                rows = db.execute("SELECT created FROM authority LIMIT 2").fetchall()
            if len(rows) != 1 or type(rows[0][0]) is not int:
                raise StateUnavailable("Invalid publication authority.")
            created = rows[0][0]

            def check() -> int:
                live()
                if not 0 <= _tick() - created < _AGE_NS:
                    raise StateUnavailable("Publication expired.")
                return generation

            check()
            yield check

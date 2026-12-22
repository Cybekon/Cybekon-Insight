import os
import sqlite3
import stat
from collections.abc import Callable
from contextlib import closing
from datetime import datetime, timezone
from enum import IntEnum
from pathlib import Path
from time import sleep
from typing import TypeVar

from .publication_guard import before_write, uncertain_write


BUSY_TIMEOUT_SECONDS = 0.2
RETRY_DELAYS = (0.05, 0.1)
_T = TypeVar("_T")


class _Result(IntEnum):
    PERM = 3
    BUSY = 5
    LOCKED = 6
    READONLY = 8
    IOERR = 10
    CORRUPT = 11
    FULL = 13
    CANTOPEN = 14
    NOTADB = 26


_LOCK_ERRORS = (_Result.BUSY, _Result.LOCKED)


class StorageBusyError(sqlite3.OperationalError):
    """SQLite could not obtain a lock within the retry budget."""


class StorageSchemaError(sqlite3.DatabaseError):
    """The state schema is unknown or incompatible."""


class StorageCommitError(sqlite3.OperationalError):
    """The caller must recover using the persisted database state."""


def utc_text(instant: datetime) -> str:
    if instant.utcoffset() is None:
        raise ValueError("Expected a timezone-aware timestamp")
    return instant.astimezone(timezone.utc).isoformat(sep=" ", timespec="microseconds")


def _primary_code(error: sqlite3.Error) -> int | None:
    code = getattr(error, "sqlite_errorcode", None)
    if code is not None:
        return code & 0xFF

    # Python 3.10 does not expose SQLite's result code on exceptions.
    message = str(error).casefold()
    if message == "database is locked":
        return _Result.BUSY
    if message.startswith(("database table is locked", "database schema is locked")):
        return _Result.LOCKED
    return {
        "attempt to write a readonly database": _Result.READONLY,
        "unable to open database file": _Result.CANTOPEN,
        "database or disk is full": _Result.FULL,
        "disk i/o error": _Result.IOERR,
        "database disk image is malformed": _Result.CORRUPT,
        "file is not a database": _Result.NOTADB,
    }.get(message)


def storage_diagnostic(error: sqlite3.Error) -> str:
    if isinstance(error, (StorageBusyError, StorageSchemaError, StorageCommitError)):
        return str(error)
    code = _primary_code(error)
    if code in _LOCK_ERRORS:
        return "SQLite is locked. Check for another writer or long-running reader."
    if code in (_Result.READONLY, _Result.CANTOPEN, _Result.PERM):
        return "SQLite cannot open writable state. Check database and directory permissions."
    if code == _Result.FULL:
        return "SQLite storage is full. Restore free space before restarting."
    if code == _Result.IOERR:
        return "SQLite reported a storage I/O failure. Check the filesystem before restarting."
    if code in (_Result.CORRUPT, _Result.NOTADB):
        return "SQLite state is unreadable or damaged. Preserve it for inspection and recovery."
    return "SQLite operation failed. Check the database and local storage."


def _is_reparse_point(info: os.stat_result) -> bool:
    return bool(getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def _is_reserved(filename: str) -> bool:
    if os.name != "nt":
        return False
    if hasattr(os.path, "isreserved"):
        return os.path.isreserved(filename)
    return Path(filename).is_reserved()


def _file_info(path: Path) -> os.stat_result | None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode) or _is_reparse_point(info) or info.st_nlink != 1:
        raise StorageSchemaError("SQLite state files must be regular files without links.")
    return info


def prepare_state(folder: str | os.PathLike[str], filename: str, *, create: bool = True) -> Path:
    """Create private state where supported and validate its local paths."""
    if (
        not filename
        or any(char in filename for char in "/\\:\0")
        or filename.endswith((" ", "."))
        or _is_reserved(filename)
    ):
        raise StorageSchemaError("The SQLite database name must be a regular filename.")
    directory = Path(os.path.abspath(folder))
    if create:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or _is_reparse_point(info):
        raise StorageSchemaError("SQLite state requires a real, trusted directory.")
    # Resuming a checkpoint can reach readiness before SQLite creates a journal.
    if create and os.name == "posix" and not os.access(
        directory, os.W_OK | os.X_OK, effective_ids=os.access in os.supports_effective_ids,
    ):
        raise PermissionError("SQLite state directory must be writable and searchable.")
    directory_mode = info.st_mode
    path = directory / filename
    sidecars = [
        _file_info(path.with_name(path.name + suffix)) for suffix in ("-journal", "-wal", "-shm")
    ]
    main = _file_info(path)
    if main is not None and main.st_size == 0:
        raise StorageSchemaError("SQLite database is empty. Preserve it for inspection and recovery.")
    if main is None:
        if not create:
            raise FileNotFoundError("An existing local state database is required.")
        if any(sidecars):
            raise StorageSchemaError("SQLite sidecars exist without their database. Preserve the state for recovery.")
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(fd)
        main = _file_info(path)
        if main is None:
            raise FileNotFoundError("SQLite database disappeared during initialization.")

    accessible = directory_mode & 0o077 or any(
        info is not None and info.st_mode & 0o077 for info in (main, *sidecars)
    )
    if create and os.name == "posix" and accessible:
        print("[STORAGE] Review existing state permissions. Use a directory private to the monitoring account.")
    return path


def run_sqlite(
    uri: str,
    label: str,
    operation: Callable[[sqlite3.Connection], _T],
    *,
    write: bool = False,
    affects_publication: bool = True,
    publication_kind: str | None = None,
) -> _T:
    """Retry lock errors only while the transaction outcome is known."""
    for delay in (*RETRY_DELAYS, None):
        can_retry = True
        try:
            with closing(sqlite3.connect(uri, uri=True, timeout=BUSY_TIMEOUT_SECONDS)) as connection:
                if write:
                    connection.execute("BEGIN IMMEDIATE")
                committing = False
                publication = None
                try:
                    if write:
                        publication = before_write(
                            uri, affects_publication=affects_publication, publication_kind=publication_kind,
                        )
                    result = operation(connection)
                    if write:
                        committing = True
                        connection.commit()
                except BaseException as error:
                    if write and connection.in_transaction:
                        can_retry = False
                        try:
                            connection.rollback()
                        except BaseException:
                            uncertain_write()
                            raise
                        if committing:
                            uncertain_write()
                        can_retry = True
                    elif committing:
                        can_retry = False
                        uncertain_write()
                        if isinstance(error, sqlite3.Error):
                            raise StorageCommitError(
                                "SQLite could not confirm the commit outcome. "
                                + storage_diagnostic(error)
                            ) from error
                    raise
                can_retry = False
                if publication is not None:
                    publication.after_write(affects_publication, publication_kind)
                return result
        except sqlite3.Error as error:
            if not can_retry or _primary_code(error) not in _LOCK_ERRORS:
                raise
            if delay is None:
                raise StorageBusyError(
                    f"SQLite remained locked after {len(RETRY_DELAYS) + 1} attempts during {label}."
                ) from error
            sleep(delay)
    raise AssertionError("SQLite retry budget requires a final attempt.")

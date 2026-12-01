import errno
import os
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path


class DeliveryBusyError(RuntimeError):
    """A delivery owner or worker still holds its operating-system lock."""


class DeliveryLockError(RuntimeError):
    """The local lock could not be opened safely."""


def _plain_file(info: os.stat_result) -> bool:
    return (
        stat.S_ISREG(info.st_mode) and info.st_nlink == 1
        and not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def _lock_file(fd: int) -> None:
    try:
        if os.name == "nt":
            import msvcrt

            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as error:
        if error.errno in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
            raise DeliveryBusyError("Notification delivery is active.") from None
        raise DeliveryLockError("Notification ownership could not be verified.") from None


@contextmanager
def delivery_lock(path: Path) -> Iterator[None]:
    """Use a stable local file. Closing the descriptor releases the lock."""
    fd = None
    try:
        try:
            try:
                before = path.lstat()
            except FileNotFoundError:
                before = None
            if before is not None and not _plain_file(before):
                raise DeliveryLockError("Notification lock files must be regular files without links.")
            flags = os.O_RDWR | os.O_CREAT
            flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
            fd = os.open(path, flags, 0o600)
            opened = os.fstat(fd)
            current = path.lstat()
            if not _plain_file(opened) or not _plain_file(current) or not os.path.samestat(opened, current):
                raise DeliveryLockError("Notification lock files must be stable regular files.")
        except OSError:
            raise DeliveryLockError("Notification lock files are unavailable.") from None
        _lock_file(fd)
        try:
            if not os.path.samestat(opened, path.lstat()):
                raise DeliveryLockError("Notification lock files must be stable regular files.")
        except OSError:
            raise DeliveryLockError("Notification lock files are unavailable.") from None
        yield
    finally:
        if fd is not None:
            os.close(fd)

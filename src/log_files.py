import os
import stat
from pathlib import Path
from typing import BinaryIO


class LogSourceError(OSError):
    """The configured log cannot be followed with reliable file identity."""


def file_identity(info: os.stat_result) -> str:
    """Use the filesystem's file ID with creation time where exposed."""
    if not stat.S_ISREG(info.st_mode):
        raise LogSourceError("Configured log input must be a regular file.")
    if info.st_ino <= 0 or info.st_dev < 0:
        raise LogSourceError("Log filesystem does not expose a usable file identity.")
    birth = getattr(info, "st_birthtime_ns", None)
    if birth is None:
        # Windows Python versions before 3.12 expose creation time as ctime.
        birth = info.st_ctime_ns if os.name == "nt" else 0
    return f"{info.st_dev}:{info.st_ino}:{birth}"


def _windows_read_fd(path: Path) -> int:
    import ctypes
    import msvcrt
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    open_file = kernel.CreateFileW
    open_file.argtypes = (
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    )
    open_file.restype = wintypes.HANDLE
    close_handle = kernel.CloseHandle
    close_handle.argtypes = (wintypes.HANDLE,)
    close_handle.restype = wintypes.BOOL
    # GENERIC_READ, share read/write/delete, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL.
    handle = open_file(str(path), 0x80000000, 0x7, None, 3, 0x80, None)
    if handle == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except BaseException:
        close_handle(handle)
        raise


def open_log(path: Path) -> BinaryIO:
    """Open a regular file without blocking on a FIFO or preventing rotation."""
    file_identity(path.stat())
    if os.name == "nt":
        fd = _windows_read_fd(path)
    else:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        file_identity(os.fstat(fd))
        return os.fdopen(fd, "rb", buffering=0)
    except BaseException:
        os.close(fd)
        raise

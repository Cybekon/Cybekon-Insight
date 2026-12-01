import os
import stat
from pathlib import Path

from src.notifier import TelegramTransport


_CREDENTIAL_LIMIT = 256


def _linked(info: os.stat_result) -> bool:
    return bool(getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def _private_file(info: os.stat_result) -> bool:
    return (
        stat.S_ISREG(info.st_mode) and not _linked(info) and info.st_nlink == 1
        and (os.name != "posix" or not info.st_mode & 0o077)
    )


def _read_credential(path: Path) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    before = path.lstat()
    if not _private_file(before):
        raise ValueError("Telegram credential files must be private regular files.")
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not _private_file(opened) or not os.path.samestat(before, opened):
            raise ValueError("Telegram credential files must be stable private files.")
        data = stream.read(_CREDENTIAL_LIMIT + 1)
    if not 0 < len(data) <= _CREDENTIAL_LIMIT:
        raise ValueError("Telegram credential file size is invalid.")
    try:
        return data.decode("ascii").removesuffix("\n").removesuffix("\r")
    except UnicodeError:
        raise ValueError("Telegram credential file contents are invalid.") from None


def load_delivery_transport(
    provider: str = "disabled", credentials_directory: Path | None = None,
) -> TelegramTransport | None:
    """Validate future delivery-owner provisioning without starting delivery."""
    if provider == "disabled":
        return None
    if provider != "telegram":
        raise ValueError("Notification provider must be disabled or telegram.")
    if credentials_directory is None or not credentials_directory.is_absolute():
        raise ValueError("Telegram requires an absolute protected credentials directory.")
    try:
        info = credentials_directory.lstat()
        if (
            not stat.S_ISDIR(info.st_mode) or _linked(info)
            or (os.name == "posix" and info.st_mode & 0o022)
        ):
            raise ValueError("Telegram credentials require a real protected directory.")
        token = _read_credential(credentials_directory / "telegram_token")
        chat_id = _read_credential(credentials_directory / "telegram_chat_id")
    except OSError:
        raise ValueError("Protected Telegram credential files are unavailable.") from None
    return TelegramTransport(token, chat_id)

import os
from http.client import HTTPSConnection
from pathlib import Path
from unittest.mock import Mock

import pytest

from src.notification_credentials import load_delivery_transport
from src.notifier import TelegramTransport


TOKEN = f"{123456}:" + "synthetic-token-segment" * 2
CHAT = str(-10**12 - 123)


def write_private(path: Path, contents: bytes) -> None:
    path.write_bytes(contents)
    if os.name == "posix":
        path.chmod(0o600)


@pytest.fixture(autouse=True)
def forbid_transport(monkeypatch):
    unavailable = Mock(side_effect=AssertionError("Credential validation must not call a provider."))
    monkeypatch.setattr(HTTPSConnection, "connect", unavailable)
    yield
    unavailable.assert_not_called()


@pytest.fixture
def credentials(tmp_path):
    write_private(tmp_path / "telegram_token", TOKEN.encode("ascii") + b"\n")
    write_private(tmp_path / "telegram_chat_id", CHAT.encode("ascii") + b"\r\n")
    return tmp_path


def test_provider_is_disabled_by_default_without_reading_credentials(monkeypatch, tmp_path):
    validate = Mock(side_effect=AssertionError("Disabled delivery must not inspect credential paths."))
    monkeypatch.setattr(Path, "lstat", validate)
    assert load_delivery_transport() is None
    assert load_delivery_transport("disabled", tmp_path) is None
    validate.assert_not_called()


def test_protected_credentials_are_validated_and_rotation_requires_new_transport(credentials, capsys):
    first = load_delivery_transport("telegram", credentials)
    assert isinstance(first, TelegramTransport)
    assert first._chat_id == int(CHAT)
    assert TOKEN in first._target
    replacement = f"{567890}:" + "different-synthetic-value" * 2
    write_private(credentials / "telegram_token", replacement.encode("ascii"))
    second = load_delivery_transport("telegram", credentials)
    assert replacement in second._target and TOKEN not in second._target
    assert TOKEN in first._target
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize(
    ("name", "value", "message"),
    [
        ("telegram_token", b"", "size"),
        ("telegram_token", b"x" * 257, "size"),
        ("telegram_token", b"synthetic-private-value\xff", "contents"),
        ("telegram_token", b"synthetic/private/token", "bot token configuration"),
        ("telegram_chat_id", b"synthetic-chat", "chat identifier configuration"),
    ],
)
def test_invalid_credential_contents_are_sanitized(credentials, name, value, message, capsys):
    write_private(credentials / name, value)
    with pytest.raises(ValueError, match=message) as error:
        load_delivery_transport("telegram", credentials)
    assert value.decode("ascii", errors="ignore") not in str(error.value) or value == b""
    assert str(credentials) not in str(error.value)
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("provider", ["smtp", "", "synthetic-private-name", "Telegram"])
def test_invalid_provider_is_rejected_without_echo(provider, credentials):
    with pytest.raises(ValueError, match=r"^Notification provider must be disabled or telegram\.$"):
        load_delivery_transport(provider, credentials)


def test_credential_directory_and_missing_files_are_rejected(credentials):
    with pytest.raises(ValueError, match="absolute protected credentials directory"):
        load_delivery_transport("telegram", Path("relative"))
    (credentials / "telegram_chat_id").unlink()
    with pytest.raises(ValueError, match=r"^Protected Telegram credential files are unavailable\.$"):
        load_delivery_transport("telegram", credentials)


def test_nonregular_credential_paths_are_refused(credentials):
    path = credentials / "telegram_token"
    path.unlink()
    path.mkdir()
    with pytest.raises(ValueError, match="private regular files"):
        load_delivery_transport("telegram", credentials)


def test_overly_accessible_files_are_refused_when_posix_permissions_apply(credentials):
    if os.name != "posix":
        # Windows access is governed by the selected directory's ACLs.
        assert isinstance(load_delivery_transport("telegram", credentials), TelegramTransport)
        return
    (credentials / "telegram_token").chmod(0o644)
    with pytest.raises(ValueError, match="private regular files"):
        load_delivery_transport("telegram", credentials)
    (credentials / "telegram_token").chmod(0o600)
    credentials.chmod(0o770)
    with pytest.raises(ValueError, match="real protected directory"):
        load_delivery_transport("telegram", credentials)

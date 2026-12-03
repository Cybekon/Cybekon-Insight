import os
import sqlite3
from contextlib import closing
from pathlib import Path
from threading import Event, Thread
from time import monotonic, sleep
from unittest.mock import Mock

import pytest

from src import delivery_service, notification_control, notification_credentials, notifier
from src.correlation import ingestion_window, utc_now
from src.database import SecurityDB
from src.detector import DetectionEngine
from src.monitor_cli import run_cli
from src.notification_store import NotificationStore


class InterruptedTransport:
    def __init__(self, marker: Path):
        self.marker = marker

    def __call__(self, payload):
        self.marker.touch()
        os._exit(1)


@pytest.mark.parametrize("provider, expected", [(None, 0), ("disabled", 0), ("telegram", 2), ("", 2)])
def test_delivery_cli_never_accesses_state_credentials_or_transport(tmp_path, monkeypatch, capsys, provider, expected):
    unavailable = Mock(side_effect=AssertionError("Disabled delivery tried to perform work"))
    monkeypatch.setattr(delivery_service, "open_notification_state", unavailable)
    monkeypatch.setattr(delivery_service, "run_supervised_delivery", unavailable)
    monkeypatch.setattr(notification_credentials, "load_delivery_transport", unavailable)
    monkeypatch.setattr(notifier.TelegramTransport, "__call__", unavailable)
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path / "credentials"))
    if provider is None:
        monkeypatch.delenv("NOTIFICATION_PROVIDER", raising=False)
    else:
        monkeypatch.setenv("NOTIFICATION_PROVIDER", provider)

    assert delivery_service.main(["--state-dir", str(tmp_path / "state")]) == expected
    expected_text = "delivery is disabled" if expected == 0 else "Live delivery is unavailable"
    assert expected_text in capsys.readouterr().out
    unavailable.assert_not_called()
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    "command, tail", [(run_cli, []), (delivery_service.main, []), (notification_control.main, ["status"])],
)
def test_installed_interfaces_reject_implicit_state_paths(command, tail):
    with pytest.raises(SystemExit) as exc:
        command(["--state-dir", "relative"] + tail)
    assert exc.value.code == 2


def test_installed_monitor_rejects_relative_log_before_state(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("LOG_FILE_PATH", "relative.log")
    assert run_cli(["--state-dir", str(tmp_path / "state")]) == 2
    assert "LOG_FILE_PATH must be an absolute path" in capsys.readouterr().out
    assert list(tmp_path.iterdir()) == []


def test_service_owner_preserves_uncertain_attempt_and_hold_on_restart(tmp_path, capsys, monkeypatch):
    db = SecurityDB(tmp_path / "state")
    now, window_start = ingestion_window()
    event = DetectionEngine().detect("Failed password for alice from 192.0.2.10 port 2200 ssh2")
    assert event is not None
    assert db.record_and_count(event, now, window_start, notification_threshold=1) == 1
    stop = Event()
    transport = InterruptedTransport(tmp_path / "first-worker")
    results = []
    owner = Thread(target=lambda: results.append(delivery_service._run_owner(db.db_folder, stop, transport)))
    owner.start()
    limit = monotonic() + 10
    try:
        while not db.notifications.health(utc_now()).provider_hold and monotonic() < limit:
            sleep(0.02)
        assert transport.marker.exists()
        assert db.notifications.health(utc_now()).provider_hold
    finally:
        stop.set()
        owner.join(timeout=18)
    assert not owner.is_alive()
    assert results == [0]
    stop.clear()
    restarted = Event()
    recover = NotificationStore._recover_interrupted

    def signal_recovery(store, timestamp):
        result = recover(store, timestamp)
        restarted.set()
        return result

    monkeypatch.setattr(NotificationStore, "_recover_interrupted", signal_recovery)
    second = InterruptedTransport(tmp_path / "second-worker")
    owner = Thread(target=lambda: results.append(delivery_service._run_owner(db.db_folder, stop, second)))
    owner.start()
    try:
        assert restarted.wait(5)
        args = ["--state-dir", str(db.db_folder)]
        assert notification_control.main(args + ["status"]) == 0
        assert notification_control.main(args + ["recover"]) == 1
        assert "Notification delivery is active." in capsys.readouterr().out
    finally:
        stop.set()
        owner.join(timeout=18)
    assert not owner.is_alive()
    assert results == [0, 0]
    assert not second.marker.exists()
    with closing(sqlite3.connect(db.db_path)) as connection:
        assert connection.execute("SELECT state, attempts FROM notification_intents").fetchall() == [
            ("uncertain", 1),
        ]

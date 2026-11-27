import runpy
import sqlite3
import subprocess
from contextlib import closing
from http.client import HTTPSConnection
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import dotenv
import pytest
import requests

from src import monitor


ENTRY_POINT = Path(__file__).resolve().parents[1] / "main.py"
DATABASE = Path("db/security_events.db")
FIRST_EVENT = "Failed password for alice from 192.0.2.10 port 2200 ssh2"
SECOND_EVENT = "Invalid user bob from 192.0.2.10 port 2201"


@pytest.fixture
def isolated_monitor(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    log_path = tmp_path / "synthetic.log"
    log_path.touch()
    monkeypatch.setenv("LOG_FILE_PATH", str(log_path))
    monkeypatch.setenv("THRESHOLD", "2")
    monkeypatch.delenv("RESPONSE_MODE", raising=False)
    monkeypatch.setenv("TELEGRAM_TOKEN", "synthetic-telegram-marker")
    monkeypatch.setenv("CHAT_ID", "synthetic-chat-marker")

    load_dotenv = Mock()
    spawn = Mock(side_effect=AssertionError("Subprocess execution is forbidden"))
    request = Mock(side_effect=AssertionError("HTTP requests are forbidden"))
    https_request = Mock(side_effect=AssertionError("HTTPS requests are forbidden"))
    monkeypatch.setattr(dotenv, "load_dotenv", load_dotenv)
    monkeypatch.setattr(subprocess, "Popen", spawn)
    monkeypatch.setattr(requests.Session, "request", request)
    monkeypatch.setattr(HTTPSConnection, "request", https_request)

    yield log_path

    load_dotenv.assert_called_once_with()
    spawn.assert_not_called()
    request.assert_not_called()
    https_request.assert_not_called()


def run_entry_point():
    with pytest.raises(SystemExit) as exit_info:
        runpy.run_path(str(ENTRY_POINT), run_name="__main__")
    return exit_info.value.code


def append_at_first_poll(monkeypatch, log_path, lines):
    pending_lines = list(lines)

    def poll(_interval):
        if not pending_lines:
            raise KeyboardInterrupt
        with log_path.open("a", encoding="utf-8") as log:
            log.write("\n".join(pending_lines) + "\n")
        pending_lines.clear()

    monkeypatch.setattr(monitor, "time", SimpleNamespace(sleep=poll))


def recorded_events():
    with closing(sqlite3.connect(DATABASE)) as connection:
        return connection.execute(
            "SELECT rule_name, ip_address, message FROM alerts ORDER BY id"
        ).fetchall()


@pytest.mark.parametrize(
    ("setting", "active_mode", "outcome"),
    [
        (None, "monitor", "Monitoring only. Firewall action skipped."),
        ("monitor", "monitor", "Monitoring only. Firewall action skipped."),
        (
            "simulate",
            "simulate",
            "Simulated block for 192.0.2.10. No firewall rule was applied.",
        ),
    ],
    ids=["unset-default", "explicit-monitor", "explicit-simulation"],
)
def test_threshold_through_entry_point(
    setting, active_mode, outcome, isolated_monitor, monkeypatch, capsys
):
    if setting is not None:
        monkeypatch.setenv("RESPONSE_MODE", setting)
    isolated_monitor.write_text(FIRST_EVENT + "\n", encoding="utf-8")
    append_at_first_poll(
        monkeypatch, isolated_monitor, [FIRST_EVENT, "Session opened", SECOND_EVENT]
    )

    assert run_entry_point() == 0

    output = capsys.readouterr().out
    assert f"Response mode: {active_mode}" in output
    assert "Suspicious events for 192.0.2.10: 1/2" in output
    assert output.count("Suspicious activity threshold reached for 192.0.2.10.") == 1
    assert output.count(outcome) == 1
    assert "already blocked" not in output
    assert "synthetic-telegram-marker" not in output
    assert "synthetic-chat-marker" not in output
    assert FIRST_EVENT not in output
    assert SECOND_EVENT not in output
    assert recorded_events() == [
        ("ssh_failed_password", "192.0.2.10", FIRST_EVENT),
        ("invalid_user", "192.0.2.10", SECOND_EVENT),
    ]


@pytest.mark.parametrize("setting", ["", " ", "live", "enforce", "invalid-setting"])
def test_invalid_mode_stops_before_monitoring(
    setting, isolated_monitor, monkeypatch, capsys
):
    monkeypatch.setenv("RESPONSE_MODE", setting)
    tail_file = Mock(side_effect=AssertionError("Invalid configuration reached log tailing"))
    monkeypatch.setattr(monitor, "tail_file", tail_file)

    assert run_entry_point() == 2

    assert capsys.readouterr().out == (
        "[CONFIG ERROR] RESPONSE_MODE must be monitor or simulate.\n"
    )
    assert not DATABASE.exists()
    tail_file.assert_not_called()


def test_invalid_address_is_an_unsuccessful_simulation(
    isolated_monitor, monkeypatch, capsys
):
    monkeypatch.setenv("RESPONSE_MODE", "simulate")
    monkeypatch.setenv("THRESHOLD", "1")
    event = "Failed password for alice from 999.0.2.10 port 2200 ssh2"
    append_at_first_poll(monkeypatch, isolated_monitor, [event])

    assert run_entry_point() == 0

    output = capsys.readouterr().out
    assert "Suspicious activity threshold reached for 999.0.2.10." in output
    assert "Simulation unsuccessful for 999.0.2.10. Invalid IP address." in output
    assert "Simulated block" not in output
    assert recorded_events() == [("ssh_failed_password", "999.0.2.10", event)]

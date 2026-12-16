import errno
import os
import runpy
import signal
import socket
import sqlite3
import subprocess
import sys
from contextlib import closing
from datetime import datetime, timezone
from http.client import HTTPConnection, HTTPSConnection
from multiprocessing.process import BaseProcess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import dotenv
import pytest

from src import blocker, correlation, database, monitor, monitor_cli, retention
from src.database import SecurityDB
from src.response_policy import ResponsePolicy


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
    monkeypatch.delenv("RESPONSE_SIMULATE_LOCAL_SSH", raising=False)
    monkeypatch.delenv("RESPONSE_PROTECTED_NETWORKS", raising=False)
    monkeypatch.delenv("EVENT_RETENTION_DAYS", raising=False)
    monkeypatch.delenv("NOTIFICATION_MODE", raising=False)
    monkeypatch.setenv("TELEGRAM_TOKEN", "synthetic-telegram-marker")
    monkeypatch.setenv("CHAT_ID", "synthetic-chat-marker")
    monkeypatch.setattr(
        correlation, "utc_now", lambda: datetime(2026, 11, 28, 12, tzinfo=timezone.utc)
    )

    load_dotenv = Mock()
    spawn = Mock(side_effect=AssertionError("Subprocess execution is forbidden"))
    start_worker = Mock(side_effect=AssertionError("Delivery worker startup is forbidden in the monitor"))
    request = Mock(side_effect=AssertionError("HTTP requests are forbidden"))
    https_request = Mock(side_effect=AssertionError("HTTPS requests are forbidden"))
    network = Mock(side_effect=AssertionError("DNS and socket connections are forbidden"))
    monkeypatch.setattr(dotenv, "load_dotenv", load_dotenv)
    monkeypatch.setattr(subprocess, "Popen", spawn)
    monkeypatch.setattr(os, "system", spawn)
    if hasattr(os, "posix_spawn"):
        monkeypatch.setattr(os, "posix_spawn", spawn)
    monkeypatch.setattr(BaseProcess, "start", start_worker)
    monkeypatch.setattr(HTTPConnection, "request", request)
    monkeypatch.setattr(HTTPSConnection, "request", https_request)
    monkeypatch.setattr(socket, "getaddrinfo", network)
    monkeypatch.setattr(socket, "gethostbyname", network)
    monkeypatch.setattr(socket.socket, "connect", network)
    monkeypatch.setattr(socket.socket, "connect_ex", network)
    monkeypatch.setattr(socket.socket, "sendto", network)

    yield log_path

    load_dotenv.assert_called_once_with()
    spawn.assert_not_called()
    start_worker.assert_not_called()
    request.assert_not_called()
    https_request.assert_not_called()
    network.assert_not_called()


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
    if setting == "simulate":
        monkeypatch.setenv("RESPONSE_SIMULATE_LOCAL_SSH", "1")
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
    with closing(sqlite3.connect(DATABASE)) as connection:
        evidence = connection.execute(
            "SELECT observation_id, mode, reason, outcome, authorization FROM response_decisions"
        ).fetchall()
    expected = ("simulation_eligible", "simulated") if setting == "simulate" else ("monitor_only", "not_run")
    assert evidence == [(2, active_mode, *expected, "execution_unavailable")]


@pytest.mark.parametrize(
    ("setting", "response_mode", "expected"),
    [(None, None, 0), ("disabled", None, 0), ("queue", None, 1), ("queue", "simulate", 1)],
)
def test_notification_modes_through_entry_point(
    setting, response_mode, expected, isolated_monitor, monkeypatch, capsys
):
    if setting is not None:
        monkeypatch.setenv("NOTIFICATION_MODE", setting)
    if response_mode is not None:
        monkeypatch.setenv("RESPONSE_MODE", response_mode)
    append_at_first_poll(monkeypatch, isolated_monitor, [FIRST_EVENT, SECOND_EVENT, FIRST_EVENT])
    assert run_entry_point() == 0
    with closing(sqlite3.connect(DATABASE)) as connection:
        rows = connection.execute(
            "SELECT observation_id, state, attempts FROM notification_intents"
        ).fetchall()
    assert rows == [(2, "pending", 0)] * expected
    assert len(recorded_events()) == 3
    output = capsys.readouterr().out
    mode = setting or "disabled"
    assert f"Notification mode: {mode}" in output
    assert f"Local health mode={mode} delivery=unavailable_in_monitor" in output


@pytest.mark.parametrize("setting", ["", "telegram", "synthetic-private-value"])
def test_invalid_notification_mode_stops_before_state_access(
    setting, isolated_monitor, monkeypatch, capsys
):
    monkeypatch.setenv("NOTIFICATION_MODE", setting)
    assert run_entry_point() == 2
    assert not DATABASE.exists()
    assert capsys.readouterr().out == "[CONFIG ERROR] NOTIFICATION_MODE must be disabled or queue.\n"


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


@pytest.mark.parametrize(
    ("name", "setting"),
    [("RESPONSE_SIMULATE_LOCAL_SSH", "synthetic-invalid-flag"),
     ("RESPONSE_PROTECTED_NETWORKS", "synthetic-private-name")],
)
def test_invalid_response_settings_fail_before_opening_state(name, setting, isolated_monitor, monkeypatch, capsys):
    monkeypatch.setenv(name, setting)
    assert run_entry_point() == 2
    assert not DATABASE.exists()
    report = capsys.readouterr().out
    assert f"[CONFIG ERROR] {name}" in report
    assert setting not in report


def test_invalid_source_is_discarded_before_recording_or_simulation(
    isolated_monitor, monkeypatch, capsys
):
    monkeypatch.setenv("RESPONSE_MODE", "simulate")
    monkeypatch.setenv("RESPONSE_SIMULATE_LOCAL_SSH", "1")
    monkeypatch.setenv("THRESHOLD", "1")
    event = "Failed password for alice from 999.0.2.10 port 2200 ssh2"
    simulation = Mock(side_effect=AssertionError("An invalid source reached simulation"))
    monkeypatch.setattr(blocker, "simulate_block", simulation)
    append_at_first_poll(monkeypatch, isolated_monitor, [event])

    assert run_entry_point() == 0

    output = capsys.readouterr().out
    assert "Suspicious activity threshold reached" not in output
    assert "999.0.2.10" not in output
    assert "Simulated block" not in output
    assert recorded_events() == []
    simulation.assert_not_called()


@pytest.mark.parametrize(
    ("ssh_source", "other_form", "canonical"),
    [
        ("2001:0DB8:0000:0000:0000:0000:0000:0010", "2001:db8::10", "2001:db8::10"),
        ("::ffff:192.0.2.10", "192.0.2.10", "192.0.2.10"),
    ],
)
def test_equivalent_sources_share_only_their_rule_family_threshold(
    ssh_source, other_form, canonical, isolated_monitor, monkeypatch, capsys
):
    monkeypatch.setenv("RESPONSE_MODE", "simulate")
    monkeypatch.setenv("RESPONSE_SIMULATE_LOCAL_SSH", "1")
    ssh = f"Oct  2 10:11:12 host sshd[42]: Invalid user bob from {ssh_source} port 2201"
    web_start = f'{other_form} - - [02/Oct/2026:10:11:12 +0000]'
    benign = f'{web_start} "GET /index HTTP/1.1" 200 42 "-" "UNION SELECT"'
    suspicious = f'{web_start} "GET /files/../example.txt HTTP/1.1" 404 0'
    related = f"Failed password for alice from {other_form} port 2200 ssh2"
    append_at_first_poll(monkeypatch, isolated_monitor, [ssh, benign, suspicious, related])

    assert run_entry_point() == 0

    output = capsys.readouterr().out
    assert f"Suspicious events for {canonical}: 1/2 (ssh_authentication)" in output
    assert f"Suspicious events for {canonical}: 1/2 (web_directory_traversal)" in output
    assert f"Suspicious events for {canonical}: 2/2 (ssh_authentication)" in output
    assert f"threshold reached for {canonical}. Rule family: ssh_authentication." in output
    assert output.count(f"Suspicious activity threshold reached for {canonical}.") == 1
    assert f"Simulated block for {canonical}. No firewall rule was applied." in output
    assert recorded_events() == [
        ("invalid_user", canonical, ssh),
        ("directory_traversal", canonical, suspicious),
        ("ssh_failed_password", canonical, related),
    ]


@pytest.mark.parametrize(
    ("attested", "protected", "web", "reason"),
    [(False, "", False, "attribution_unverified"),
     (True, "192.0.2.0/24", False, "protected_address"),
     (True, "", True, "attribution_ambiguous")],
)
def test_response_withholding_does_not_prevent_notifications(
    attested, protected, web, reason, isolated_monitor, monkeypatch, capsys,
):
    monkeypatch.setenv("RESPONSE_MODE", "simulate")
    monkeypatch.setenv("RESPONSE_SIMULATE_LOCAL_SSH", str(int(attested)))
    monkeypatch.setenv("RESPONSE_PROTECTED_NETWORKS", protected)
    monkeypatch.setenv("THRESHOLD", "1")
    monkeypatch.setenv("NOTIFICATION_MODE", "queue")
    simulator = Mock(side_effect=AssertionError("Withheld response reached simulator"))
    monkeypatch.setattr(blocker, "simulate_block", simulator)
    record = (
        '192.0.2.10 - - [02/Oct/2026:10:11:12 +0000] "GET /a/../b HTTP/1.1" '
        '404 0 "-" "X-Forwarded-For: 198.51.100.7"'
    ) if web else FIRST_EVENT
    append_at_first_poll(monkeypatch, isolated_monitor, [record, record, "benign fixture"])

    assert run_entry_point() == 0
    simulator.assert_not_called()
    report = capsys.readouterr().out
    assert report.count(f"Withheld ({reason})") == 1
    assert report.count("Suspicious activity threshold reached") == 2
    assert "Simulated block" not in report and "198.51.100.7" not in report
    with closing(sqlite3.connect(DATABASE)) as connection:
        assert connection.execute(
            "SELECT observation_id, source_address, reason, decision, outcome FROM response_decisions"
        ).fetchall() == [(1, "192.0.2.10", reason, "withheld", "not_run")]
        assert connection.execute("SELECT state FROM notification_intents").fetchall() == [("pending",)]
        assert connection.execute("SELECT COUNT(*) FROM alerts").fetchone() == (2,)
        assert connection.execute("SELECT byte_offset FROM log_checkpoint").fetchone() == (
            isolated_monitor.stat().st_size,
        )


@pytest.mark.parametrize("failure", ["storage_failure", "policy_failure", "simulation_failed"])
def test_response_failure_preserves_monitor_progress_and_hides_internal_details(
    failure, isolated_monitor, monkeypatch, capsys,
):
    monkeypatch.setenv("RESPONSE_MODE", "simulate")
    monkeypatch.setenv("RESPONSE_SIMULATE_LOCAL_SSH", "1")
    monkeypatch.setenv("NOTIFICATION_MODE", "queue")
    simulator = Mock(return_value="simulated")
    private_marker = "synthetic private diagnostic"
    if failure == "policy_failure":
        monkeypatch.setattr(ResponsePolicy, "evaluate", Mock(side_effect=RuntimeError(private_marker)))
    elif failure == "simulation_failed":
        simulator.side_effect = RuntimeError(private_marker)
    else:
        real_record = database.record_response

        def fail_after_insert(*args):
            real_record(*args)
            raise sqlite3.IntegrityError(private_marker)

        monkeypatch.setattr(database, "record_response", fail_after_insert)
    monkeypatch.setattr(blocker, "simulate_block", simulator)
    append_at_first_poll(monkeypatch, isolated_monitor, [FIRST_EVENT, SECOND_EVENT, FIRST_EVENT, "benign fixture"])

    assert run_entry_point() == 0
    report = capsys.readouterr().out
    assert report.count(f"({failure})") == 1
    assert private_marker not in report
    assert "Simulated block" not in report
    if failure == "policy_failure":
        simulator.assert_not_called()
    with closing(sqlite3.connect(DATABASE)) as connection:
        expected = [("simulation_failed",)] if failure == "simulation_failed" else []
        assert connection.execute("SELECT outcome FROM response_decisions").fetchall() == expected
        assert connection.execute("SELECT observation_id FROM notification_intents").fetchall() == [(2,)]
        assert connection.execute("SELECT COUNT(*) FROM alerts").fetchone() == (3,)
        assert connection.execute("SELECT byte_offset FROM log_checkpoint").fetchone() == (
            isolated_monitor.stat().st_size,
        )


def test_tailer_waits_for_record_end_and_does_not_join_invalid_address_bytes(
    isolated_monitor, monkeypatch, capsys
):
    fragments = iter([
        b"Invalid user bob from 192.0.2.10",
        b"0 port 2201  \nInvalid user bob from 192.\xff0.2.11 port 2201\n",
    ])

    def poll(_interval):
        fragment = next(fragments, None)
        if fragment is None:
            raise KeyboardInterrupt
        with isolated_monitor.open("ab") as log:
            log.write(fragment)

    monkeypatch.setattr(monitor, "time", SimpleNamespace(sleep=poll))

    assert run_entry_point() == 0

    assert "Suspicious activity threshold reached" not in capsys.readouterr().out
    assert recorded_events() == [
        ("invalid_user", "192.0.2.100", "Invalid user bob from 192.0.2.100 port 2201  "),
    ]


def test_permission_failure_exits_with_guidance_without_claiming_readiness(
    isolated_monitor, monkeypatch, capsys
):
    def deny(_path):
        raise PermissionError("synthetic log access denied")

    monkeypatch.setattr(monitor, "open_log", deny)

    assert run_entry_point() == 1
    output = capsys.readouterr().out
    assert "log or local state access denied" in output
    assert "synthetic log access denied" not in output
    assert str(isolated_monitor) not in output
    assert "monitoring account" in output
    assert "[MONITOR] Monitoring" not in output


def test_state_initialization_failure_exits_before_opening_log(
    isolated_monitor, monkeypatch, capsys
):
    def fail_setup(_db):
        raise sqlite3.OperationalError("synthetic state setup failure")

    opening = Mock(side_effect=AssertionError("State setup failed before log access"))
    monkeypatch.setattr(SecurityDB, "setup_db", fail_setup)
    monkeypatch.setattr(monitor, "open_log", opening)

    assert run_entry_point() == 1
    output = capsys.readouterr().out
    assert "[STORAGE ERROR] Monitoring stopped: SQLite operation failed." in output
    assert "synthetic state setup failure" not in output
    assert "[MONITOR] Monitoring" not in output
    opening.assert_not_called()


def test_invalid_retention_stops_before_database_or_log_open(
    isolated_monitor, monkeypatch, capsys
):
    monkeypatch.setenv("EVENT_RETENTION_DAYS", "0")
    opening = Mock(side_effect=AssertionError("Invalid retention reached log opening"))
    monkeypatch.setattr(monitor, "open_log", opening)

    assert run_entry_point() == 2
    assert "EVENT_RETENTION_DAYS must be a whole number" in capsys.readouterr().out
    assert not DATABASE.exists()
    opening.assert_not_called()


def test_retention_runs_at_startup_and_idle_without_log_activity(
    isolated_monitor, monkeypatch
):
    tick = 0.0
    polls = 0
    purge = Mock(return_value=0)
    monkeypatch.setattr(retention, "monotonic", lambda: tick)
    monkeypatch.setattr(SecurityDB, "purge_expired", purge)

    def sleep(_seconds):
        nonlocal tick, polls
        if polls == 1:
            raise KeyboardInterrupt
        polls += 1
        tick = 60.0

    monkeypatch.setattr(monitor, "time", SimpleNamespace(sleep=sleep))

    assert run_entry_point() == 0
    assert purge.call_count == 2
    assert recorded_events() == []


def test_unexpected_loop_failure_exits_and_closes_log_handle(
    isolated_monitor, monkeypatch, capsys
):
    opened = []
    actual_open = monitor.open_log

    def track(path):
        stream = actual_open(path)
        opened.append(stream)
        return stream

    def fail_probe(_path):
        raise OSError("synthetic polling failure")

    monkeypatch.setattr(monitor, "open_log", track)
    monkeypatch.setattr(monitor, "_path_identity", fail_probe)

    assert run_entry_point() == 1
    output = capsys.readouterr().out
    assert "log or local state I/O failed" in output
    assert "synthetic polling failure" not in output
    assert len(opened) == 1 and opened[0].closed


def test_ready_state_follows_durable_checkpoint_without_reporting_path(
    isolated_monitor, monkeypatch, capsys
):
    def stop(_interval):
        with closing(sqlite3.connect(DATABASE)) as connection:
            assert connection.execute(
                "SELECT byte_offset FROM log_checkpoint WHERE slot = 1"
            ).fetchone() == (0,)
        raise KeyboardInterrupt

    monkeypatch.setattr(monitor, "time", SimpleNamespace(sleep=stop))

    assert run_entry_point() == 0
    output = capsys.readouterr().out
    assert output.index("Initializing local state") < output.index("Monitoring ready")
    assert "Monitoring stopped by user" in output
    assert str(isolated_monitor) not in output


def test_full_filesystem_diagnostic_exits_without_disclosing_path(
    isolated_monitor, monkeypatch, capsys
):
    def full(_db):
        raise OSError(errno.ENOSPC, "synthetic disk error", str(isolated_monitor))

    monkeypatch.setattr(SecurityDB, "setup_db", full)

    assert run_entry_point() == 1
    output = capsys.readouterr().out
    assert "[STORAGE ERROR]" in output
    assert "filesystem space or quota exhausted" in output
    assert "Monitoring ready" not in output
    assert "synthetic disk error" not in output
    assert str(isolated_monitor) not in output


@pytest.mark.skipif(sys.platform != "linux", reason="Linux CLI SIGTERM behavior")
@pytest.mark.parametrize("missing", [True, False], ids=["waiting", "active"])
def test_linux_sigterm_stops_cleanly_and_restores_handler(
    missing, isolated_monitor, monkeypatch, capsys
):
    opened = []
    actual_open = monitor.open_log
    previous_handler = signal.getsignal(signal.SIGTERM)
    if missing:
        isolated_monitor.unlink()

    def track(path):
        stream = actual_open(path)
        opened.append(stream)
        return stream

    def poll(_interval):
        if not missing and isolated_monitor.stat().st_size == 0:
            with isolated_monitor.open("a", encoding="utf-8") as log:
                log.write(FIRST_EVENT + "\n")
        else:
            signal.raise_signal(signal.SIGTERM)

    monkeypatch.setattr(monitor, "open_log", track)
    monkeypatch.setattr(monitor, "time", SimpleNamespace(sleep=poll))

    assert run_entry_point() == 0
    assert signal.getsignal(signal.SIGTERM) == previous_handler
    output = capsys.readouterr().out
    assert "Monitoring stopped by request" in output
    assert str(isolated_monitor) not in output
    if missing:
        assert "Waiting for the configured log file" in output
        assert "Monitoring ready" not in output
        assert recorded_events() == []
    else:
        assert "Monitoring ready" in output
        assert len(opened) == 1 and opened[0].closed
        assert recorded_events() == [("ssh_failed_password", "192.0.2.10", FIRST_EVENT)]


@pytest.mark.skipif(
    sys.platform != "linux" or os.geteuid() == 0,
    reason="requires unprivileged Linux filesystem permissions",
)
@pytest.mark.parametrize(
    ("restricted_path", "mode", "diagnostic"),
    [
        ("log", 0o000, "access denied"),
        ("directory", 0o500, "access denied"),
        ("resumed_directory", 0o500, "access denied"),
        ("database", 0o400, "SQLite cannot open writable state"),
    ],
)
def test_unprivileged_linux_permission_failures(
    restricted_path, mode, diagnostic, isolated_monitor, monkeypatch, capsys
):
    if restricted_path == "log":
        path = isolated_monitor
    elif restricted_path == "directory":
        path = DATABASE.parent
        path.mkdir(mode=0o700)
    elif restricted_path == "resumed_directory":
        append_at_first_poll(monkeypatch, isolated_monitor, [])
        assert monitor_cli.main() == 0
        assert "Monitoring ready" in capsys.readouterr().out
        path = DATABASE.parent
    else:
        SecurityDB()
        path = DATABASE
    original_mode = path.stat().st_mode & 0o777
    original_data = path.read_bytes() if restricted_path == "database" else None

    path.chmod(mode)
    try:
        assert run_entry_point() == 1
    finally:
        path.chmod(original_mode)

    output = capsys.readouterr().out
    assert diagnostic in output
    assert "Monitoring ready" not in output
    assert str(isolated_monitor.parent) not in output
    if original_data is not None:
        assert path.read_bytes() == original_data

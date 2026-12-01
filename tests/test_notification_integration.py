import json
import os
import sqlite3
import sys
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import Event, Thread
from time import monotonic, sleep
from unittest.mock import Mock, patch

import pytest

import main as monitor_entry
from src import correlation, notification_control, notification_store
from src.database import SecurityDB
from src.delivery_lock import DeliveryBusyError
from src.delivery_supervisor import run_supervised_delivery
from src.notification_credentials import load_delivery_transport
from src.notifications import TransportOutcome, TransportResult
from src.notifier import TelegramTransport
from src.sqlite_state import utc_text


NOW = datetime(2026, 2, 1, tzinfo=timezone.utc)
FIRST_SSH = "Oct  2 10:11:12 synthetic sshd[42]: Failed password for alice from ::ffff:192.0.2.10 port 2200 ssh2"
SECOND_SSH = "Invalid user alice from 192.0.2.10 port 2201"
OTHER_SSH = "Invalid user bob from 2001:db8::11 port 2202"
TRAVERSAL = '192.0.2.12 - - [02/Oct/2026:10:11:12 +0000] "GET /files/../synthetic-private HTTP/1.1" 404 0'
INJECTION = '192.0.2.13 - - [02/Oct/2026:10:11:12 +0000] "GET /?q=UNION%20SELECT HTTP/1.1" 404 0'
BENIGN = '192.0.2.12 - - [02/Oct/2026:10:11:12 +0000] "GET /index HTTP/1.1" 200 42'


def await_condition(check, timeout=8):
    deadline = monotonic() + timeout
    while not check():
        if monotonic() >= deadline:
            pytest.fail("The synthetic integration flow did not reach its expected state.")
        sleep(0.02)


@contextmanager
def background(function):
    stop = Event()
    errors = []
    results = []

    def run():
        try:
            results.append(function(stop))
        except Exception as error:
            errors.append(error)

    thread = Thread(target=run, daemon=True)
    thread.start()
    try:
        yield results, errors
    finally:
        stop.set()
        thread.join(timeout=8)
        assert not thread.is_alive()


@dataclass
class SyntheticState:
    directory: Path
    log: Path
    wall: datetime = NOW
    maintenance_tick: int = 100

    @property
    def db(self):
        return self.directory / "db" / "security_events.db"

    def query(self, sql):
        if not self.db.exists():
            return []
        with closing(sqlite3.connect(self.db.as_uri() + "?mode=ro", uri=True)) as connection:
            try:
                return connection.execute(sql).fetchall()
            except sqlite3.OperationalError as error:
                if "no such table" in str(error):
                    return []  # The monitor may still be initializing its scratch database.
                raise

    def checkpoint_at_end(self):
        return self.query("SELECT byte_offset FROM log_checkpoint") == [(self.log.stat().st_size,)]

    def append(self, *lines):
        with self.log.open("ab") as stream:
            stream.write(("\n".join(lines) + "\n").encode("ascii"))
        await_condition(self.checkpoint_at_end)

    def outcomes(self):
        return self.query("SELECT id, state, attempts, failure_category FROM notification_intents ORDER BY id")

    def utc_now(self):
        return self.wall


@pytest.fixture
def scratch(tmp_path, monkeypatch):
    source = tmp_path / "synthetic.log"
    source.touch()
    state = SyntheticState(tmp_path, source)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("LOG_FILE_PATH", str(source))
    monkeypatch.setenv("RESPONSE_MODE", "monitor")
    monkeypatch.setenv("NOTIFICATION_MODE", "queue")
    monkeypatch.setenv("THRESHOLD", "2")
    monkeypatch.setenv("EVENT_RETENTION_DAYS", "7")
    monkeypatch.setattr(notification_store, "monotonic", lambda: state.maintenance_tick)
    return state


@contextmanager
def monitor(scratch):
    # Use the normal monitoring loop with explicit scratch configuration.
    with background(lambda stop: monitor_entry.main(stop_requested=stop.is_set)) as (results, errors):
        await_condition(scratch.checkpoint_at_end)
        yield
    assert results == [0] and not errors


def credential_files(directory, generation):
    directory.mkdir(exist_ok=True, mode=0o700)
    token = f"{112233 + generation}:" + "synthetic-value" * 3
    chat_id = str(-10**12 - generation)
    for name, value in (("telegram_token", token), ("telegram_chat_id", chat_id)):
        path = directory / name
        path.write_text(value + "\n", encoding="ascii")
        if os.name == "posix":
            path.chmod(0o600)
    return token, chat_id


@dataclass(frozen=True)
class MockedTelegram:
    """Run the real adapter with the worker's HTTPS connection replaced in-process."""

    adapter: TelegramTransport
    evidence: Path
    generation: int

    def __call__(self, payload):
        token = f"{112233 + self.generation}:" + "synthetic-value" * 3
        chat_id = -10**12 - self.generation
        assert token not in " ".join(sys.argv)
        assert str(chat_id) not in " ".join(sys.argv)
        client = Mock()
        response = Mock(status=200)
        raw = json.dumps({
            "ok": True, "result": {"message_id": 41, "date": 1767225600, "chat": {"id": chat_id}},
        }).encode("ascii")
        response.length = len(raw)
        response.read.return_value = raw
        response.getheader.side_effect = lambda name, default=None: {
            "Content-Type": "application/json", "Content-Length": str(len(raw)),
        }.get(name, default)
        client.getresponse.return_value = response
        with patch("src.notifier.HTTPSConnection", return_value=client) as connection:
            result = self.adapter(payload)
        assert connection.call_args.args == ("api.telegram.org", 443)
        assert connection.call_args.kwargs["context"].check_hostname
        assert client.request.call_args.args == ("POST", f"/bot{token}/sendMessage")
        request = json.loads(client.request.call_args.kwargs["body"])
        assert set(request) == {"chat_id", "text"} and request["chat_id"] == chat_id
        self.evidence.write_text(request["text"], encoding="ascii")
        return result


@dataclass(frozen=True)
class ScriptedDelivery:
    events: Path
    outcomes: dict[int, tuple[str, ...]]

    def __call__(self, payload):
        entries = self.events.read_text(encoding="ascii").splitlines() if self.events.exists() else []
        identifier = str(payload.notification_id)
        attempt = entries.count(identifier)
        with self.events.open("a", encoding="ascii") as stream:
            stream.write(identifier + "\n")
        outcome = self.outcomes[payload.notification_id][attempt]
        if outcome == "throttle":
            return TransportOutcome(TransportResult.RATE_LIMITED, 70)
        if outcome == "stall":
            sleep(30)  # Only the disposable test worker can reach this call.
        return TransportResult(outcome)


def read_output(capsys, starting_text):
    output = []

    def reported():
        output.append(capsys.readouterr().out)
        return starting_text in "".join(output)

    await_condition(reported)
    return "".join(output)


def test_log_to_mocked_telegram_acceptance_with_synthetic_credential_rotation(scratch, capsys):
    credentials = scratch.directory / "credentials"
    endpoints = [credential_files(credentials, 1)]
    with monitor(scratch):
        scratch.append(FIRST_SSH, BENIGN, SECOND_SSH, SECOND_SSH, OTHER_SSH, OTHER_SSH)
        assert scratch.query("SELECT ip_address FROM alerts ORDER BY id") == [
            ("192.0.2.10",), ("192.0.2.10",), ("192.0.2.10",), ("2001:db8::11",), ("2001:db8::11",),
        ]
        assert scratch.query("SELECT observation_id, rule_family, observation_count FROM notification_intents") == [
            (2, "ssh_authentication", 2),
        ]
        assert scratch.outcomes() == [(1, "pending", 0, None)]  # The monitor runs without a delivery owner.
        db = SecurityDB(scratch.directory / "db")
        sent = []
        for generation in (1, 2):
            if generation == 2:
                endpoints.append(credential_files(credentials, generation))
                scratch.append(TRAVERSAL, TRAVERSAL)
            adapter = load_delivery_transport("telegram", credentials)
            transport = MockedTelegram(adapter, scratch.directory / f"payload-{generation}", generation)
            with background(lambda stop: run_supervised_delivery(db.notifications, transport, stop)) as (_, errors):
                await_condition(lambda: scratch.outcomes()[-1] == (generation, "provider_accepted", 1, None))
            assert not errors
            sent.append(transport.evidence.read_text(encoding="ascii"))
        assert scratch.query(
            "SELECT observation_id, rule_family, observation_count FROM notification_intents ORDER BY id"
        ) == [(2, "ssh_authentication", 2), (7, "web_directory_traversal", 2)]
        assert scratch.query("SELECT COUNT(*) FROM alerts") == [(7,)]
        assert scratch.checkpoint_at_end()

        assert "Rule family: ssh_authentication" in sent[0] and "Rule family: web_directory_traversal" in sent[1]
        assert all("Observations: 2 in 300 seconds" in message for message in sent)
        private_values = [value for pair in endpoints for value in pair]
        private_values += ["192.0.2.10", "2001:db8::11", "192.0.2.12", "synthetic-private", str(scratch.log)]
        scratch.maintenance_tick += 61
        health = read_output(capsys, "provider_accepted=2")
        assert "cooldown=1" in health and "threshold_ineligible=4" in health
        diagnostics = "\n".join(line for line in health.splitlines() if "Local health" in line)
        stored = repr(scratch.query("SELECT * FROM notification_intents"))
        assert not any(value in "\n".join([*sent, stored, diagnostics]) for value in private_values)


def test_monitoring_continues_through_throttle_restart_deadline_and_hold_release(scratch, monkeypatch, capsys):
    monkeypatch.setattr(correlation, "utc_now", scratch.utc_now)
    monkeypatch.setattr(notification_control, "utc_now", scratch.utc_now)
    journal = scratch.directory / "attempted-ids"
    transport = ScriptedDelivery(journal, {
        1: ("throttle", "accepted"), 2: ("provider_rejected",), 3: ("stall",), 4: ("accepted",),
    })
    owner_clock_reads = []

    def owner_clock():
        now = scratch.utc_now()
        owner_clock_reads.append(now)
        return now

    with monitor(scratch):
        scratch.append(FIRST_SSH, SECOND_SSH, TRAVERSAL, TRAVERSAL, INJECTION, INJECTION)
        assert scratch.outcomes() == [(number, "pending", 0, None) for number in (1, 2, 3)]

        def deliver(stop):
            store = SecurityDB(scratch.directory / "db").notifications
            run_supervised_delivery(store, transport, stop, clock=owner_clock, timeout_seconds=3)

        with background(deliver) as (_, errors):
            await_condition(lambda: scratch.outcomes()[0] == (1, "retryable_failure", 1, "rate_limited"))
        assert not errors
        assert scratch.query("SELECT not_before FROM notification_provider") == [(utc_text(NOW + timedelta(seconds=70)),)]
        scratch.wall = NOW + timedelta(seconds=69)
        status_args = ["--state-dir", str(scratch.directory / "db")]
        reads_before_restart = len(owner_clock_reads)
        with background(deliver) as (_, errors):
            # A competing owner is refused. Pending work still cannot bypass the persisted pause.
            store = SecurityDB(scratch.directory / "db").notifications

            def competing_owner_refused():
                try:
                    with store.delivery_ownership():
                        return False
                except DeliveryBusyError:
                    return True

            await_condition(competing_owner_refused)
            # Recovery plus two claim polls proves one complete claim check
            # took place while the restarted owner was still throttled.
            await_condition(lambda: len(owner_clock_reads) >= reads_before_restart + 3)
            assert scratch.outcomes()[1:] == [(2, "pending", 0, None), (3, "pending", 0, None)]
            assert journal.read_text(encoding="ascii").splitlines() == ["1"]
            scratch.wall = NOW + timedelta(seconds=70)
            await_condition(lambda: journal.read_text(encoding="ascii").splitlines()[-1] == "3")
            assert scratch.outcomes()[1] == (2, "permanent_failure", 1, "provider_rejected")
            assert scratch.outcomes()[2] == (3, "attempted", 1, None)
            scratch.wall = NOW + timedelta(minutes=6)
            scratch.append(FIRST_SSH, SECOND_SSH)
            assert scratch.outcomes()[-1] == (4, "pending", 0, None)
            await_condition(lambda: scratch.outcomes()[2] == (3, "uncertain", 1, "delivery_deadline_exceeded"))
            assert scratch.outcomes()[0] == (1, "retryable_failure", 1, "rate_limited")
            hold_id, reason = provider_hold(scratch)
            assert reason == "uncertain_outcome"
            release = [*status_args, "release-hold", "--hold-id", hold_id, "--confirm-provider-clear"]
            assert notification_control.main(release) == 1
            assert "delivery is active" in capsys.readouterr().out
        assert not errors

        assert notification_control.main(release) == 0
        assert scratch.query("SELECT released_hold_id, released_reason FROM notification_provider") == [
            (hold_id, "uncertain_outcome"),
        ]
        with background(deliver) as (_, errors):
            await_condition(lambda: scratch.outcomes()[-1] == (4, "provider_accepted", 1, None))
        assert not errors
        assert scratch.outcomes() == [
            (1, "provider_accepted", 2, None),
            (2, "permanent_failure", 1, "provider_rejected"),
            (3, "uncertain", 1, "delivery_deadline_exceeded"),
            (4, "provider_accepted", 1, None),
        ]
        assert journal.read_text(encoding="ascii").splitlines() == ["1", "2", "3", "1", "4"]
        assert scratch.query("SELECT COUNT(*) FROM alerts") == [(8,)]
        assert scratch.checkpoint_at_end()


def provider_hold(scratch):
    return scratch.query("SELECT hold_id, hold_reason FROM notification_provider")[0]


def test_ingestion_preserves_observations_when_queue_is_saturated_and_then_expires(scratch, monkeypatch, capsys):
    monkeypatch.setattr(correlation, "utc_now", scratch.utc_now)
    monkeypatch.setattr(notification_store, "MAX_PENDING", 2)
    with monitor(scratch):
        scratch.append(FIRST_SSH, SECOND_SSH, TRAVERSAL, TRAVERSAL, INJECTION, INJECTION)
        assert scratch.outcomes() == [(1, "pending", 0, None), (2, "pending", 0, None)]
        assert scratch.query("SELECT COUNT(*) FROM alerts") == [(6,)]
        scratch.maintenance_tick += 61
        health = read_output(capsys, "capacity=1")
        assert "saturated=true" in health and "pending=2" in health
        scratch.wall += timedelta(days=1)
        scratch.maintenance_tick += 61
        expired = [(number, "permanent_failure", 0, "expired") for number in (1, 2)]
        await_condition(lambda: scratch.outcomes() == expired)
        health = read_output(capsys, "expired=2")
        assert "saturated=false" in health and "pending=0" in health
        assert scratch.query("SELECT COUNT(*) FROM alerts") == [(6,)]
        assert scratch.checkpoint_at_end()


def test_outcome_persistence_failure_stops_delivery_while_monitor_commits_and_operator_recovers(
    scratch, capsys,
):
    with monitor(scratch):
        scratch.append(FIRST_SSH, SECOND_SSH)
        db = SecurityDB(scratch.directory / "db")
        journal = scratch.directory / "accepted-before-write"
        with closing(sqlite3.connect(db.db_path)) as connection, connection:
            connection.execute("""
                CREATE TRIGGER synthetic_outcome_failure BEFORE UPDATE ON notification_intents
                WHEN NEW.state = 'provider_accepted'
                BEGIN SELECT RAISE(ABORT, 'synthetic outcome commit fault'); END
            """)
        transport = ScriptedDelivery(journal, {1: ("accepted",)})
        with pytest.raises(sqlite3.IntegrityError, match="synthetic outcome commit fault"):
            run_supervised_delivery(db.notifications, transport, Event(), timeout_seconds=3)
        assert journal.read_text(encoding="ascii").splitlines() == ["1"]
        assert scratch.outcomes() == [(1, "attempted", 1, None)]
        with closing(sqlite3.connect(db.db_path)) as connection, connection:
            connection.execute("DROP TRIGGER synthetic_outcome_failure")
        scratch.append(TRAVERSAL, TRAVERSAL)
        assert scratch.outcomes()[-1] == (2, "pending", 0, None)
        assert notification_control.main(["--state-dir", str(scratch.directory / "db"), "recover"]) == 0
        assert "Recovered abandoned attempts: 1" in capsys.readouterr().out
        assert scratch.outcomes()[0] == (1, "uncertain", 1, "interrupted_attempt")
        assert provider_hold(scratch)[1] == "abandoned_attempt"
        assert scratch.query("SELECT COUNT(*) FROM alerts") == [(4,)]
        assert scratch.checkpoint_at_end()

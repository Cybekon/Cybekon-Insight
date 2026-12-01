import json
import socket
import ssl
import sqlite3
from contextlib import closing
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from http.client import BadStatusLine, HTTPSConnection, InvalidURL
from io import BytesIO
from unittest.mock import Mock

import pytest

from src.database import SecurityDB
from src.events import DetectionEvent
from src.notifications import DeliveryState, NotificationPayload, TransportOutcome, TransportResult, dispatch_once
from src.notifier import TelegramTransport
from src.sqlite_state import utc_text


TOKEN = f"{123456}:" + "synthetic-token-segment" * 2
CHAT_ID = str(-10**12 - 123)
TARGET = f"/bot{TOKEN}/sendMessage"
URL = f"https://api.telegram.org{TARGET}"
RESPONSE_MARKER = "synthetic-sensitive-response"
NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
PAYLOAD = NotificationPayload(1, "ssh_authentication", 1, 300, NOW)
ACCEPTED = {
    "ok": True,
    "result": {"message_id": 41, "date": 1767225600, "chat": {"id": int(CHAT_ID)}, "text": RESPONSE_MARKER},
}


@pytest.fixture(autouse=True)
def forbid_external_network(monkeypatch):
    network = Mock(side_effect=AssertionError("Network access is forbidden"))
    monkeypatch.setattr(socket, "getaddrinfo", network)
    monkeypatch.setattr(socket, "gethostbyname", network)
    monkeypatch.setattr(socket.socket, "connect", network)
    monkeypatch.setattr(socket.socket, "connect_ex", network)
    monkeypatch.setattr(socket.socket, "sendto", network)
    yield
    network.assert_not_called()


@pytest.fixture
def transport():
    return TelegramTransport(TOKEN, CHAT_ID, clock=lambda: NOW)


def assert_safe_output(capsys, caplog):
    output = capsys.readouterr()
    assert output.out == output.err == ""
    assert not caplog.records
    for marker in (TOKEN, CHAT_ID, TARGET, URL, RESPONSE_MARKER):
        assert marker not in output.out + output.err + caplog.text


def fake_https(monkeypatch, status, body=ACCEPTED, *, headers=None, length=True):
    if not isinstance(body, bytes):
        body = json.dumps(body).encode("utf-8")
    response_headers = {
        "Content-Type": "application/json",
        "X-Sensitive": TOKEN,
        "Location": URL,
    }
    if length:
        response_headers["Content-Length"] = str(len(body))
    response_headers.update(headers or {})
    response = BytesIO(
        (f"HTTP/1.1 {status} {RESPONSE_MARKER}\r\n" + "".join(
            f"{name}: {value}\r\n" for name, value in response_headers.items()
        ) + "\r\n").encode("ascii") + body
    )
    fake_socket = Mock()
    fake_socket.makefile.return_value = response

    def attach_fake_socket(connection):
        assert connection.host == "api.telegram.org"
        assert connection.port == 443
        assert connection.timeout == 5
        assert connection._context.verify_mode == ssl.CERT_REQUIRED
        assert connection._context.check_hostname is True
        assert connection._context.keylog_filename is None
        connection.sock = fake_socket

    connect = Mock(side_effect=attach_fake_socket)
    monkeypatch.setattr(HTTPSConnection, "connect", lambda conn: connect(conn))
    return connect, fake_socket, response


@pytest.mark.parametrize(
    "error",
    [
        ConnectionError(f"Connection failed for {URL}"),
        TimeoutError(f"Timeout with token {TOKEN}"),
        InvalidURL(f"Malformed endpoint {URL}"),
        ValueError(f"Malformed request using {TOKEN}"),
        BadStatusLine(f"{RESPONSE_MARKER} {TOKEN}"),
        RuntimeError(f"Unexpected exception for {URL}"),
        socket.gaierror(f"DNS failed for {URL}"),
    ],
    ids=["connection", "timeout", "invalid-url", "malformed", "http", "unexpected", "dns"],
)
def test_request_errors_report_only_the_fixed_category(error, transport, monkeypatch, capsys, caplog):
    caplog.set_level("DEBUG")
    connect = Mock(side_effect=error)
    request = Mock()
    monkeypatch.setattr(HTTPSConnection, "connect", connect)
    monkeypatch.setattr(HTTPSConnection, "request", request)

    assert transport(PAYLOAD) is TransportResult.UNAVAILABLE
    connect.assert_called_once_with()
    request.assert_not_called()
    assert_safe_output(capsys, caplog)


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        (200, TransportResult.ACCEPTED),
        (302, TransportResult.REJECTED),
        (403, TransportResult.AUTHENTICATION_FAILED),
        (429, TransportOutcome(TransportResult.RATE_LIMITED)),
        (500, TransportResult.UNCERTAIN),
        (401, TransportResult.AUTHENTICATION_FAILED),
        (400, TransportResult.REJECTED),
        (408, TransportResult.UNCERTAIN),
        (503, TransportResult.UNCERTAIN),
    ],
)
def test_http_status_handling_does_not_expose_the_target_or_response(
    status, expected, transport, monkeypatch, capsys, caplog
):
    caplog.set_level("DEBUG")
    monkeypatch.setattr(HTTPSConnection, "debuglevel", 1)
    connect, fake_socket, response = fake_https(monkeypatch, status)
    assert transport(PAYLOAD) == expected

    connect.assert_called_once()
    fake_socket.settimeout.assert_called_once_with(5)
    request = b"".join(call.args[0] for call in fake_socket.sendall.call_args_list)
    assert request.count(b"POST ") == 1
    assert request.startswith(f"POST {TARGET} HTTP/1.1\r\n".encode("ascii"))
    submitted = json.loads(request.split(b"\r\n\r\n", 1)[1])
    assert submitted == {
        "chat_id": int(CHAT_ID),
        "text": (
            "Cybekon Insight suspicious activity\nNotification: 1\nRule family: ssh_authentication\n"
            "Observations: 1 in 300 seconds\nIngested at: 2026-01-01T00:00:00+00:00"
        ),
    }
    assert TOKEN not in submitted["text"]
    assert response.closed
    assert_safe_output(capsys, caplog)


@pytest.mark.parametrize(
    ("token", "chat_id"),
    [
        (None, None), (TOKEN, None), (None, CHAT_ID), (" \t", CHAT_ID), (TOKEN, " "),
        (TOKEN + "/sendMessage", CHAT_ID), (TOKEN + "\r\n", CHAT_ID),
        (TOKEN, "@synthetic_channel"), (TOKEN, "+1"), (TOKEN, "9999999999999999"),
    ],
    ids=[
        "missing", "token-only", "chat-only", "blank-token", "blank-chat",
        "path-injection", "header-injection", "username", "leading-plus", "out-of-range",
    ],
)
def test_incomplete_or_invalid_configuration_skips_http(token, chat_id, monkeypatch, capsys, caplog):
    connect = Mock(side_effect=AssertionError("Invalid configuration reached HTTPS"))
    monkeypatch.setattr(HTTPSConnection, "connect", connect)
    with pytest.raises(ValueError, match=r"^Invalid Telegram (bot token|chat identifier) configuration\.$"):
        TelegramTransport(token, chat_id)
    connect.assert_not_called()
    assert_safe_output(capsys, caplog)


@pytest.mark.parametrize("error", [ssl.SSLCertVerificationError, ssl.SSLError])
def test_tls_failures_are_permanent_before_submission(error, transport, monkeypatch, capsys, caplog):
    monkeypatch.setattr(HTTPSConnection, "connect", Mock(side_effect=error(RESPONSE_MARKER)))
    assert transport(PAYLOAD) is TransportResult.TLS_FAILED
    assert_safe_output(capsys, caplog)


@pytest.mark.parametrize("where", ["sendall", "getresponse", "read"])
def test_timeouts_after_submission_are_uncertain(where, transport, monkeypatch, capsys, caplog):
    _, fake_socket, response = fake_https(monkeypatch, 200)
    error = TimeoutError(f"Synthetic timeout involving {URL}")
    if where == "sendall":
        fake_socket.sendall.side_effect = error
    elif where == "getresponse":
        monkeypatch.setattr(HTTPSConnection, "getresponse", Mock(side_effect=error))
    else:
        response.read = Mock(side_effect=error)
    assert transport(PAYLOAD) is TransportResult.UNCERTAIN
    assert_safe_output(capsys, caplog)


@pytest.mark.parametrize(
    "body",
    [
        b"malformed JSON", b"\xff", b'{"ok": false, "ok": true}', [], {"ok": 1},
        {"ok": False}, {"ok": False, "error_code": "400"}, {"ok": True},
        {"ok": True, "result": []},
        {"ok": True, "result": {**ACCEPTED["result"], "message_id": True}},
        {"ok": True, "result": {**ACCEPTED["result"], "message_id": 0}},
        {"ok": True, "result": {**ACCEPTED["result"], "date": "invalid"}},
        {"ok": True, "result": {**ACCEPTED["result"], "chat": {"id": CHAT_ID}}},
        {"ok": True, "result": {**ACCEPTED["result"], "chat": {"id": 123}}},
    ],
)
def test_malformed_acknowledgement_is_uncertain(body, transport, monkeypatch):
    fake_https(monkeypatch, 200, body)
    assert transport(PAYLOAD) is TransportResult.INVALID_RESPONSE


@pytest.mark.parametrize(
    ("status", "code", "expected"),
    [
        (200, 400, TransportResult.REJECTED),
        (200, 401, TransportResult.AUTHENTICATION_FAILED),
        (200, 500, TransportResult.UNCERTAIN),
        (200, 429, TransportOutcome(TransportResult.RATE_LIMITED, 70)),
    ],
)
def test_http_200_api_rejection(status, code, expected, transport, monkeypatch):
    fake_https(monkeypatch, status, {"ok": False, "error_code": code, "parameters": {"retry_after": 70}})
    assert transport(PAYLOAD) == expected


@pytest.mark.parametrize(
    ("body", "headers", "length", "read_limit"),
    [
        (b"x" * 16385, {}, True, None),
        (b"x" * 16385, {}, False, 16385),
        (b'{"ok":true}', {"Content-Length": "64"}, True, 64),
        (ACCEPTED, {"Content-Length": "-1"}, True, None),
        (ACCEPTED, {"Content-Length": "10, 10"}, True, None),
        (ACCEPTED, {"Content-Type": "text/plain"}, True, None),
        (ACCEPTED, {"Content-Encoding": "gzip"}, True, None),
    ],
)
def test_response_read_is_bounded(body, headers, length, read_limit, transport, monkeypatch):
    _, _, response = fake_https(monkeypatch, 200, body, headers=headers, length=length)
    response.read = Mock(wraps=response.read)
    assert transport(PAYLOAD) is TransportResult.INVALID_RESPONSE
    if read_limit is None:
        response.read.assert_not_called()
    else:
        response.read.assert_called_once_with(read_limit)


def test_valid_chunked_acknowledgement(transport, monkeypatch):
    json_body = json.dumps(ACCEPTED).encode("ascii")
    chunk = f"{len(json_body):X}\r\n".encode("ascii") + json_body + b"\r\n0\r\n\r\n"
    fake_https(monkeypatch, 200, chunk, headers={"Transfer-Encoding": "chunked"}, length=False)
    assert transport(PAYLOAD) is TransportResult.ACCEPTED


@pytest.mark.parametrize(
    ("header", "api_delay", "expected"),
    [
        ("40", 55, TransportOutcome(TransportResult.RATE_LIMITED, 55)),
        ("60", 10, TransportOutcome(TransportResult.RATE_LIMITED, 60)),
        ("bad", 10, TransportOutcome(TransportResult.RATE_LIMITED, 10)),
        ("0", -1, TransportOutcome(TransportResult.RATE_LIMITED)),
        ("-1", True, TransportOutcome(TransportResult.RATE_LIMITED)),
        ("1.5", "90", TransportOutcome(TransportResult.RATE_LIMITED)),
        ("Thu, 01 Jan 2026 00:01:00 GMT", None, TransportOutcome(TransportResult.RATE_LIMITED, 60)),
        ("Wed, 31 Dec 2025 23:59:00 GMT", None, TransportOutcome(TransportResult.RATE_LIMITED)),
        ("Thu, 01 Jan 2026 00:20:00 GMT", None, TransportOutcome(TransportResult.RETRY_AFTER_EXCEEDS_LIMIT, 1200)),
        ("900", None, TransportOutcome(TransportResult.RATE_LIMITED, 900)),
        ("901", 2, TransportOutcome(TransportResult.RETRY_AFTER_EXCEEDS_LIMIT, 901)),
        ("00000901", None, TransportOutcome(TransportResult.RETRY_AFTER_EXCEEDS_LIMIT, 901)),
        ("2", 901, TransportOutcome(TransportResult.RETRY_AFTER_EXCEEDS_LIMIT, 901)),
        ("9" * 100, None, TransportOutcome(TransportResult.RETRY_AFTER_EXCEEDS_LIMIT)),
    ],
)
def test_provider_retry_after_is_validated_and_bounded(header, api_delay, expected, transport, monkeypatch):
    fake_https(
        monkeypatch, 429, {"ok": False, "error_code": 429, "parameters": {"retry_after": api_delay}},
        headers={"Retry-After": header},
    )
    assert transport(PAYLOAD) == expected


def test_known_rate_limit_remains_retryable_if_body_read_times_out(transport, monkeypatch):
    _, _, response = fake_https(monkeypatch, 429, headers={"Retry-After": "45"})
    response.read = Mock(side_effect=TimeoutError(RESPONSE_MARKER))
    assert transport(PAYLOAD) == TransportOutcome(TransportResult.RATE_LIMITED, 45)


def test_oversized_valid_json_retry_interval_requires_hold(transport, monkeypatch):
    body = b'{"ok":false,"error_code":429,"parameters":{"retry_after":' + b"9" * 5000 + b"}}"
    fake_https(monkeypatch, 429, body)
    assert transport(PAYLOAD) == TransportOutcome(TransportResult.RETRY_AFTER_EXCEEDS_LIMIT)


def test_invalid_payload_cannot_reach_network(transport, monkeypatch):
    connect = Mock(side_effect=AssertionError("Invalid payload reached HTTPS"))
    monkeypatch.setattr(HTTPSConnection, "connect", connect)
    assert transport(replace(PAYLOAD, rule_family="synthetic untrusted text")) is TransportResult.INVALID_PAYLOAD
    assert transport(replace(PAYLOAD, observation_count=True)) is TransportResult.INVALID_PAYLOAD
    assert transport(replace(PAYLOAD, ingested_at=NOW.replace(tzinfo=None))) is TransportResult.INVALID_PAYLOAD
    connect.assert_not_called()


@pytest.mark.parametrize(
    ("status", "body", "expected_state", "category"),
    [
        (200, ACCEPTED, DeliveryState.PROVIDER_ACCEPTED, None),
        (200, {"ok": True}, DeliveryState.UNCERTAIN, "invalid_provider_response"),
        (401, b"", DeliveryState.PERMANENT_FAILURE, "authentication_failed"),
        (503, b"", DeliveryState.UNCERTAIN, "transport_outcome_unknown"),
    ],
)
def test_transport_outcomes_persist_without_provider_data(
    status, body, expected_state, category, tmp_path, transport, monkeypatch
):
    db = SecurityDB(tmp_path)
    raw_log = f"{RESPONSE_MARKER} {URL} /private/example/logs"
    event = DetectionEvent("ssh_failed_password", "192.0.2.18", raw_log, "openssh", None)
    db.record_and_count(event, NOW, NOW - timedelta(minutes=5), notification_threshold=1)
    connect, fake_socket, _ = fake_https(monkeypatch, status, body)
    assert dispatch_once(db.notifications, transport, clock=lambda: NOW) == expected_state
    assert dispatch_once(db.notifications, transport, clock=lambda: NOW + timedelta(minutes=3)) is None
    connect.assert_called_once()
    request = b"".join(call.args[0] for call in fake_socket.sendall.call_args_list)
    text = json.loads(request.split(b"\r\n\r\n", 1)[1])["text"]
    for marker in ("192.0.2.18", TOKEN, URL, RESPONSE_MARKER, "/private/example/logs"):
        assert marker not in text
    with closing(sqlite3.connect(db.db_path)) as connection:
        row = connection.execute("SELECT * FROM notification_intents").fetchone()
        assert row[6:9] == (expected_state.value, 1, None)
        assert row[-1] == category
        assert all(marker not in str(row) for marker in (TOKEN, CHAT_ID, RESPONSE_MARKER))


@pytest.mark.parametrize("eventual_acceptance", [True, False])
def test_rate_limit_delays_persist_across_restart(transport, monkeypatch, tmp_path, eventual_acceptance):
    db = SecurityDB(tmp_path)
    event = DetectionEvent("ssh_failed_password", "192.0.2.18", RESPONSE_MARKER, "openssh", None)
    db.record_and_count(event, NOW, NOW - timedelta(minutes=5), notification_threshold=1)
    connect, _, _ = fake_https(monkeypatch, 429, headers={"Retry-After": "180"})
    retry_at = NOW + timedelta(minutes=3)
    assert dispatch_once(db.notifications, transport, clock=lambda: NOW) == DeliveryState.RETRYABLE_FAILURE
    reopened = SecurityDB(tmp_path)
    with closing(sqlite3.connect(reopened.db_path)) as connection:
        assert connection.execute("SELECT next_attempt_at FROM notification_intents").fetchone() == (utc_text(retry_at),)
    assert dispatch_once(reopened.notifications, transport, clock=lambda: retry_at - timedelta(seconds=1)) is None
    connect.assert_called_once()
    if eventual_acceptance:
        fake_https(monkeypatch, 200)
        assert dispatch_once(reopened.notifications, transport, clock=lambda: retry_at) == DeliveryState.PROVIDER_ACCEPTED
        return

    connect, _, _ = fake_https(monkeypatch, 429, headers={"Retry-After": "15"})
    assert dispatch_once(reopened.notifications, transport, clock=lambda: retry_at) == DeliveryState.RETRYABLE_FAILURE
    connect.assert_called_once()
    final_attempt = retry_at + timedelta(minutes=2)
    assert dispatch_once(reopened.notifications, transport, clock=lambda: final_attempt - timedelta(seconds=1)) is None
    connect, _, _ = fake_https(monkeypatch, 429, headers={"Retry-After": "180"})
    assert dispatch_once(reopened.notifications, transport, clock=lambda: final_attempt) == DeliveryState.PERMANENT_FAILURE
    assert dispatch_once(reopened.notifications, transport, clock=lambda: final_attempt + timedelta(minutes=3)) is None
    connect.assert_called_once()
    with closing(sqlite3.connect(reopened.db_path)) as connection:
        assert connection.execute(
            "SELECT attempts, failure_category, next_attempt_at FROM notification_intents"
        ).fetchone() == (3, "retry_budget_exhausted", None)

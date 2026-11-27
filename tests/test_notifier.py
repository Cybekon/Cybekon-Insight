import socket
from http.client import BadStatusLine, HTTPSConnection, InvalidURL
from io import BytesIO
from unittest.mock import Mock
from urllib.parse import parse_qs

import pytest

from src.notifier import TelegramNotifier


TOKEN = "synthetic-bot-token:for-tests"
CHAT_ID = "synthetic-chat-id"
TARGET = f"/bot{TOKEN}/sendMessage"
URL = f"https://api.telegram.org{TARGET}"
RESPONSE_MARKER = "synthetic-sensitive-response"
EVENT = {"rule": "test_rule", "ip": "192.0.2.10", "message": "Synthetic event"}


@pytest.fixture(autouse=True)
def forbid_external_network(monkeypatch):
    network = Mock(side_effect=AssertionError("Network access is forbidden"))
    monkeypatch.setattr(socket, "getaddrinfo", network)
    monkeypatch.setattr(socket.socket, "connect", network)
    yield
    network.assert_not_called()


@pytest.fixture
def configured_notifier(monkeypatch):
    monkeypatch.setenv("TELEGRAM_TOKEN", TOKEN)
    monkeypatch.setenv("CHAT_ID", CHAT_ID)
    return TelegramNotifier()


def assert_safe_output(capsys, caplog, expected):
    output = capsys.readouterr()
    assert output.out == expected
    assert output.err == ""
    assert not caplog.records
    for marker in (TOKEN, CHAT_ID, TARGET, URL, RESPONSE_MARKER):
        assert marker not in output.out + output.err + caplog.text


@pytest.mark.parametrize(
    ("error", "category"),
    [
        (ConnectionError(f"Connection failed for {URL}"), "connection failed."),
        (TimeoutError(f"Timeout with token {TOKEN}"), "request timed out."),
        (InvalidURL(f"Malformed endpoint {URL}"), "request is invalid."),
        (ValueError(f"Malformed request using {TOKEN}"), "request is invalid."),
        (BadStatusLine(f"{RESPONSE_MARKER} {TOKEN}"), "sent an invalid HTTP response."),
        (
            RuntimeError(f"Unexpected exception for {URL}"),
            "notification failed unexpectedly.",
        ),
    ],
    ids=["connection", "timeout", "invalid-url", "malformed", "http", "unexpected"],
)
def test_request_errors_report_only_the_fixed_category(
    error, category, configured_notifier, monkeypatch, capsys, caplog
):
    caplog.set_level("DEBUG")
    connect = Mock(side_effect=error)
    monkeypatch.setattr(HTTPSConnection, "connect", connect)

    assert configured_notifier.send_alert(EVENT) is False

    connect.assert_called_once_with()
    assert_safe_output(capsys, caplog, f"[NOTIFIER ERROR] Telegram {category}\n")


@pytest.mark.parametrize(
    ("status", "expected_output"),
    [
        (200, ""),
        (302, "[NOTIFIER ERROR] Telegram returned an unsuccessful HTTP status.\n"),
        (403, "[NOTIFIER ERROR] Telegram returned an unsuccessful HTTP status.\n"),
        (429, "[NOTIFIER ERROR] Telegram rate limit reached.\n"),
        (500, "[NOTIFIER ERROR] Telegram returned an unsuccessful HTTP status.\n"),
    ],
)
def test_http_status_handling_does_not_expose_the_target_or_response(
    status, expected_output, configured_notifier, monkeypatch, capsys, caplog
):
    caplog.set_level("DEBUG")
    # Simulate an application that enabled http.client diagnostics globally.
    monkeypatch.setattr(HTTPSConnection, "debuglevel", 1)
    body = f"{TOKEN} {CHAT_ID} {URL} {RESPONSE_MARKER}".encode("ascii")
    headers = (
        f"HTTP/1.1 {status} {RESPONSE_MARKER}\r\n"
        f"X-Sensitive: {TOKEN}\r\n"
        f"Location: {URL}\r\n"
        f"Content-Length: {len(body)}\r\n"
        "\r\n"
    ).encode("ascii")
    raw_response = BytesIO(headers + body)
    fake_socket = Mock()
    fake_socket.makefile.return_value = raw_response

    def attach_fake_socket(connection):
        assert connection.host == "api.telegram.org"
        assert connection.timeout == 5
        connection.sock = fake_socket

    connect = Mock(side_effect=attach_fake_socket)
    monkeypatch.setattr(HTTPSConnection, "connect", lambda conn: connect(conn))

    event_with_token = {**EVENT, "message": f"Synthetic event containing {TOKEN}"}
    assert configured_notifier.send_alert(event_with_token) is (status == 200)

    connect.assert_called_once()
    request = b"".join(call.args[0] for call in fake_socket.sendall.call_args_list)
    assert request.startswith(f"POST {TARGET} HTTP/1.1\r\n".encode("ascii"))
    request_body = request.split(b"\r\n\r\n", 1)[1].decode("ascii")
    notification_text = parse_qs(request_body)["text"][0]
    assert "Synthetic event containing [redacted]" in notification_text
    assert TOKEN not in notification_text
    assert raw_response.closed
    assert_safe_output(capsys, caplog, expected_output)


@pytest.mark.parametrize(
    ("token", "chat_id"),
    [(None, None), (TOKEN, None), (None, CHAT_ID), (" \t", CHAT_ID), (TOKEN, " ")],
    ids=["missing", "token-only", "chat-only", "blank-token", "blank-chat"],
)
def test_incomplete_configuration_skips_http(
    token, chat_id, monkeypatch, capsys, caplog
):
    caplog.set_level("DEBUG")
    for name, value in (("TELEGRAM_TOKEN", token), ("CHAT_ID", chat_id)):
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)
    connect = Mock(side_effect=AssertionError("Incomplete configuration reached HTTPS"))
    monkeypatch.setattr(HTTPSConnection, "connect", connect)

    assert TelegramNotifier().send_alert(EVENT) is False

    connect.assert_not_called()
    assert_safe_output(
        capsys, caplog, "[NOTIFIER] Telegram notification skipped. Configuration is incomplete.\n"
    )

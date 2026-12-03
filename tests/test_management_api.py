import json
import os
import socket
import sqlite3
import sys
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection
from threading import Thread
from time import sleep

import pytest

from src import management_api as api
from src.database import SecurityDB
from src.events import DetectionEvent
from src.management_state import ManagementState
from src.notifications import TransportResult, dispatch_once
from src.response_policy import ResponseMode, ResponsePolicy


_TOKEN = b"ab" * 32
_NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)
_WINDOW = timedelta(minutes=5)
_PRIVATE = "synthetic raw log evidence"
_EVENT = DetectionEvent("ssh_failed_password", "192.0.2.10", _PRIVATE, "openssh", None)
_ROUTES = ("health", "overview", "observations", "decisions", "notifications")


@contextmanager
def serve(directory):
    with api.ManagementServer(ManagementState(directory), _TOKEN, 0) as server:
        owner = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
        owner.start()
        try:
            yield server
        finally:
            server.shutdown()
            owner.join(timeout=3)
            assert not owner.is_alive()


def get(server, route, *, method="GET", token=_TOKEN, headers=None):
    headers = dict(headers or {})
    if token is not None:
        headers["Authorization"] = "Bearer " + token.decode("ascii")
    with closing(HTTPConnection(*server.server_address, timeout=3)) as client:
        client.request(method, "/api/v1/" + route, headers=headers)
        response = client.getresponse()
        data = response.read()
        return response.status, dict(response.getheaders()), json.loads(data) if data else None


def raw(server, request):
    with socket.create_connection(server.server_address, timeout=3) as client:
        client.sendall(request)
        with client.makefile("rb") as stream:
            return int(stream.readline().split()[1])


def test_authenticated_routes_and_framing_headers(tmp_path, capsys):
    SecurityDB(tmp_path)
    with serve(tmp_path) as server:
        assert server.server_address[0] == "127.0.0.1"
        for route in _ROUTES:
            assert get(server, route, token=None)[0] == 401
            assert get(server, route, token=b"cd" * 32)[0] == 401
            status, headers, _ = get(server, route, headers={"Origin": server.origin})
            assert status == 200
            assert headers["Cache-Control"] == "no-store"
            assert headers["X-Content-Type-Options"] == "nosniff"
            assert headers["Cross-Origin-Resource-Policy"] == "same-origin"
            assert "Access-Control-Allow-Origin" not in headers
        for method in ("POST", "DELETE", "OPTIONS", "HEAD"):
            status, headers, payload = get(server, "observations", method=method)
            assert status == 405 and headers["Allow"] == "GET"
            assert payload == (None if method == "HEAD" else {"error": "method_not_allowed"})
        assert get(server, "docs")[0] == 404
        assert get(server, "health", headers={"Host": "example.test"})[0] == 400
        assert get(server, "health", headers={"Origin": "null"})[0] == 403
        assert get(server, "health", headers={"Origin": "https://example.test"})[0] == 403
        assert get(server, "health", headers={"X-Forwarded-Host": server.host})[0] == 400
        assert get(server, "health", headers={"Forwarded": "for=127.0.0.1"})[0] == 400
        assert get(server, "observations", headers={"Content-Length": "1"})[0] == 400
        assert get(server, "observations")[2] == {"items": [], "next_before_id": None}
    captured = capsys.readouterr()
    assert captured.out == captured.err == ""


def test_malformed_headers_are_bounded_and_stalled_connection_is_released(tmp_path, monkeypatch):
    SecurityDB(tmp_path)
    monkeypatch.setattr(api, "_REQUEST_SECONDS", 0.3)
    with serve(tmp_path) as server:
        host = b"Host: " + server.host.encode() + b"\r\n"
        start = b"GET /api/v1/health HTTP/1.1\r\n"
        assert raw(server, start + host + host + b"\r\n") == 400
        assert raw(server, start + host + b"Authorization: Bearer proof\r\n folded\r\n\r\n") == 400
        assert raw(server, start + host + b"Transfer-Encoding: chunked\r\n\r\n") == 400
        assert raw(server, start + host + b"X-A: " + b"a" * (8193 - len(start + host + b"X-A: "))) == 431
        assert raw(server, start + host + b"".join(f"X-{i}: x\r\n".encode() for i in range(32)) + b"\r\n") == 400
        with socket.create_connection(server.server_address, timeout=3) as slow:
            with slow.makefile("rb") as stream:
                slow.sendall(start[:5])
                sleep(0.1)
                slow.sendall(start[5:10])
                assert stream.readline().split()[1] == b"408"
        assert get(server, "health")[0] == 200


def test_filtered_keyset_pages_have_bounded_work_and_resume(tmp_path):
    db = SecurityDB(tmp_path)
    other = ("web_sql_injection", "sql_injection_attempt")
    ssh = ("ssh_authentication", "ssh_failed_password")
    with closing(sqlite3.connect(db.db_path)) as writer, writer:
        writer.executemany("INSERT INTO alerts (rule_family, rule_name) VALUES (?, ?)", [other] * 2 + [ssh] * 208)
    with serve(tmp_path) as server:
        _, _, newest = get(server, "observations?limit=50")
        assert [x["id"] for x in newest["items"]] == list(range(210, 160, -1))
        assert newest["next_before_id"] == 161
        _, _, next_page = get(server, "observations?limit=2&before_id=161")
        assert [x["id"] for x in next_page["items"]] == [160, 159]
        _, _, scan = get(server, "observations?rule_family=web_sql_injection")
        assert scan == {"items": [], "next_before_id": 11}
        _, _, match = get(server, "observations?rule_family=web_sql_injection&before_id=11")
        assert [x["id"] for x in match["items"]] == [2, 1]
        assert match["next_before_id"] is None
        for query in ("limit=51", "limit=2&limit=3", "before_id=0", "before_id=9223372036854775808",
                      "before_id=1%20OR%201%3D1", "rule_family=%27%20OR%201%3D1", "table=alerts",
                      "rule_family=%FF", "limit=1&before_id=2&rule_family=ssh_authentication&a=1&b=2"):
            assert get(server, "observations?" + query)[2] == {"error": "invalid_query"}
        assert get(server, "health?limit=1")[0] == 400


def test_projection_and_health_distinguish_historical_mock_outcomes(tmp_path):
    db = SecurityDB(tmp_path)
    db.record_observation(_EVENT, _NOW, _NOW - _WINDOW, response_threshold=1, response_policy=ResponsePolicy())
    later = _NOW + _WINDOW
    db.record_observation(
        _EVENT, later, later - _WINDOW, notification_threshold=1, response_threshold=1,
        response_policy=ResponsePolicy(ResponseMode.SIMULATE, local_ssh_attested=True),
    )
    dispatch_once(db.notifications, lambda _: TransportResult.ACCEPTED, clock=lambda: later)
    with closing(sqlite3.connect(db.db_path)) as writer, writer:
        writer.execute("UPDATE alerts SET log_source = ? WHERE id = 2", (_PRIVATE,))
        writer.execute("UPDATE notification_intents SET failure_category = ?", (_PRIVATE,))
    state = ManagementState(tmp_path)
    assert state.health() == {
        "database": "readable", "schema_version": 5, "monitor_liveness": "unknown",
        "live_provider_health": "unavailable", "firewall_enforcement": "unavailable",
    }
    with serve(tmp_path) as server:
        result = get(server, "overview")[2]
        assert set(result["latest_observation"]) == {
            "id", "ingested_at", "rule", "rule_family", "source_address", "log_source",
        }
        assert result["latest_observation"]["source_address"] == "192.0.2.10"
        assert result["latest_observation"]["log_source"] is None
        assert result["latest_decision"]["outcome"] == "simulated"
        assert result["latest_notification"]["state"] == "provider_accepted"
        assert result["latest_notification"]["failure_category"] is None
        assert get(server, "decisions?outcome=not_run")[2]["items"][0]["decision"] == "withheld"
        assert len(get(server, "notifications?state=provider_accepted")[2]["items"]) == 1
        assert get(server, "notifications?state=delivered")[0] == 400
        assert _PRIVATE not in json.dumps(result)
        assert "authorization" not in result["latest_decision"]
    with state._read() as reader:
        assert reader.execute("PRAGMA query_only").fetchone() == (1,)
        with pytest.raises(sqlite3.OperationalError, match="readonly"):
            reader.execute("DELETE FROM alerts")


def test_missing_changed_and_wal_databases_are_unavailable(tmp_path):
    directory = tmp_path / "absent"
    with serve(directory) as server:
        assert get(server, "health")[2] == {"error": "state_unavailable"}
        assert not directory.exists()
        db = SecurityDB(directory)
        assert get(server, "health")[0] == 200
        with closing(sqlite3.connect(db.db_path)) as writer, writer:
            writer.execute("PRAGMA user_version=9")
        assert get(server, "health")[0] == 503
        with closing(sqlite3.connect(db.db_path)) as writer, writer:
            writer.execute("PRAGMA user_version=5")
            assert writer.execute("PRAGMA journal_mode=wal").fetchone() == ("wal",)
        assert get(server, "health")[0] == 503
        assert not any(directory.glob("*.db-*"))


def test_reader_handles_monitor_write_transaction_and_fails_on_exclusive_lock(tmp_path):
    db = SecurityDB(tmp_path)
    db.record_observation(_EVENT, _NOW, _NOW - _WINDOW)
    with serve(tmp_path) as server, closing(sqlite3.connect(db.db_path)) as writer:
        writer.execute("BEGIN IMMEDIATE")
        writer.execute("INSERT INTO alerts (rule_name) VALUES ('invalid_user')")
        assert [x["id"] for x in get(server, "observations")[2]["items"]] == [1]
        writer.commit()
        assert [x["id"] for x in get(server, "observations")[2]["items"]] == [2, 1]
        writer.execute("BEGIN EXCLUSIVE")
        assert get(server, "health")[0] == 503
        writer.rollback()
        assert get(server, "health")[0] == 200


@pytest.mark.skipif(sys.platform != "linux" or os.geteuid() == 0, reason="unprivileged Linux file permissions")
def test_credential_checks_permissions_type_and_links(tmp_path):
    directory = tmp_path / "operator"
    directory.mkdir(mode=0o700)
    token = directory / "token"
    token.write_bytes(_TOKEN + b"\n")
    token.chmod(0o600)
    assert api._read_token(token) == _TOKEN
    directory.chmod(0o755)
    with pytest.raises(ValueError):
        api._read_token(token)
    directory.chmod(0o700)
    token.chmod(0o644)
    with pytest.raises(ValueError):
        api._read_token(token)
    token.chmod(0o600)
    os.link(token, directory / "hardlink")
    with pytest.raises(ValueError):
        api._read_token(token)
    (directory / "hardlink").unlink()
    link = directory / "symbolic"
    link.symlink_to(token)
    with pytest.raises(OSError):
        api._read_token(link)
    token.write_bytes(_TOKEN + b"\njunk")
    with pytest.raises(ValueError):
        api._read_token(token)


def test_cli_refuses_bind_overrides_and_unsupported_platform(tmp_path, monkeypatch, capsys):
    args = ["--state-dir", str(tmp_path / "state"), "--credential-file", str(tmp_path / "token")]
    assert api.main(args + ["--bind", "0.0.0.0"]) == 2
    assert "0.0.0.0" not in capsys.readouterr().err
    monkeypatch.setattr(api.sys, "platform", "win32")
    assert api.main(args) == 2
    assert "unprivileged Linux account" in capsys.readouterr().err
    assert not list(tmp_path.iterdir())

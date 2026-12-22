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

from src import management_api as api, management_state
from src.database import SecurityDB
from src.events import DetectionEvent
from src.management_ipc import StateUnavailable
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
def serve(directory, **options):
    state = ManagementState(directory)

    def read(operation, **parameters):
        try:
            if operation in api.FILTERS:
                return state.page(operation, **parameters)
            if operation == "overview_dashboard":
                return state.dashboard_overview()
            return getattr(state, operation)()
        except (sqlite3.Error, OSError):
            raise StateUnavailable from None

    with api.ManagementServer(read, _TOKEN, 0, **options) as server:
        owner = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
        owner.start()
        try:
            yield server
        finally:
            server.shutdown()
            owner.join(timeout=3)
            assert not owner.is_alive()


def get(server, route, *, method="GET", token=_TOKEN, headers=None, body=None):
    headers = dict(headers or {})
    if token is not None:
        headers["Authorization"] = "Bearer " + token.decode("ascii")
    with closing(HTTPConnection(*server.server_address, timeout=3)) as client:
        client.request(method, "/api/v1/" + route, headers=headers, body=body)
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


def test_dashboard_overview_retained_counts_and_record_identity(tmp_path):
    db = SecurityDB(tmp_path)
    later = _NOW + _WINDOW
    db.record_observation(_EVENT, _NOW, _NOW - _WINDOW, response_threshold=1, response_policy=ResponsePolicy())
    db.record_observation(
        _EVENT, later, later - _WINDOW, notification_threshold=1, response_threshold=1,
        response_policy=ResponsePolicy(ResponseMode.SIMULATE, local_ssh_attested=True),
    )
    with closing(sqlite3.connect(db.db_path)) as writer, writer:
        writer.execute("DELETE FROM alerts WHERE id = 1")
        writer.execute("""
            INSERT INTO alerts (id, timestamp, rule_name, rule_family, ip_address, message)
            VALUES (9000, ?, ?, 'ssh_authentication', '2001:db8::1', ?)
        """, (later.isoformat(), _PRIVATE, _PRIVATE))
    with serve(tmp_path) as server:
        assert get(server, "overview?detail=other")[0] == 400
        assert get(server, "overview?detail=dashboard", token=None)[0] == 401
        assert set(get(server, "overview")[2]) == {"latest_observation", "latest_decision", "latest_notification"}
        status, _, overview = get(server, "overview?detail=dashboard")
        assert status == 200 and overview["database"] == "readable"
        assert overview["counts"] == {
            "observations": {"retained": 2, "complete": True},
            "decisions": {"retained": 2, "withheld": 1, "simulated": 1, "complete": True},
            "notifications": {"retained": 1, "pending": 1, "uncertain": 0, "complete": True},
        }
        unrelated, matched = overview["recent_activity"]
        assert unrelated["id"] == 9000 and unrelated["source_address"] == "2001:db8::1"
        assert unrelated["response"] is None and unrelated["rule"] is None
        assert matched["id"] == 2
        assert matched["response"] == {"decision": "eligible_for_simulation", "outcome": "simulated"}
        assert _PRIVATE not in json.dumps(overview)


def test_dashboard_overview_caps_each_history_and_fails_closed(tmp_path, monkeypatch):
    db = SecurityDB(tmp_path)
    with serve(tmp_path) as server:
        route = "overview?detail=dashboard"
        empty = get(server, route)[2]
        assert empty["recent_activity"] == []
        assert all(item["complete"] and item["retained"] == 0 for item in empty["counts"].values())
        limit = empty["row_limit"]
        row_count = limit + 9
        with closing(sqlite3.connect(db.db_path)) as writer, writer:
            writer.executemany("INSERT INTO alerts (id) VALUES (?)", ((2 * n,) for n in range(1, row_count + 1)))
            writer.executemany("""
                INSERT INTO response_decisions (observation_id, rule_family, observation_count, threshold,
                    window_seconds, policy_version, mode, attribution, authorization, decision, reason, outcome, decided_at)
                VALUES (?, 'ssh_authentication', 1, 1, 300, 1, 'monitor', 'unverified', 'execution_unavailable',
                        'withheld', 'monitor_only', 'not_run', ?)
            """, ((2 * n, _NOW.isoformat()) for n in range(1, row_count + 1)))
            writer.executemany("""
                INSERT INTO notification_intents (observation_id, rule_family, observation_count, window_seconds,
                    created_at, updated_at, state, attempts)
                VALUES (?, 'ssh_authentication', 1, 300, ?, ?, ?, 1)
            """, ((2 * n, _NOW.isoformat(), _NOW.isoformat(), "pending" if n <= 9 else "uncertain")
                  for n in range(1, row_count + 1)))
        overview = get(server, route)[2]
        assert overview["counts"] == {
            "observations": {"retained": limit, "complete": False},
            "decisions": {"retained": limit, "withheld": limit, "simulated": 0, "complete": False},
            "notifications": {"retained": limit, "pending": 0, "uncertain": limit, "complete": False},
        }
        assert [item["id"] for item in overview["recent_activity"]] == list(range(2 * row_count, 2 * (row_count - 8), -2))
        with monkeypatch.context() as budget:
            budget.setattr(management_state, "_QUERY_SECONDS", -1)
            status, _, unavailable = get(server, route)
            assert status == 503 and unavailable == {"error": "state_unavailable"}
        assert get(server, route)[2] == overview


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
    args = ["--reader-socket", tmp_path.anchor + "reader.sock", "--credential-file", str(tmp_path / "token")]
    assert api.main(args + ["--bind", "0.0.0.0"]) == 2
    assert api.main(args + ["--state-dir", str(tmp_path / "monitor")]) == 2
    assert "0.0.0.0" not in capsys.readouterr().err
    monkeypatch.setattr(api.sys, "platform", "win32")
    assert api.main(args) == 2
    assert "unprivileged Linux account" in capsys.readouterr().err
    assert not list(tmp_path.iterdir())


def browser_request(server, route, *, method="GET", cookie=None, body=None, headers=None):
    browser_headers = {"Origin": server.origin, "X-Cybekon-Session": "1"}
    if cookie is not None:
        browser_headers["Cookie"] = cookie
    if body is not None:
        browser_headers["Content-Type"] = "text/plain"
    browser_headers.update(headers or {})
    return get(server, route, method=method, token=None, headers=browser_headers, body=body)


def login(server, *, cookie=None, body=_TOKEN):
    return browser_request(server, "session/login", method="POST", cookie=cookie, body=body)


def test_browser_session_cookie_fixation_and_logout(tmp_path, capsys):
    SecurityDB(tmp_path)
    with serve(tmp_path) as server:
        planted = f"{server.cookie_name}={'a' * 43}"
        assert browser_request(server, "overview", cookie=planted)[0] == 401
        assert login(server, body=b"f" * 64)[0] == 401
        status, headers, payload = login(server, cookie=planted)
        assert status == 200 and payload == {"expires_in": 900}
        cookie, *attributes = headers["Set-Cookie"].split("; ")
        assert set(attributes) == {"Max-Age=900", "Path=/api/v1", "Secure", "HttpOnly", "SameSite=Strict"}
        name, identifier = cookie.split("=")
        assert name == server.cookie_name and api._SESSION_ID.fullmatch(identifier)
        assert cookie != planted and identifier.encode() != _TOKEN
        assert browser_request(server, "session", cookie=cookie)[2]["filters"]["observations"] == {
            "rule_family": sorted(api.FILTERS["observations"]["rule_family"]),
        }
        for route in _ROUTES:
            assert browser_request(server, route, cookie=cookie)[0] == 200
            assert get(server, route, token=None, headers={"Cookie": cookie})[0] == 401
        assert browser_request(server, "overview", cookie=f"{cookie}; {planted}")[0] == 401
        assert get(server, "overview", token=b"f" * 64, headers={"Cookie": cookie, "X-Cybekon-Session": "1"})[0] == 401
        assert browser_request(server, "session/logout", cookie=cookie)[0] == 405
        assert browser_request(server, "health", cookie=cookie)[0] == 200

        replacement = login(server, cookie=cookie)[1]["Set-Cookie"].split(";", 1)[0]
        assert replacement != cookie
        assert browser_request(server, "health", cookie=cookie)[0] == 401
        result = browser_request(server, "session/logout", method="POST", cookie=f"{replacement}; {planted}")
        assert result[0] == 200 and "Max-Age=0; Path=/api/v1" in result[1]["Set-Cookie"]
        assert browser_request(server, "health", cookie=replacement)[0] == 401
        assert get(server, "health")[0] == 200
    captured = capsys.readouterr()
    assert captured.out == captured.err == ""


def test_session_capacity_expiry_and_restart(tmp_path, monkeypatch):
    SecurityDB(tmp_path)
    now = 0.0
    monkeypatch.setattr(api, "monotonic", lambda: now)
    with serve(tmp_path) as server:
        cookies = {login(server)[1]["Set-Cookie"].split(";", 1)[0] for _ in range(api._SESSION_LIMIT)}
        assert len(cookies) == 16
        assert login(server)[2] == {"error": "session_capacity"}
        cookie = cookies.pop()
        now = 899.0
        assert browser_request(server, "session", cookie=cookie)[2]["expires_in"] == 1
        now = 900.0
        assert browser_request(server, "health", cookie=cookie)[0] == 401
        replacement = login(server)[1]["Set-Cookie"].split(";", 1)[0]
        assert len(server.sessions) == 1
        assert browser_request(server, "health", cookie=replacement)[0] == 200
    with serve(tmp_path) as restarted:
        # Match the cookie name as if the listener restarted on its original port.
        restarted.cookie_name = server.cookie_name
        assert browser_request(restarted, "health", cookie=replacement)[0] == 401
        assert get(restarted, "health")[0] == 200


@pytest.mark.skipif(sys.platform != "linux" or os.geteuid() == 0, reason="unprivileged Linux file permissions")
def test_credential_rotation_revokes_sessions_and_fails_closed(tmp_path):
    SecurityDB(tmp_path)
    private = tmp_path / "operator"
    private.mkdir(mode=0o700)
    token_file = private / "token"
    token_file.write_bytes(_TOKEN)
    token_file.chmod(0o600)
    new_token = b"fe" * 32
    with serve(tmp_path, credential_file=token_file) as server:
        old = login(server)[1]["Set-Cookie"].split(";", 1)[0]
        replacement = private / "new"
        replacement.write_bytes(new_token)
        replacement.chmod(0o600)
        replacement.replace(token_file)
        assert browser_request(server, "health", cookie=old)[0] == 401
        assert get(server, "health")[0] == 401
        assert get(server, "health", token=new_token)[0] == 200
        active = login(server, body=new_token)[1]["Set-Cookie"].split(";", 1)[0]
        token_file.chmod(0o644)
        assert browser_request(server, "health", cookie=active)[2] == {"error": "credential_unavailable"}
        token_file.chmod(0o600)
        assert browser_request(server, "health", cookie=active)[0] == 401
        assert get(server, "health", token=new_token)[0] == 200


def test_browser_posts_require_exact_origin_and_csrf_header(tmp_path):
    SecurityDB(tmp_path)
    with serve(tmp_path) as server:
        cookie = login(server)[1]["Set-Cookie"].split(";", 1)[0]
        headers = {"X-Cybekon-Session": "1", "Content-Type": "text/plain"}
        assert get(server, "session/login", method="POST", token=None, headers=headers, body=_TOKEN)[0] == 403
        assert get(server, "session/logout", method="POST", token=None, headers={**headers, "Cookie": cookie})[0] == 403
        for header in ({"Origin": "null"}, {"Origin": "http://127.0.0.1:1"}, {"X-Cybekon-Session": ""}):
            assert browser_request(server, "session/login", method="POST", body=_TOKEN, headers=header)[0] == 403
            assert browser_request(server, "session/logout", method="POST", cookie=cookie, headers=header)[0] == 403
            assert browser_request(server, "health", cookie=cookie)[0] == 200
        assert browser_request(server, "session/login")[0] == 405
        assert browser_request(server, "session/logout", method="POST", cookie=cookie, body=b"x")[0] == 400
        assert browser_request(server, "health", cookie=cookie)[0] == 200


def test_login_body_has_bounded_unambiguous_framing(tmp_path, monkeypatch):
    SecurityDB(tmp_path)
    monkeypatch.setattr(api, "_REQUEST_SECONDS", 0.3)
    with serve(tmp_path) as server:
        start = (f"POST /api/v1/session/login HTTP/1.1\r\nHost: {server.host}\r\nOrigin: {server.origin}\r\n"
                 "X-Cybekon-Session: 1\r\nContent-Type: text/plain\r\n").encode("ascii")
        length = b"Content-Length: 64\r\n"
        assert raw(server, start + b"Content-Length: 1000000\r\n\r\n") == 400
        assert raw(server, start + b"Content-Length: +64\r\n\r\n") == 400
        assert raw(server, start + length + length + b"\r\n") == 400
        assert raw(server, start + length + b"Transfer-Encoding: chunked\r\n\r\n") == 400
        assert raw(server, start + length + b"Expect: 100-continue\r\n\r\n") == 400
        assert raw(server, start + length + f"Origin: {server.origin}\r\n\r\n".encode()) == 400
        assert raw(server, start + length + b"\r\n" + _TOKEN + b"extra") == 400
        assert raw(server, start + length + b"\r\n" + _TOKEN[:-1]) == 408
        assert browser_request(server, "session/login", method="POST", body=_TOKEN,
                               headers={"Content-Type": "application/x-www-form-urlencoded"})[0] == 415
        assert login(server)[0] == 200


def test_static_asset_allowlist_and_security_headers(tmp_path):
    SecurityDB(tmp_path)
    assets = {
        "/": "text/html; charset=utf-8",
        "/dashboard.css": "text/css; charset=utf-8",
        "/dashboard.js": "text/javascript; charset=utf-8",
        "/cybekon-wordmark.png": "image/png",
        "/favicon.png": "image/png",
    }
    with serve(tmp_path) as server, closing(HTTPConnection(*server.server_address, timeout=3)) as client:
        for path, mime in assets.items():
            client.request("GET", path)
            response = client.getresponse()
            data = response.read()
            assert response.status == 200
            assert response.getheader("Content-Type") == mime
            assert response.getheader("Cache-Control") == "no-store"
            assert response.getheader("X-Content-Type-Options") == "nosniff"
            assert response.getheader("X-Frame-Options") == "DENY"
            assert response.getheader("Referrer-Policy") == "no-referrer"
            assert response.getheader("Access-Control-Allow-Origin") is None
            assert response.getheader("Cross-Origin-Resource-Policy") == "same-origin"
            assert _TOKEN not in data
            policy = response.getheader("Content-Security-Policy")
            assert "frame-ancestors 'none'" in policy and "form-action 'none'" in policy
            assert "unsafe-inline" not in policy and "unsafe-eval" not in policy
            image_sources = [directive.strip() for directive in policy.split(";")
                             if directive.strip().startswith("img-src ")]
            assert image_sources == (["img-src 'self'"] if path == "/" else [])
            if mime == "image/png":
                assert data.startswith(b"\x89PNG\r\n\x1a\n")
        for path in ("/../dashboard.js", "/%2e%2e/.development/TASKS.md", "/dashboard.js?x=1",
                     "/src/dashboard/index.html", "/../favicon.png", "/%2e%2e/cybekon-wordmark.png",
                     "/favicon.png?x=1", "/src/dashboard/cybekon-wordmark.png", "/cybekon-logo.png"):
            client.request("GET", path)
            response = client.getresponse()
            assert response.status == 404
            assert response.read() == b'{"error":"not_found"}'

from __future__ import annotations

import argparse
import hmac
import io
import json
import os
import re
import secrets
import sqlite3
import stat
import sys
from http.server import BaseHTTPRequestHandler
from importlib.metadata import PackageNotFoundError, version
from importlib.resources import files
from math import ceil
from pathlib import Path
from socketserver import TCPServer
from time import monotonic
from urllib.parse import parse_qsl

from .management_state import FILTERS, MAX_ROW_ID, PAGE_LIMIT, ManagementState
from .monitor_cli import run_with_shutdown


_LOOPBACK = "127.0.0.1"
_PREFIX = "/api/v1/"
_HEADER_BYTES = 8_192
_HEADER_COUNT = 32
_REQUEST_SECONDS = 2.0
_WRITE_SECONDS = 0.5
_RESPONSE_BYTES = 32_768
_SESSION_SECONDS = 900
_SESSION_LIMIT = 16
_SESSION_HEADER = "X-Cybekon-Session"
_SESSION_PATH = _PREFIX + "session"
_ASSETS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/dashboard.css": ("dashboard.css", "text/css; charset=utf-8"),
    "/dashboard.js": ("dashboard.js", "text/javascript; charset=utf-8"),
    "/cybekon-wordmark.png": ("cybekon-wordmark.png", "image/png"),
    "/favicon.png": ("favicon.png", "image/png"),
}
_REQUEST_LINE = re.compile(rb"[A-Z]{1,16} /(?!/)[!-~]{0,1023} HTTP/1\.[01]")
_HEADER_LINE = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+:[\t -~]*")
_TOKEN = re.compile(rb"[0-9a-f]{64}\n?")
_SESSION_ID = re.compile(r"[A-Za-z0-9_-]{43}")


def _read_token(path: Path) -> bytes:
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory)
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError("Unsafe credential directory.")
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                    or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) not in (0o400, 0o600)):
                raise ValueError("Unsafe credential file.")
            token = os.read(fd, 66)
        finally:
            os.close(fd)
    finally:
        os.close(directory)
    if not _TOKEN.fullmatch(token):
        raise ValueError("Invalid credential format.")
    return token.rstrip(b"\n")


def _positive_number(value: str, maximum: int) -> int:
    if not re.fullmatch(r"[1-9][0-9]{0,18}", value) or int(value) > maximum:
        raise ValueError("Invalid numeric argument.")
    return int(value)


def _page_options(name: str, query: str) -> tuple[int, int | None, dict[str, str]]:
    entries = parse_qsl(query, strict_parsing=True, keep_blank_values=True, max_num_fields=4, errors="strict")
    values = dict(entries)
    if len(entries) != len(values):
        raise ValueError("Duplicate query parameter.")
    limit = _positive_number(values.pop("limit", "25"), PAGE_LIMIT)
    cursor = values.pop("before_id", None)
    before_id = _positive_number(cursor, MAX_ROW_ID) if cursor is not None else None
    available = FILTERS[name]
    if any(key not in available or value not in available[key] for key, value in values.items()):
        raise ValueError("Invalid filter.")
    return limit, before_id, values


class ManagementServer(TCPServer):
    # One accepted connection at a time, with a small kernel backlog.
    request_queue_size = 4
    timeout = 0.2
    allow_reuse_address = sys.platform == "linux"

    def __init__(self, state: ManagementState, token: bytes, port: int, *, credential_file: Path | None = None):
        self.state = state
        self.token = token
        self.credential_file = credential_file
        self.sessions: dict[str, float] = {}
        try:
            self.application_version = version("cybekon-insight")
        except PackageNotFoundError:
            self.application_version = None
        super().__init__((_LOOPBACK, port), _ManagementRequest)
        self.host = f"{_LOOPBACK}:{self.server_address[1]}"
        self.origin = f"http://{self.host}"
        # A port-specific name avoids collisions between instances. Cookie delivery still follows host/path scope.
        self.cookie_name = f"__Secure-cybekon-{self.server_address[1]}"

    def current_token(self) -> bytes:
        if self.credential_file is not None:
            try:
                token = _read_token(self.credential_file)
            except (OSError, ValueError):
                self.sessions.clear()
                raise
            if not hmac.compare_digest(token, self.token):
                self.sessions.clear()
                self.token = token
        return self.token

    def new_session(self, previous: list[str]) -> str | None:
        now = monotonic()
        self.sessions = {key: expiry for key, expiry in self.sessions.items() if expiry > now and key not in previous}
        if len(self.sessions) >= _SESSION_LIMIT:
            return None
        session_id = secrets.token_urlsafe(32)
        self.sessions[session_id] = now + _SESSION_SECONDS
        return session_id

    def handle_error(self, request, client_address):
        print("[API ERROR] Request processing failed.", file=sys.stderr)


class _ManagementRequest(BaseHTTPRequestHandler):
    server: ManagementServer
    protocol_version = "HTTP/1.1"

    def handle(self) -> None:
        self.request_version = "HTTP/1.1"
        self.command = None
        try:
            self._handle_request()
        except OSError:
            # A local client can disconnect at any point.
            pass

    def _handle_request(self) -> None:
        wire = bytearray()
        deadline = monotonic() + _REQUEST_SECONDS
        while b"\r\n\r\n" not in wire:
            remaining = deadline - monotonic()
            if remaining <= 0:
                self._error(408, "request_timeout")
                return
            self.connection.settimeout(remaining)
            try:
                part = self.connection.recv(min(1_024, _HEADER_BYTES + 1 - len(wire)))
            except TimeoutError:
                self._error(408, "request_timeout")
                return
            if not part:
                if wire:
                    self._error(400, "invalid_request")
                return
            wire.extend(part)
            if wire.find(b"\r\n\r\n", 0, _HEADER_BYTES) < 0 and len(wire) >= _HEADER_BYTES:
                self._error(431, "headers_too_large")
                return
        head, _, surplus = bytes(wire).partition(b"\r\n\r\n")
        request, *headers = head.split(b"\r\n")
        if not _REQUEST_LINE.fullmatch(request) or len(headers) > _HEADER_COUNT:
            self._error(400, "invalid_request")
            return
        names = {line.partition(b":")[0].lower() for line in headers}
        if (len(names) != len(headers) or not all(_HEADER_LINE.fullmatch(line) for line in headers)
                or names & {b"transfer-encoding", b"expect", b"upgrade", b"trailer", b"forwarded"}
                or any(name.startswith(b"x-forwarded-") for name in names)):
            self._error(400, "invalid_request")
            return

        # Feed the standard parser an already bounded, complete header block.
        original_stream = self.rfile
        self.raw_requestline = request + b"\r\n"
        self.rfile = io.BytesIO(b"\r\n".join(headers) + b"\r\n\r\n")
        try:
            parsed = self.parse_request()
        finally:
            self.rfile = original_stream
        if parsed:
            self._dispatch(surplus, deadline)

    def _dispatch(self, surplus: bytes, deadline: float) -> None:
        if self.headers.get("Host") != self.server.host:
            self._error(400, "invalid_request")
            return
        if self.headers.get("Origin", self.server.origin) != self.server.origin:
            self._error(403, "origin_rejected")
            return
        length = self.headers.get("Content-Length", "0")
        if self.path == _SESSION_PATH + "/login" and self.command == "POST":
            self._login(length, surplus, deadline)
            return
        if length != "0" or surplus:
            self._error(400, "invalid_request")
            return
        if self.path in _ASSETS:
            if self.command != "GET":
                self._error(405, "method_not_allowed", allow="GET")
                return
            filename, content_type = _ASSETS[self.path]
            data = files(__package__).joinpath("dashboard", filename).read_bytes()
            self._send(200, data, content_type)
            return
        if not self.path.startswith(_PREFIX):
            self._error(404, "not_found")
            return
        if self.path in (_SESSION_PATH + "/login", _SESSION_PATH + "/logout"):
            if self.command != "POST":
                self._error(405, "method_not_allowed", allow="POST")
            elif self._allow_session_post():
                for session_id in self._session_ids():
                    self.server.sessions.pop(session_id, None)
                self._reply(200, {}, cookie=self._cookie("", 0))
            return

        token = self._current_token()
        if token is None:
            return
        expires_in = self._session_remaining()
        authorization = self.headers.get("Authorization")
        if authorization is not None and self.path != _SESSION_PATH:
            scheme, _, secret = authorization.partition(" ")
            authenticated = scheme.lower() == "bearer" and hmac.compare_digest(secret.encode("ascii"), token)
        else:
            authenticated = expires_in > 0
        if not authenticated:
            self._error(401, "authentication_required")
            return
        if self.command != "GET":
            self._error(405, "method_not_allowed", allow="GET")
            return
        if self.path == _SESSION_PATH:
            self._session_info(expires_in)
            return
        route, query_marker, query = self.path.partition("?")
        name = route.removeprefix(_PREFIX)
        if name not in ("health", "overview", *FILTERS):
            self._error(404, "not_found")
            return

        state = self.server.state
        try:
            if name in FILTERS:
                limit, before_id, filters = _page_options(name, query)
                result = state.page(name, limit=limit, before_id=before_id, filters=filters)
            elif name == "overview" and query == "detail=dashboard":
                result = state.dashboard_overview()
            elif query_marker:
                self._error(400, "invalid_query")
                return
            else:
                result = state.health() if name == "health" else state.overview()
        except ValueError:
            self._error(400, "invalid_query")
            return
        except (sqlite3.Error, OSError):
            self._error(503, "state_unavailable")
            return
        self._reply(200, result)

    def _current_token(self) -> bytes | None:
        try:
            return self.server.current_token()
        except (OSError, ValueError):
            self._error(503, "credential_unavailable")
            return None

    def _allow_session_post(self) -> bool:
        if self.headers.get("Origin") == self.server.origin and self.headers.get(_SESSION_HEADER) == "1":
            return True
        self._error(403, "origin_rejected")
        return False

    def _login(self, length: str, surplus: bytes, deadline: float) -> None:
        if not self._allow_session_post():
            return
        if self.headers.get("Content-Type") != "text/plain":
            self._error(415, "invalid_content_type")
            return
        if length != "64" or len(surplus) > 64:
            self._error(400, "invalid_request")
            return
        body = bytearray(surplus)
        while len(body) < 64:
            remaining = deadline - monotonic()
            if remaining <= 0:
                self._error(408, "request_timeout")
                return
            self.connection.settimeout(remaining)
            try:
                part = self.connection.recv(64 - len(body))
            except TimeoutError:
                self._error(408, "request_timeout")
                return
            if not part:
                self._error(400, "invalid_request")
                return
            body.extend(part)
        token = self._current_token()
        if token is None:
            return
        if not hmac.compare_digest(body, token):
            self._error(401, "authentication_required")
            return
        session_id = self.server.new_session(self._session_ids())
        if session_id is None:
            self._error(503, "session_capacity")
            return
        self._reply(200, {"expires_in": _SESSION_SECONDS}, cookie=self._cookie(session_id, _SESSION_SECONDS))

    def _cookie(self, value: str, max_age: int) -> str:
        return (f"{self.server.cookie_name}={value}; Max-Age={max_age}; Path={_PREFIX.rstrip('/')}"
                "; Secure; HttpOnly; SameSite=Strict")

    def _session_ids(self) -> list[str]:
        pairs = (part.strip().partition("=") for part in self.headers.get("Cookie", "").split(";"))
        return [value for name, _, value in pairs if name == self.server.cookie_name]

    def _session_remaining(self) -> int:
        if self.headers.get(_SESSION_HEADER) != "1":
            return 0
        ids = self._session_ids()
        if len(ids) != 1 or not _SESSION_ID.fullmatch(ids[0]):
            return 0
        expires = self.server.sessions.get(ids[0])
        return max(0, ceil(expires - monotonic())) if expires is not None else 0

    def _session_info(self, expires_in: int) -> None:
        self._reply(200, {"expires_in": expires_in, "application_version": self.server.application_version, "filters": {
            name: {key: sorted(values) for key, values in filters.items()} for name, filters in FILTERS.items()
        }})

    def send_error(self, code, message=None, explain=None):
        self._error(400, "invalid_request")

    def _error(self, status: int, code: str, *, allow: str | None = None) -> None:
        self._reply(status, {"error": code}, allow=allow)

    def _reply(self, status: int, content: dict, *, allow: str | None = None, cookie: str | None = None) -> None:
        data = json.dumps(content, separators=(",", ":")).encode("ascii")
        if len(data) > _RESPONSE_BYTES:
            status, data = 503, b'{"error":"response_limit"}'
        self._send(status, data, "application/json", allow=allow, cookie=cookie)

    def _send(self, status: int, data: bytes, content_type: str, *,
              allow: str | None = None, cookie: str | None = None) -> None:
        self.connection.settimeout(_WRITE_SECONDS)
        self.send_response_only(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        policy = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
        if content_type.startswith("text/html"):
            policy += "; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'"
        self.send_header("Content-Security-Policy", policy)
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Referrer-Policy", "no-referrer")
        if status == 401:
            self.send_header("WWW-Authenticate", "Bearer")
        if allow:
            self.send_header("Allow", allow)
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Serve the local read-only API and dashboard.", allow_abbrev=False)
    parser.add_argument("--state-dir", required=True, type=Path, help="Absolute existing monitor state directory")
    parser.add_argument("--credential-file", required=True, type=Path, help="Absolute protected operator token file")
    parser.add_argument("--port", default="8765", help="Port on 127.0.0.1 (default 8765)")
    args, unexpected = parser.parse_known_args(argv)
    try:
        port = _positive_number(args.port, 65_535)
        if unexpected or port < 1_024 or not args.state_dir.is_absolute() or not args.credential_file.is_absolute():
            raise ValueError
    except ValueError:
        print("[CONFIG ERROR] Use absolute paths and a port from 1024 to 65535. See --help.", file=sys.stderr)
        return 2
    if sys.platform != "linux" or os.geteuid() == 0:
        print("[CONFIG ERROR] The API requires an unprivileged Linux account.", file=sys.stderr)
        return 2
    try:
        token = _read_token(args.credential_file)
    except (OSError, ValueError):
        print("[CONFIG ERROR] The operator credential is missing or unsafe.", file=sys.stderr)
        return 2
    state = ManagementState(args.state_dir)
    try:
        state.health()
    except (sqlite3.Error, OSError):
        print("[API ERROR] The existing monitor database is unavailable or unsupported.", file=sys.stderr)
        return 1

    def serve(stop_requested):
        with ManagementServer(state, token, port, credential_file=args.credential_file) as server:
            print(f"[API] Listening on {server.origin}.", flush=True)
            while not stop_requested():
                server.handle_request()
        return 0

    try:
        return run_with_shutdown(serve)
    except KeyboardInterrupt:
        return 0
    except OSError:
        print("[API ERROR] The loopback listener could not start or continue.", file=sys.stderr)
        return 1

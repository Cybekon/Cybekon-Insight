from __future__ import annotations

import argparse
import hmac
import io
import json
import os
import re
import sqlite3
import stat
import sys
from http.server import BaseHTTPRequestHandler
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
_REQUEST_LINE = re.compile(rb"[A-Z]{1,16} /(?!/)[!-~]{0,1023} HTTP/1\.[01]")
_HEADER_LINE = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+:[\t -~]*")
_TOKEN = re.compile(rb"[0-9a-f]{64}\n?")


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

    def __init__(self, state: ManagementState, token: bytes, port: int):
        self.state = state
        self.token = token
        super().__init__((_LOOPBACK, port), _ManagementRequest)
        self.host = f"{_LOOPBACK}:{self.server_address[1]}"
        self.origin = f"http://{self.host}"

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
            if len(wire) > _HEADER_BYTES:
                self._error(431, "headers_too_large")
                return
        head, _, surplus = bytes(wire).partition(b"\r\n\r\n")
        request, *headers = head.split(b"\r\n")
        if surplus or not _REQUEST_LINE.fullmatch(request) or len(headers) > _HEADER_COUNT:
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
            self._dispatch()

    def _dispatch(self) -> None:
        if self.headers.get("Host") != self.server.host or self.headers.get("Content-Length", "0") != "0":
            self._error(400, "invalid_request")
            return
        if self.headers.get("Origin", self.server.origin) != self.server.origin:
            self._error(403, "origin_rejected")
            return
        scheme, _, secret = self.headers.get("Authorization", "").partition(" ")
        if scheme.lower() != "bearer" or not hmac.compare_digest(secret.encode("ascii"), self.server.token):
            self._error(401, "authentication_required")
            return
        if self.command != "GET":
            self._error(405, "method_not_allowed")
            return
        route, query_marker, query = self.path.partition("?")
        name = route.removeprefix(_PREFIX)
        if not route.startswith(_PREFIX) or name not in ("health", "overview", *FILTERS):
            self._error(404, "not_found")
            return

        state = self.server.state
        try:
            if name in FILTERS:
                limit, before_id, filters = _page_options(name, query)
                result = state.page(name, limit=limit, before_id=before_id, filters=filters)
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

    def send_error(self, code, message=None, explain=None):
        self._error(400, "invalid_request")

    def _error(self, status: int, code: str) -> None:
        self._reply(status, {"error": code})

    def _reply(self, status: int, content: dict) -> None:
        data = json.dumps(content, separators=(",", ":")).encode("ascii")
        if len(data) > _RESPONSE_BYTES:
            status, data = 503, b'{"error":"response_limit"}'
        self.connection.settimeout(_WRITE_SECONDS)
        self.send_response_only(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Referrer-Policy", "no-referrer")
        if status == 401:
            self.send_header("WWW-Authenticate", "Bearer")
        if status == 405:
            self.send_header("Allow", "GET")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Serve the local read-only management API.", allow_abbrev=False)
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
        with ManagementServer(state, token, port) as server:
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

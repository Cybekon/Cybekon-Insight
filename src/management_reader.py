"""Trusted read-only worker for the systemd management socket."""

import argparse
import os
import select
import socket
import sqlite3
import stat
import struct
import sys
from collections.abc import Iterable
from contextlib import nullcontext
from pathlib import Path
from time import monotonic

from .management_coordination import _BUDGET_NS, forward_reply
from .management_ipc import (
    BAD_REQUEST, FILTERS, OK, REQUEST_BYTES, RESPONSE_BYTES, RESPONSE_LIMIT, UNAVAILABLE, VERSION,
    CLIENT_SECONDS, StateUnavailable, json_bytes, parse_request, peer_credentials, receive_packet,
    send_packet, trusted_socket, valid_socket_path,
)
from .management_publication import PublishedState, _tick
from .management_state import ManagementState
from .monitor_cli import run_with_shutdown


_RECEIVE_SECONDS = 0.05
_CONNECTION_SECONDS = CLIENT_SECONDS
_QUERY_RATE = 5
_QUERY_BURST = 2
_LISTEN_FD = 3
_PASSWD_PATH = Path("/etc/passwd")


def _local_identities(records: Iterable[str], api_user: str, monitor_user: str,
                      reader_uid: int) -> tuple[tuple[int, int], tuple[int, int], int]:
    roles = {api_user, monitor_user}
    reader_id = str(reader_uid)
    accounts: dict[str, tuple[int, int]] = {}
    reader_groups: list[int] = []
    for record in records:
        fields = record.rstrip("\n").split(":")
        name = fields[0]
        if name not in roles and (len(fields) < 3 or fields[2].lstrip("0") != reader_id):
            continue
        if len(fields) != 7 or not all(field.isascii() and field.isdecimal() for field in fields[2:4]):
            raise ValueError("Invalid local service account.")
        uid, gid = map(int, fields[2:4])
        if not (0 <= uid < 2**32 - 1 and 0 <= gid < 2**32 - 1):
            raise ValueError("Invalid local service account ID.")
        if name in roles:
            if name in accounts:
                raise ValueError("Ambiguous local service account.")
            accounts[name] = (uid, gid)
        if uid == reader_uid:
            reader_groups.append(gid)
    if len(reader_groups) != 1:
        raise ValueError("Missing or ambiguous local reader account.")
    return accounts[api_user], accounts[monitor_user], reader_groups[0]


class ManagementReader:
    def __init__(self, state: ManagementState, api_uid: int, api_gid: int, *, authorize=nullcontext):
        self.state = state
        self.api_identity = (api_uid, api_gid)
        self._authorize = authorize
        self._tokens = float(_QUERY_BURST)
        self._last_request = monotonic()

    def _admit(self, now: float) -> bool:
        self._tokens = min(_QUERY_BURST, self._tokens + (now - self._last_request) * _QUERY_RATE)
        self._last_request = now
        if self._tokens < 1:
            return False
        self._tokens -= 1
        return True

    def _query(self, operation: str, parameters: dict) -> dict:
        if operation in FILTERS:
            return self.state.page(operation, **parameters)
        if operation == "health":
            return self.state.health()
        if operation == "overview":
            return self.state.overview()
        if operation == "overview_dashboard":
            return self.state.dashboard_overview()
        raise ValueError("Invalid reader operation.")

    def _response(self, connection: socket.socket, started: float, *,
                  deadline: int | None = None, coordinator: socket.socket | None = None) -> bytes | None:
        pid, uid, gid = peer_credentials(connection)
        if pid <= 0 or uid == 0 or gid == 0 or (uid, gid) != self.api_identity:
            return None
        try:
            operation, parameters = parse_request(receive_packet(
                connection, REQUEST_BYTES, started + _RECEIVE_SECONDS,
            ))
        except (ValueError, RecursionError):
            return bytes((VERSION, BAD_REQUEST))

        # A queued API call may have timed out before the reader accepted it.
        peer = select.poll()
        peer.register(connection, select.POLLHUP | getattr(select, "POLLRDHUP", 0))
        if peer.poll(0):
            return None
        now = monotonic()
        if now >= started + _CONNECTION_SECONDS or not self._admit(now):
            return bytes((VERSION, UNAVAILABLE))
        try:
            if deadline is not None and coordinator is None:
                return bytes((VERSION, UNAVAILABLE))
            with self._authorize() as current:
                result = json_bytes(self._query(operation, parameters))
                generation = current() if current is not None else None
                if len(result) > RESPONSE_BYTES:
                    return bytes((VERSION, RESPONSE_LIMIT))
                reply = bytes((VERSION, OK)) + result
                if coordinator is not None:
                    if generation is None or deadline is None or _tick() >= deadline:
                        return bytes((VERSION, UNAVAILABLE))
                    forward_reply(coordinator, connection, generation, deadline, reply)
                    return None
        except (OSError, sqlite3.Error, StateUnavailable):
            return bytes((VERSION, UNAVAILABLE))
        return reply

    def serve(self, listener: socket.socket, stop_requested, *,
              coordination: socket.socket | None = None, monitor_identity: tuple[int, int] | None = None) -> int:
        listener.settimeout(0.1)
        coordinator = None
        try:
            while not stop_requested():
                if coordination is not None:
                    readable, _, _ = select.select([coordination, listener], [], [], 0.1)
                    if coordination in readable:
                        peer, _ = coordination.accept()
                        try:
                            pid, uid, gid = peer_credentials(peer)
                            if pid <= 0 or (uid, gid) != monitor_identity:
                                continue
                            if coordinator is not None:
                                coordinator.close()
                            coordinator, peer = peer, None
                        finally:
                            if peer is not None:
                                peer.close()
                    if listener not in readable:
                        continue
                try:
                    connection, _ = listener.accept()
                except TimeoutError:
                    continue
                started = monotonic()
                deadline = _tick() + _BUDGET_NS if coordination is not None else None
                with connection:
                    if stop_requested():
                        break
                    try:
                        reply = self._response(connection, started, coordinator=coordinator, deadline=deadline)
                        if reply is not None:
                            send_packet(connection, reply, started + _CONNECTION_SECONDS)
                    except (OSError, struct.error):
                        continue
        finally:
            if coordinator is not None:
                coordinator.close()
        return 0


def _validate_listener(listener: socket.socket, path: Path) -> None:
    if (listener.family != socket.AF_UNIX
            or listener.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_SEQPACKET
            or listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 1
            or listener.getsockname() != os.fspath(path)):
        raise ValueError("Invalid inherited reader listener.")
    listener.set_inheritable(False)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Serve the inherited local management socket.", allow_abbrev=False)
    parser.add_argument("--socket", required=True, type=Path)
    parser.add_argument("--coordination-socket", required=True, type=Path)
    parser.add_argument("--publication-dir", required=True, type=Path)
    parser.add_argument("--monitor-user", required=True, help="Local monitor account in /etc/passwd")
    parser.add_argument("--api-user", required=True, help="Local API account in /etc/passwd")
    args = parser.parse_args(argv)
    if (sys.platform != "linux" or os.geteuid() == 0 or not hasattr(socket, "SO_PEERCRED")
            or not valid_socket_path(args.socket) or not valid_socket_path(args.coordination_socket)
            or args.socket == args.coordination_socket):
        print("[READER ERROR] Use an unprivileged Linux service and absolute, trusted paths.", file=sys.stderr)
        return 2

    try:
        reader_uid, reader_gid = os.geteuid(), os.getegid()
        # NSS can create an nscd socket even for local accounts. The reader may
        # only use its inherited sockets, so read the local account file directly.
        fd = os.open(_PASSWD_PATH, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, encoding="utf-8", errors="surrogateescape") as records:
            info = os.fstat(records.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                raise ValueError("Unsafe local account file.")
            account, publisher, primary_gid = _local_identities(records, args.api_user, args.monitor_user, reader_uid)
        if (len({0, account[0], publisher[0], reader_uid}) != 4
                or len({0, account[1], publisher[1], reader_gid}) != 4
                or primary_gid != reader_gid
                or set(os.getgroups()) - {reader_gid}
                or os.environ.get("LISTEN_PID") != str(os.getpid())
                or os.environ.get("LISTEN_FDS") != "2"):
            raise ValueError
        names = os.environ.get("LISTEN_FDNAMES", "").split(":")
        if sorted(names) != ["coordination", "management"]:
            raise ValueError
        trusted_socket(args.socket, account[1])
        trusted_socket(args.coordination_socket, publisher[1])
        with (socket.socket(fileno=_LISTEN_FD + names.index("management")) as listener,
              socket.socket(fileno=_LISTEN_FD + names.index("coordination")) as coordination):
            _validate_listener(listener, args.socket)
            _validate_listener(coordination, args.coordination_socket)
            state = PublishedState(args.publication_dir, publisher[0], reader_gid)
            reader = ManagementReader(state, *account, authorize=state.authorize)
            return run_with_shutdown(lambda stopping: reader.serve(
                listener, stopping, coordination=coordination, monitor_identity=publisher,
            ))
    except (OSError, KeyError, ValueError):
        print("[READER ERROR] The configured API identity or inherited socket is unavailable.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

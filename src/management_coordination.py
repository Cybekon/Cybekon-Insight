"""Transfer a prepared response to the monitor that owns its authority."""

import array
import os
import select
import socket
import struct
from collections.abc import Callable
from pathlib import Path
from time import monotonic, sleep

from .management_ipc import (
    AUTHORITY_EXPIRY, COORDINATED_OK, OK, RESPONSE_BYTES, VERSION, StateUnavailable, _SYSTEMD_PEER,
    peer_credentials, trusted_socket,
)


_HEADER = struct.Struct("!QQ")
_CREDENTIALS = struct.Struct("3i")
_MAX_PACKET = _HEADER.size + RESPONSE_BYTES + 2
_FD_BYTES = array.array("i").itemsize
_DRAIN = 4
_RETRY_SECONDS = 0.10
_BUDGET_NS = 100_000_000


def forward_reply(peer: socket.socket, client: socket.socket, generation: int, deadline: int,
                  reply: bytes) -> None:
    packet = _HEADER.pack(generation, deadline) + reply
    rights = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [client.fileno()]))]
    sent = peer.sendmsg([packet], rights, socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL)
    if sent != len(packet):
        raise StateUnavailable("Incomplete coordinator handoff.")


def _receive(peer: socket.socket, reader_identity: tuple[int, int]) -> tuple[int, int, bytes, int] | None:
    packet, control, flags, _ = peer.recvmsg(
        _MAX_PACKET, socket.CMSG_SPACE(_FD_BYTES) + socket.CMSG_SPACE(_CREDENTIALS.size), socket.MSG_CMSG_CLOEXEC,
    )
    descriptors = []
    credentials = []
    try:
        for level, kind, value in control:
            if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                received = array.array("i")
                received.frombytes(value[:len(value) - len(value) % _FD_BYTES])
                descriptors.extend(received)
            elif level == socket.SOL_SOCKET and kind == socket.SCM_CREDENTIALS and len(value) == _CREDENTIALS.size:
                credentials.append(_CREDENTIALS.unpack(value))
        if not packet:
            raise ConnectionResetError("Reader disconnected.")
        if (flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) or len(descriptors) != 1
                or len(control) != 2 or len(credentials) != 1 or len(packet) < _HEADER.size + 2
                or packet[_HEADER.size:_HEADER.size + 2] != bytes((VERSION, OK))):
            return None
        pid, uid, gid = credentials[0]
        if pid <= 0 or (uid, gid) != reader_identity:
            return None
        generation, deadline = _HEADER.unpack_from(packet)
        return generation, deadline, packet[_HEADER.size:], descriptors.pop()
    finally:
        for descriptor in descriptors:
            os.close(descriptor)


class ReplyCoordinator:
    """Only the monitor loop drains replies and changes publication authority."""

    def __init__(self, path: Path, management_path: Path, api_identity: tuple[int, int],
                 reader_identity: tuple[int, int], expires_at: Callable[[int, int], int | None],
                 clock: Callable[[], int]):
        self.path = path
        self.management_path = management_path
        self.api_identity = api_identity
        self.reader_identity = reader_identity
        self.expires_at = expires_at
        self.clock = clock
        self.peer: socket.socket | None = None
        self._retry = 0.0

    def close(self) -> None:
        if self.peer is not None:
            peer, self.peer = self.peer, None
            peer.close()

    def _connect(self) -> None:
        now = monotonic()
        if now < self._retry:
            return
        self._retry = now + _RETRY_SECONDS
        try:
            group = os.getegid()
            expected = trusted_socket(self.path, group)
            peer = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            try:
                peer.setblocking(False)
                peer.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
                peer.connect(os.fspath(self.path))
                if (peer_credentials(peer) != _SYSTEMD_PEER
                        or not os.path.samestat(expected, trusted_socket(self.path, group))):
                    raise StateUnavailable("Untrusted coordinator listener.")
            except BaseException:
                peer.close()
                raise
            self.peer = peer
        except OSError:
            return

    def _send(self, generation: int, deadline: int, reply: bytes, descriptor: int) -> None:
        try:
            client = socket.socket(fileno=descriptor)
        except OSError:
            try:
                os.close(descriptor)
            except OSError:
                pass
            return
        with client:
            try:
                if (client.family != socket.AF_UNIX
                        or client.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_SEQPACKET
                        or client.getsockname() != os.fspath(self.management_path)):
                    return
                pid, uid, gid = peer_credentials(client)
                if pid <= 0 or (uid, gid) != self.api_identity:
                    return
                if 0 < deadline - self.clock() <= _BUDGET_NS:
                    expiry = self.expires_at(generation, deadline)
                    if expiry is not None:
                        client.send(
                            bytes((VERSION, COORDINATED_OK)) + AUTHORITY_EXPIRY.pack(expiry) + reply[2:],
                            socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL,
                        )
            except OSError:
                return

    def service(self) -> None:
        if self.peer is None:
            self._connect()
        if self.peer is None:
            return
        for _ in range(_DRAIN):
            try:
                item = _receive(self.peer, self.reader_identity)
            except BlockingIOError:
                return
            except OSError:
                self.close()
                return
            if item is not None:
                self._send(*item)

    def wait(self, seconds: float) -> None:
        """Drain during an existing monitor idle wait without postponing its end."""
        end = monotonic() + seconds
        self.service()
        while (remaining := end - monotonic()) > 0:
            peer = self.peer
            if peer is None:
                sleep(min(remaining, _RETRY_SECONDS))
            else:
                readable, _, _ = select.select([peer], [], [], remaining)
                if not readable:
                    return
            if monotonic() < end:
                self.service()

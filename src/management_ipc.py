"""Versioned read-only IPC between the HTTP API and the management reader."""

import json
import os
import socket
import stat
import struct
import time
from pathlib import Path
from time import monotonic

from .events import RULE_FAMILIES
from .notifications import DeliveryState
from .response_evidence import SimulationOutcome


VERSION = 1
REQUEST_BYTES = 512
RESPONSE_BYTES = 32_768
PAGE_LIMIT = 50
MAX_ROW_ID = (1 << 63) - 1
CLIENT_SECONDS = 0.10
OK, BAD_REQUEST, UNAVAILABLE, RESPONSE_LIMIT, COORDINATED_OK = range(5)
AUTHORITY_EXPIRY = struct.Struct("!Q")
SUMMARY_OPERATIONS = ("health", "overview", "overview_dashboard")
FILTERS = {
    "observations": {"rule_family": frozenset(RULE_FAMILIES.values())},
    "decisions": {
        "rule_family": frozenset(RULE_FAMILIES.values()),
        "outcome": frozenset(outcome.value for outcome in SimulationOutcome),
    },
    "notifications": {
        "rule_family": frozenset(RULE_FAMILIES.values()),
        "state": frozenset(state.value for state in DeliveryState),
    },
}
_UCRED = struct.Struct("=iII")
_SYSTEMD_PEER = (1, 0, 0)


class StateUnavailable(OSError):
    """The reader could not return a valid result within the request budget."""


class ResponseLimit(StateUnavailable):
    """The result exceeds the existing API response limit."""


def json_bytes(value: dict) -> bytes:
    return json.dumps(value, separators=(",", ":"), allow_nan=False).encode("ascii")


def _object(pairs: list[tuple[str, object]]) -> dict:
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("Duplicate field.")
        value[key] = item
    return value


def _integer(value: str) -> int:
    if len(value.removeprefix("-")) > 19:
        raise ValueError("Invalid integer.")
    number = int(value)
    if not -MAX_ROW_ID - 1 <= number <= MAX_ROW_ID:
        raise ValueError("Invalid integer.")
    return number


def _reject_number(value: str) -> None:
    raise ValueError("Invalid number.")


def _decode(data: bytes) -> dict:
    value = json.loads(data.decode("ascii"), object_pairs_hook=_object, parse_int=_integer,
                       parse_float=_reject_number, parse_constant=_reject_number)
    if type(value) is not dict:
        raise ValueError("Expected an object.")
    return value


def parse_request(data: bytes) -> tuple[str, dict]:
    request = _decode(data)
    if type(request.get("v")) is not int or request["v"] != VERSION:
        raise ValueError("Unsupported request version.")
    operation = request.get("op")
    if type(operation) is not str:
        raise ValueError("Invalid operation.")
    if operation in SUMMARY_OPERATIONS and request.keys() == {"v", "op"}:
        return operation, {}
    if operation not in FILTERS or request.keys() != {"v", "op", "limit", "before_id", "filters"}:
        raise ValueError("Invalid request fields.")
    limit = request["limit"]
    cursor = request["before_id"]
    filters = request["filters"]
    if type(limit) is not int or not 1 <= limit <= PAGE_LIMIT:
        raise ValueError("Invalid limit.")
    if cursor is not None and (type(cursor) is not int or not 1 <= cursor <= MAX_ROW_ID):
        raise ValueError("Invalid cursor.")
    available = FILTERS[operation]
    if type(filters) is not dict or any(
        name not in available or type(value) is not str or value not in available[name]
        for name, value in filters.items()
    ):
        raise ValueError("Invalid filter.")
    return operation, {"limit": limit, "before_id": cursor, "filters": filters}


def remaining(deadline: float) -> float:
    seconds = deadline - monotonic()
    if seconds <= 0:
        raise TimeoutError("Reader deadline expired.")
    return seconds


def send_packet(connection: socket.socket, packet: bytes, deadline: float) -> None:
    connection.settimeout(remaining(deadline))
    if connection.send(packet) != len(packet):
        raise OSError("Incomplete reader packet.")


def receive_packet(connection: socket.socket, maximum: int, deadline: float) -> bytes:
    connection.settimeout(remaining(deadline))
    # A zero control buffer discards attached descriptors in the kernel.
    packet, _, flags, _ = connection.recvmsg(maximum, 0)
    remaining(deadline)
    if not packet or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
        raise ValueError("Invalid reader packet.")
    return packet


def peer_credentials(connection: socket.socket) -> tuple[int, int, int]:
    return _UCRED.unpack(connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _UCRED.size))


def valid_socket_path(path: Path) -> bool:
    encoded = os.fsencode(path)
    return path.is_absolute() and ".." not in path.parts and b"\0" not in encoded and len(encoded) <= 107


def trusted_socket(path: Path, group: int) -> os.stat_result:
    if not valid_socket_path(path):
        raise StateUnavailable("Invalid reader socket path.")
    for directory in path.parents:
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise StateUnavailable("Unsafe reader socket directory.")
    info = path.lstat()
    if (not stat.S_ISSOCK(info.st_mode) or info.st_uid != 0 or info.st_gid != group
            or stat.S_IMODE(info.st_mode) != 0o660 or info.st_nlink != 1):
        raise StateUnavailable("Unsafe reader socket.")
    return info


class ReaderClient:
    def __init__(self, path: Path, *, require_coordination: bool = False):
        self.path = path
        self.require_coordination = require_coordination

    def request(self, operation: str, **parameters) -> dict:
        deadline = monotonic() + CLIENT_SECONDS
        packet = json_bytes({"v": VERSION, "op": operation, **parameters})
        if len(packet) > REQUEST_BYTES:
            raise StateUnavailable("Reader request exceeds the packet limit.")
        try:
            group = os.getgid()
            expected = trusted_socket(self.path, group)
            with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as connection:
                connection.settimeout(remaining(deadline))
                connection.connect(os.fspath(self.path))
                actual = trusted_socket(self.path, group)
                if not os.path.samestat(expected, actual) or peer_credentials(connection) != _SYSTEMD_PEER:
                    raise StateUnavailable("Untrusted reader listener.")
                send_packet(connection, packet, deadline)
                reply = receive_packet(connection, RESPONSE_BYTES + 2 + AUTHORITY_EXPIRY.size, deadline)
            if reply == bytes((VERSION, RESPONSE_LIMIT)):
                raise ResponseLimit("Reader response exceeds the packet limit.")
            expiry = None
            prefix = 2
            if reply[:2] == bytes((VERSION, COORDINATED_OK)) and len(reply) > 2 + AUTHORITY_EXPIRY.size:
                expiry, = AUTHORITY_EXPIRY.unpack_from(reply, 2)
                prefix += AUTHORITY_EXPIRY.size
            elif reply[:2] != bytes((VERSION, OK)) or self.require_coordination:
                raise StateUnavailable("Reader could not complete the request.")
            if len(reply) - prefix > RESPONSE_BYTES:
                raise StateUnavailable("Reader response exceeds the packet limit.")
            result = _decode(reply[prefix:])
            if expiry is not None and time.clock_gettime_ns(time.CLOCK_BOOTTIME) >= expiry:
                raise StateUnavailable("Reader publication expired.")
            remaining(deadline)
            return result
        except StateUnavailable:
            raise
        except (OSError, ValueError, RecursionError, struct.error):
            raise StateUnavailable("Reader request failed.") from None

"""Host-side durable approval ledger and one-shot Linux publication relay."""
import argparse
import json
import os
import re
import socket
import sqlite3
import stat
import struct
import sys
from time import monotonic
from contextlib import closing, contextmanager
from pathlib import Path

FIRST_GENERATION = 1 << 62
RANGE_SIZE = 1 << 32
STOP_GENERATION = (1 << 63) - 1
MAX_FRAME = 4096
TICKET_FIELDS = {"target", "incarnation", "candidate", "seal", "approval"}
_FRAME = struct.Struct("!I")
_IO_SECONDS = 0.25


class Fenced(RuntimeError):
    """The operation cannot establish publication authority."""


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def binding(value, *, attempt=False):
    fields = TICKET_FIELDS | {"nonce"} if attempt else TICKET_FIELDS
    digests = ("candidate", "seal", "nonce") if attempt else ("candidate", "seal")
    if (type(value) is not dict or set(value) != fields
            or any(type(value[key]) is not str
                   or re.fullmatch(r"[a-z0-9._-]{1,128}", value[key]) is None for key in fields)
            or any(re.fullmatch(r"[0-9a-f]{64}", value[key]) is None
                   for key in digests)):
        raise Fenced("Invalid approval binding")
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


class Ledger:
    def __init__(self, path):
        self.path = Path(path).absolute()

    def initialize(self):
        # Administrative provisioning only. A normal open never creates a ledger.
        self._check_directory()
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
        with self.transaction() as db:
            db.execute("CREATE TABLE counter (id INTEGER PRIMARY KEY CHECK(id=1), next INTEGER NOT NULL)")
            db.execute("INSERT INTO counter VALUES(1, ?)", (FIRST_GENERATION,))
            db.execute("CREATE TABLE target (id TEXT PRIMARY KEY, current TEXT)")
            db.execute("CREATE TABLE incarnation (target TEXT, id TEXT, PRIMARY KEY(target,id))")
            db.execute("CREATE TABLE approval (id TEXT PRIMARY KEY, body TEXT NOT NULL, allocated INTEGER, nonce TEXT)")
        sync_directory(self.path.parent)

    def _check_directory(self):
        info = self.path.parent.lstat()
        if (self.path.parent.resolve(strict=True) != self.path.parent
                or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o700):
            raise Fenced("Unsafe broker directory")

    @contextmanager
    def transaction(self):
        self._check_directory()
        info = self.path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise Fenced("Unsafe ledger file")
        with closing(sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=0.25)) as db:
            db.execute("PRAGMA trusted_schema = OFF")
            if db.execute("PRAGMA journal_mode=DELETE").fetchone() != ("delete",):
                raise Fenced("Unsupported ledger journal")
            db.execute("PRAGMA synchronous=EXTRA")
            with db:
                db.execute("BEGIN IMMEDIATE")
                yield db

    def quarantine(self, target):
        with self.transaction() as db:
            db.execute("INSERT INTO target VALUES(?, NULL) ON CONFLICT(id) DO UPDATE SET current=NULL",
                       (target,))

    def enroll_fenced_target(self, target, incarnation):
        """Caller is the host controller after independently confirming cold fencing."""
        with self.transaction() as db:
            if db.execute("SELECT current FROM target WHERE id=?", (target,)).fetchone() != (None,):
                raise Fenced("Target has not entered quarantine")
            db.execute("INSERT INTO incarnation VALUES(?, ?)", (target, incarnation))
            db.execute("UPDATE target SET current=? WHERE id=?", (incarnation, target))

    @staticmethod
    def _current(db, request):
        if db.execute("SELECT current FROM target WHERE id=?", (request["target"],)).fetchone() != (
                request["incarnation"],):
            raise Fenced("Target incarnation is unavailable")

    def approve(self, request):
        body = binding(request)
        with self.transaction() as db:
            self._current(db, request)
            db.execute("INSERT INTO approval VALUES(?, ?, NULL, NULL)", (request["approval"], body))

    def consume(self, request):
        binding(request, attempt=True)
        body = binding({key: request[key] for key in TICKET_FIELDS})
        with self.transaction() as db:
            self._current(db, request)
            if db.execute("SELECT body, allocated FROM approval WHERE id=?",
                          (request["approval"],)).fetchone() != (body, None):
                raise Fenced("Approval missing, mismatched or spent")
            start, = db.execute("SELECT next FROM counter WHERE id=1").fetchone()
            end = start + RANGE_SIZE
            if (not FIRST_GENERATION <= start < end <= STOP_GENERATION
                    or (start - FIRST_GENERATION) % RANGE_SIZE):
                raise Fenced("Generation allocation exhausted or invalid")
            db.execute("UPDATE counter SET next=? WHERE id=1", (end,))
            db.execute("UPDATE approval SET allocated=?, nonce=? WHERE id=?",
                       (start, request["nonce"], request["approval"]))
        return {"binding": request, "start": start, "stop": end}

    def allocation(self, approval):
        with self.transaction() as db:
            row = db.execute("SELECT allocated FROM approval WHERE id=?", (approval,)).fetchone()
            if row is None:
                raise Fenced("Unknown approval")
            return row[0]


def require_peer(connection, expected_uid):
    _, uid, _ = struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    if uid != expected_uid:
        raise Fenced("Unexpected relay peer")


def read_frame(connection):
    deadline = monotonic() + _IO_SECONDS

    def exact(size):
        data = bytearray()
        while len(data) < size:
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise Fenced("Relay read deadline expired")
            connection.settimeout(remaining)
            block = connection.recv(size - len(data))
            if not block:
                raise Fenced("Incomplete relay frame")
            data.extend(block)
        return data

    size, = _FRAME.unpack(exact(_FRAME.size))
    if not 0 < size <= MAX_FRAME:
        raise Fenced("Invalid relay frame size")
    return json.loads(exact(size))


def send_frame(connection, value):
    data = json.dumps(value, separators=(",", ":")).encode()
    if len(data) > MAX_FRAME:
        raise Fenced("Relay frame exceeds limit")
    connection.settimeout(_IO_SECONDS)
    connection.sendall(_FRAME.pack(len(data)) + data)


def serve_once(listener, ledger, monitor_uid, target):
    connection, _ = listener.accept()
    with connection:
        connection.settimeout(_IO_SECONDS)
        require_peer(connection, monitor_uid)
        try:
            request = read_frame(connection)
            binding(request, attempt=True)
            if request["target"] != target:
                raise Fenced("Relay identity does not own target")
            receipt = ledger.consume(request)
        except (ValueError, sqlite3.Error, OSError, Fenced):
            send_frame(connection, None)
            raise Fenced("Approval was not acknowledged") from None
        send_frame(connection, receipt)


def consume_over_relay(path, broker_uid, request):
    binding(request, attempt=True)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(_IO_SECONDS)
        connection.connect(str(path))
        require_peer(connection, broker_uid)
        send_frame(connection, request)
        receipt = read_frame(connection)
    if type(receipt) is not dict or set(receipt) != {"binding", "start", "stop"}:
        raise Fenced("No committed approval receipt")
    start, stop = receipt["start"], receipt["stop"]
    if (receipt["binding"] != request or type(start) is not int or type(stop) is not int
            or not FIRST_GENERATION <= start < stop <= STOP_GENERATION
            or stop - start != RANGE_SIZE or (start - FIRST_GENERATION) % RANGE_SIZE):
        raise Fenced("Mismatched approval receipt")
    return start, stop


def load_ticket(path):
    with path.open("rb") as stream:
        data = stream.read(MAX_FRAME + 1)
    if len(data) > MAX_FRAME:
        raise Fenced("Approval ticket exceeds size limit")
    ticket = json.loads(data)
    binding(ticket)
    return ticket


def _listen_once(path, socket_gid, ledger, monitor_uid, target):
    if not path.is_absolute() or path.parent.resolve(strict=True) != path.parent:
        raise Fenced("Unsafe relay path")
    directory = path.parent.stat()
    if directory.st_uid not in (0, os.geteuid()) or directory.st_mode & 0o022:
        raise Fenced("Unsafe relay directory")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(path))
        try:
            os.chown(path, -1, socket_gid)
            path.chmod(0o660)
            listener.listen(1)
            listener.settimeout(15)
            serve_once(listener, ledger, monitor_uid, target)
        finally:
            path.unlink()


def main(argv=None):
    """Run host-owned ledger administration or serve one approved attempt."""
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--ledger", required=True, type=Path)
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("initialize")
    for action in ("quarantine", "enroll", "serve-once"):
        command = actions.add_parser(action)
        command.add_argument("target")
        if action == "enroll":
            command.add_argument("incarnation")
        if action == "serve-once":
            command.add_argument("socket", type=Path)
            command.add_argument("socket_gid", type=int)
            command.add_argument("peer_uid", type=int)
    actions.add_parser("approve").add_argument("ticket", type=Path)
    actions.add_parser("status").add_argument("approval")
    args = parser.parse_args(argv)
    if sys.platform != "linux" or os.geteuid() == 0:
        parser.error("Use a dedicated unprivileged Linux broker identity.")
    ledger = Ledger(args.ledger)
    try:
        if args.action == "initialize":
            ledger.initialize()
        elif args.action == "quarantine":
            ledger.quarantine(args.target)
        elif args.action == "enroll":
            ledger.enroll_fenced_target(args.target, args.incarnation)
        elif args.action == "approve":
            ledger.approve(load_ticket(args.ticket))
        elif args.action == "status":
            print(ledger.allocation(args.approval))
        else:
            if args.peer_uid <= 0 or args.peer_uid == os.geteuid() or args.socket_gid <= 0:
                raise Fenced("Relay requires a distinct peer identity")
            _listen_once(args.socket, args.socket_gid, ledger, args.peer_uid, args.target)
    except (Fenced, OSError, ValueError, sqlite3.Error):
        print("Handoff broker operation failed. Confirm ledger status before retrying.", file=sys.stderr)
        return 2
    return 0

"""Restricted Linux IPC for the standalone synthetic response executor."""

import json
import os
import socket
import stat
import struct
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import Event, get_ident
from time import monotonic
from typing import TYPE_CHECKING

from src.mock_response_executor import (
    LEGACY_ACTION_ID, MAX_MOCK_REQUEST_AGE, MOCK_SCOPE, ORDERED_ACTION_ID, MockAction, MockEntry, MockExecutor, MockPermit,
    canonical_mock_action,
)
from src.mock_response_lifecycle import (
    MAX_PENDING_PROPOSALS, MockJournal, MockResponseLifecycle, MockResult, MockStatus, MockTime,
)
from src.mock_response_snapshot import open_mock_journal
from src.response_policy import Attribution, DecisionReason, ResponseDecision, ResponseMode, ResponsePolicy

if TYPE_CHECKING:
    from src.synthetic_firewall import SyntheticFirewall


PROTOCOL_VERSION = 1
ORDERED_PROTOCOL_VERSION = 2
SOCKET_NAME = "mock-response.sock"
MAX_REQUEST_BYTES = 4096
MAX_RESPONSE_BYTES = 2048
CONNECTION_BACKLOG = 4
REQUEST_SECONDS = 1.0
POLL_SECONDS = 0.1
_HEADER = struct.Struct("!I")
_UCRED = struct.Struct("=iII")
_COMMON = frozenset({"version", "operation", "request_id", "action_id"})
_ACTION = frozenset({
    "decision_id", "target", "issued_at", "lifetime_seconds", "policy_version", "scope",
    "decision", "source",
})
_OPERATIONS = {
    "propose": "monitor", "status": None, "inspect": "operator", "approve": "operator",
    "reconcile": "operator", "rollback": "operator",
}


class MockIpcError(OSError):
    """The mock socket could not be opened safely."""


class _Rejected(ValueError):
    pass


@dataclass(frozen=True)
class _Request:
    operation: str
    request_id: str
    action_id: str
    action: MockAction | None = None
    version: int = PROTOCOL_VERSION


def _utc_text(value: datetime) -> str:
    return value.isoformat(timespec="microseconds")


def _action_details(action: MockAction) -> dict:
    return {
        "action_id": action.action_id, "target": action.target, "decision_id": action.decision_id,
        "issued_at": _utc_text(action.issued_at), "lifetime_seconds": action.lifetime_seconds,
        "expires_at": _utc_text(action.expires_at), "policy_version": action.policy_version,
        "scope": MOCK_SCOPE, "decision": DecisionReason.SIMULATION_ELIGIBLE.value, "source": "openssh",
    }


def _object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _integer(value: str) -> int:
    if len(value) > 19:
        raise ValueError
    return int(value)


def _reject_number(_value: str) -> None:
    raise ValueError


def _flat_json(value: str) -> bool:
    """Allow one object level before invoking the JSON decoder."""
    in_string = escaped = False
    opened = False
    for character in value:
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
        elif character == '"':
            in_string = True
        elif character == "{":
            if opened:
                return False
            opened = True
        elif character in "[]":
            return False
    return opened


def _parse_request(body: bytes, *, version: int = PROTOCOL_VERSION) -> _Request:
    try:
        if not 0 < len(body) <= MAX_REQUEST_BYTES:
            raise ValueError
        message = body.decode("utf-8")
        if not _flat_json(message):
            raise ValueError
        fields = json.loads(
            message, object_pairs_hook=_object, parse_int=_integer,
            parse_float=_reject_number, parse_constant=_reject_number,
        )
    except ValueError:
        raise _Rejected("invalid_request") from None
    if not isinstance(fields, dict) or type(fields.get("version")) is not int:
        raise _Rejected("invalid_request")
    if fields["version"] != version:
        raise _Rejected("unsupported_version")
    operation = fields.get("operation")
    if not isinstance(operation, str) or operation not in _OPERATIONS:
        raise _Rejected("unsupported_operation")
    has_action = operation in {"propose", "approve"}
    if fields.keys() != (_COMMON | _ACTION if has_action else _COMMON):
        raise _Rejected("invalid_request")
    action_id = fields["action_id"]
    if not isinstance(action_id, str):
        raise _Rejected("invalid_action")
    legacy = LEGACY_ACTION_ID.fullmatch(action_id) is not None
    allowed_legacy = legacy and (version == PROTOCOL_VERSION or not has_action)
    allowed_ordered = version == ORDERED_PROTOCOL_VERSION and ORDERED_ACTION_ID.fullmatch(action_id) is not None
    if not (allowed_legacy or allowed_ordered):
        raise _Rejected("invalid_action")
    request_id = fields["request_id"]
    if request_id != f"{operation}:{action_id}":
        raise _Rejected("invalid_request_id")
    if not has_action:
        return _Request(operation, request_id, action_id, version=version)
    if fields["scope"] != MOCK_SCOPE:
        raise _Rejected("invalid_scope")
    if fields["decision"] != DecisionReason.SIMULATION_ELIGIBLE.value or fields["source"] != "openssh":
        raise _Rejected("policy_ineligible")
    try:
        issued_at = fields["issued_at"]
        if not isinstance(issued_at, str) or len(issued_at) != 32:
            raise ValueError
        action = canonical_mock_action(MockAction(
            action_id, fields["decision_id"], fields["target"], datetime.fromisoformat(issued_at),
            fields["lifetime_seconds"], fields["policy_version"],
        ))
        if action.target != fields["target"] or _utc_text(action.issued_at) != issued_at:
            raise ValueError
    except ValueError:
        raise _Rejected("invalid_action") from None
    return _Request(operation, request_id, action_id, action, version)


def _response(
    request: _Request | None = None, *, result: MockResult | None = None, error: str | None = None,
    action: MockAction | None = None, proposed: bool = False, version: int = PROTOCOL_VERSION,
) -> bytes:
    payload: dict = {"version": request.version if request is not None else version, "mock_only": True}
    if request is not None:
        payload.update(request_id=request.request_id, action_id=request.action_id)
    if error is not None:
        payload["error"] = error
    if proposed:
        payload["status"] = "mock_proposed"
    if result is not None and request is not None:
        payload["status"] = result.status.value
        if result.reason is not None:
            payload["reason"] = result.reason
        if result.action_id is not None and result.action_id != request.action_id:
            payload["related_action_id"] = result.action_id
    if action is not None:
        payload["action"] = _action_details(action)
    body = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    if len(body) > MAX_RESPONSE_BYTES:
        raise MockIpcError("Mock response exceeds its protocol limit.")
    return _HEADER.pack(len(body)) + body


def _clock() -> MockTime:
    return MockTime(datetime.now(timezone.utc), monotonic())


def _approval_cutoff(action: MockAction) -> datetime:
    return action.issued_at + min(action.expires_at - action.issued_at, MAX_MOCK_REQUEST_AGE)


class _Service:
    def __init__(
        self, listener: socket.socket, journal: MockJournal, executor: MockExecutor,
        policy: ResponsePolicy, monitor_uid: int, operator_uid: int,
    ):
        self._listener = listener
        self._owner_thread = get_ident()
        self._journal = journal
        self._executor = executor
        self._policy = policy
        self._roles = {monitor_uid: "monitor", operator_uid: "operator"}
        self._version = ORDERED_PROTOCOL_VERSION if journal.ordered else PROTOCOL_VERSION
        self._deadline = 0.0
        self._grant_window: tuple[datetime, datetime] | None = None
        self._stop = Event()
        self._proposal_clock = _clock()
        self._lifecycle = MockResponseLifecycle(journal, executor, self._proposal_clock, may_mutate=self._may_mutate)

    def _may_mutate(self) -> bool:
        if self._stop.is_set() or monotonic() >= self._deadline:
            return False
        if self._grant_window is None:
            return True
        admitted_at, cutoff = self._grant_window
        return admitted_at <= _clock().utc < cutoff

    def _proposal_now(self, now: MockTime) -> datetime:
        # A stalled or regressed wall clock must not renew a proposal's window.
        elapsed = timedelta(seconds=now.elapsed - self._proposal_clock.elapsed)
        latest = datetime.max.replace(tzinfo=timezone.utc)
        projected = self._proposal_clock.utc + min(elapsed, latest - self._proposal_clock.utc)
        if now.utc > projected:
            self._proposal_clock = now
            return now.utc
        return projected

    def _dispatch(self, request: _Request, role: str, now: MockTime) -> bytes:
        operation, action_id, action = request.operation, request.action_id, request.action
        required_role = _OPERATIONS[operation]
        if required_role is not None and required_role != role:
            raise _Rejected("forbidden_operation")
        if not self._may_mutate():
            raise _Rejected("processing_deadline")
        proposal_now = self._proposal_now(now)
        for candidate in self._journal.proposals():
            if proposal_now >= _approval_cutoff(candidate):
                self._journal.discard_proposal(candidate.action_id)
        record = self._journal.get(action_id)
        proposal = self._journal.proposal(action_id)
        if action is not None:
            refusal = self._journal.identity_refusal(action)
            if refusal is not None:
                raise _Rejected(refusal)
            existing = record.action if record is not None else proposal
            if existing is not None and existing != action:
                raise _Rejected("conflicting_request_id")
            if record is not None or self._journal.retired(action_id):
                return _response(request, result=self._lifecycle.status(action_id))
            refusal = self._executor.action_refusal(action, now.utc)
            if refusal is not None:
                raise _Rejected(refusal)
            cutoff = _approval_cutoff(action)
            if proposal_now >= cutoff:
                raise _Rejected("stale_action")
            if self._journal.degraded:
                raise _Rejected("journal_unavailable")
            if self._policy.mode is not ResponseMode.SIMULATE or not self._policy.local_ssh_attested:
                raise _Rejected("policy_ineligible")
            if operation == "propose":
                if proposal is None:
                    try:
                        refusal = self._journal.reserve(action, now.utc)
                    except OSError:
                        return _response(request, result=MockResult(
                            MockStatus.EVIDENCE_DEGRADED, action_id, "journal_write_unconfirmed",
                        ))
                    if refusal is not None:
                        raise _Rejected(refusal)
                return self._proposed(request)
            if proposal is None:
                raise _Rejected("unknown_proposal")
            deadline = now.elapsed + (cutoff - proposal_now).total_seconds()
            return _response(request, result=self._approve(proposal, now, deadline))
        if operation in {"status", "inspect"}:
            if proposal is not None and not self._journal.degraded:
                return self._proposed(request, inspect=operation == "inspect")
            return _response(
                request, result=self._lifecycle.status(action_id),
                action=record.action if operation == "inspect" and record else None,
            )
        if operation == "reconcile":
            return _response(request, result=self._lifecycle.reconcile(action_id, now))
        return _response(request, result=self._lifecycle.rollback(action_id, now))

    def _proposed(self, request: _Request, *, inspect: bool = False) -> bytes:
        action = self._journal.proposal(request.action_id) if inspect else None
        return _response(request, action=action, proposed=True)

    def _approve(self, action: MockAction, now: MockTime, proposal_deadline: float) -> MockResult:
        decision = ResponseDecision(
            self._policy.mode, Attribution.OPERATOR_ATTESTED, DecisionReason.SIMULATION_ELIGIBLE,
            action.target,
        )
        permit = MockPermit(action, _approval_cutoff(action))
        self._deadline = min(self._deadline, proposal_deadline)
        # Only the OS-authenticated operator dispatch can enter this scope.
        self._grant_window = (now.utc, permit.valid_until)
        try:
            with self._executor.one_use_permit(permit):
                return self._lifecycle.submit(action, decision, now)
        finally:
            self._journal.discard_proposal(action.action_id)
            self._grant_window = None

    def _handle(self, connection: socket.socket, deadline: float) -> None:
        request = None
        try:
            try:
                peer = _peer_credentials(connection)
                role = self._roles.get(peer[1])
                if role is None:
                    raise _Rejected("unauthorized_peer")
                request = _parse_request(_read_frame(connection, deadline), version=self._version)
                self._deadline = deadline
                reply = self._dispatch(request, role, _clock())
            except _Rejected as error:
                reply = _response(request, error=str(error), version=self._version)
            connection.settimeout(_remaining(deadline))
            connection.sendall(reply)
        except OSError:
            # A closed or timed-out reply channel cannot undo durable admission.
            return

    def serve(self, stop: Event) -> None:
        """Serve in the opening thread until the caller requests controlled shutdown."""
        if get_ident() != self._owner_thread:
            raise MockIpcError("Mock IPC must serve in its opening thread.")
        self._stop = stop
        while not stop.is_set():
            self._deadline = monotonic() + POLL_SECONDS
            self._lifecycle.expire_due(_clock())
            try:
                connection, _ = self._listener.accept()
            except TimeoutError:
                continue
            with connection:
                if not stop.is_set():
                    self._handle(connection, monotonic() + REQUEST_SECONDS)


def _remaining(deadline: float) -> float:
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise TimeoutError
    return remaining


def _read_exact(connection: socket.socket, size: int, deadline: float) -> bytes:
    data = bytearray()
    while len(data) < size:
        connection.settimeout(_remaining(deadline))
        chunk = connection.recv(size - len(data))
        if not chunk:
            raise _Rejected("invalid_frame")
        data.extend(chunk)
    return bytes(data)


def _read_frame(connection: socket.socket, deadline: float) -> bytes:
    size, = _HEADER.unpack(_read_exact(connection, _HEADER.size, deadline))
    if not 0 < size <= MAX_REQUEST_BYTES:
        raise _Rejected("invalid_frame_size")
    body = _read_exact(connection, size, deadline)
    connection.settimeout(_remaining(deadline))
    if connection.recv(1):
        raise _Rejected("invalid_frame")
    return body


def _peer_credentials(connection: socket.socket) -> tuple[int, int, int]:
    try:
        identity = _UCRED.unpack(connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _UCRED.size))
    except (OSError, struct.error):
        raise _Rejected("unauthorized_peer") from None
    if identity[0] <= 0:
        raise _Rejected("unauthorized_peer")
    return identity


def _trusted_directory(directory: Path, service_uid: int) -> os.stat_result:
    if not directory.is_absolute() or ".." in directory.parts:
        raise MockIpcError("Mock IPC requires absolute, trusted directories.")
    for path in (*reversed(directory.parents), directory):
        info = path.lstat()
        final = path == directory
        owned = info.st_uid == service_uid if final else info.st_uid in {0, service_uid}
        sticky_ancestor = not final and info.st_uid == 0 and bool(info.st_mode & stat.S_ISVTX)
        if (
            not stat.S_ISDIR(info.st_mode) or not owned
            or (info.st_mode & 0o022 and not sticky_ancestor)
        ):
            raise MockIpcError("Mock IPC directory ownership or permissions are unsafe.")
    return info


@contextmanager
def _listener_at(directory: Path, expected: os.stat_result) -> Iterator[socket.socket]:
    path = directory / SOCKET_NAME
    encoded_path = os.fsencode(path)
    if b"\x00" in encoded_path or len(encoded_path) > 107:
        raise MockIpcError("Mock IPC socket path is invalid.")
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    created = None
    try:
        if not os.path.samestat(expected, os.fstat(fd)):
            raise MockIpcError("Mock IPC directory changed.")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            # bind refuses occupied names, including stale sockets and symlinks.
            listener.bind(encoded_path)
            created = os.stat(SOCKET_NAME, dir_fd=fd, follow_symlinks=False)
            if not stat.S_ISSOCK(created.st_mode) or created.st_uid != expected.st_uid or created.st_nlink != 1:
                created = None
                raise MockIpcError("Mock IPC socket changed.")
            os.chmod(SOCKET_NAME, 0o660, dir_fd=fd)
            if not os.path.samestat(created, path.lstat()):
                raise MockIpcError("Mock IPC socket changed.")
            listener.listen(CONNECTION_BACKLOG)
            listener.settimeout(POLL_SECONDS)
            yield listener
    finally:
        try:
            if created is not None:
                current = os.stat(SOCKET_NAME, dir_fd=fd, follow_symlinks=False)
                if os.path.samestat(created, current):
                    os.unlink(SOCKET_NAME, dir_fd=fd)
        except FileNotFoundError:
            pass
        finally:
            os.close(fd)


@contextmanager
def open_mock_ipc(
    runtime_directory: Path, state_directory: Path, generation: str, *,
    monitor_uid: int, operator_uid: int, policy: ResponsePolicy = ResponsePolicy(),
    entries: tuple[MockEntry, ...] = (), initialize: bool = False, ordered: bool = False,
    synthetic_firewall: "SyntheticFirewall | None" = None,
) -> Iterator[_Service]:
    """Open the standalone Linux mock endpoint and its exclusive recovery journal."""
    if sys.platform != "linux" or not hasattr(socket, "SO_PEERCRED"):
        raise MockIpcError("Mock IPC requires Linux peer credentials.")
    service_uid = os.geteuid()
    if service_uid == 0:
        raise MockIpcError("Mock IPC requires an unprivileged service identity.")
    if (
        any(type(uid) is not int or not 1 <= uid < 2**32 - 1 for uid in (monitor_uid, operator_uid))
        or monitor_uid == operator_uid
    ):
        raise MockIpcError("Mock IPC requires distinct unprivileged role UIDs.")
    if synthetic_firewall is not None and (not ordered or entries):
        raise MockIpcError("A structured fixture requires ordered mock IPC and owns its inventory.")
    try:
        runtime_info = _trusted_directory(runtime_directory, service_uid)
        state_info = _trusted_directory(state_directory, service_uid)
        if os.path.samestat(runtime_info, state_info):
            raise MockIpcError("Mock IPC requires separate runtime and recovery directories.")
        if synthetic_firewall is None:
            executor = MockExecutor(entries=entries, protected_networks=policy.protected_networks)
        else:
            from src.synthetic_firewall import StructuredMockExecutor, SyntheticFirewall

            if not isinstance(synthetic_firewall, SyntheticFirewall) or synthetic_firewall.scope.generation != generation:
                raise MockIpcError("Structured fixture does not match the journal generation.")
        with _listener_at(runtime_directory, runtime_info) as listener:
            with open_mock_journal(state_directory, generation, initialize=initialize, ordered=ordered) as journal:
                if synthetic_firewall is not None:
                    executor = StructuredMockExecutor(
                        journal, synthetic_firewall, protected_networks=policy.protected_networks, clock=lambda: _clock().utc,
                    )
                yield _Service(listener, journal, executor, policy, monitor_uid, operator_uid)
    except MockIpcError:
        raise
    except OSError:
        raise MockIpcError("Mock IPC socket or recovery state is unavailable.") from None

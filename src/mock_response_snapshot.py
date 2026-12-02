import json
import os
import re
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from threading import get_ident

from src.delivery_lock import DeliveryBusyError, DeliveryLockError, delivery_lock
from src.mock_response_executor import MAX_MOCK_RECORDS, MockAction, MockPermit, is_utc
from src.mock_response_lifecycle import MockJournal, MockRecord, MockStatus, validate_mock_record
from src.response_policy import POLICY_VERSION


SNAPSHOT_VERSION = 1
MAX_SNAPSHOT_BYTES = 128 * 1024
SNAPSHOT_NAME = "mock-response.snapshot.json"
TEMP_NAME = "mock-response.snapshot.tmp"
LOCK_NAME = "mock-response.snapshot.lock"


class MockSnapshotError(OSError):
    """Local mock recovery state is unavailable or cannot be trusted."""


def _json_bytes(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def _strict_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate snapshot field.")
        result[key] = value
    return result


def _bounded_int(value: str) -> int:
    if len(value) > 19:
        raise ValueError("Snapshot integer is out of range.")
    return int(value)


def _reject_number(_: str) -> None:
    raise ValueError("Unsupported snapshot number.")


def _fields(value: object, *keys: str) -> dict:
    if not isinstance(value, dict) or value.keys() != set(keys):
        raise ValueError("Invalid snapshot fields.")
    return value


def _utc_text(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds")


def _utc_value(value: object) -> datetime:
    if not isinstance(value, str) or len(value) != 32:
        raise ValueError("Invalid snapshot timestamp.")
    instant = datetime.fromisoformat(value)
    if not is_utc(instant) or _utc_text(instant) != value:
        raise ValueError("Invalid snapshot timestamp.")
    return instant


def _encode_record(record: MockRecord) -> dict:
    if record.permit is None or record.admitted_at is None:
        raise ValueError("Missing consumed mock permit.")
    action = record.action
    return {
        "action_id": action.action_id, "decision_id": action.decision_id,
        "target": action.target, "kind": action.kind, "policy_version": action.policy_version,
        "issued_at": _utc_text(action.issued_at), "lifetime_seconds": action.lifetime_seconds,
        "expires_at": _utc_text(action.expires_at), "admitted_at": _utc_text(record.admitted_at),
        "permit_scope": record.permit.scope, "permit_valid_until": _utc_text(record.permit.valid_until),
        "status": record.status.value, "updated_at": _utc_text(record.updated_at),
        "removal_outcome": record.removal_outcome.value if record.removal_outcome else None,
    }


def _decode_record(value: object) -> MockRecord:
    row = _fields(
        value, "action_id", "decision_id", "target", "kind", "policy_version", "issued_at",
        "lifetime_seconds", "expires_at", "admitted_at", "permit_scope", "permit_valid_until",
        "status", "updated_at", "removal_outcome",
    )
    action = MockAction(
        row["action_id"], row["decision_id"], row["target"], _utc_value(row["issued_at"]),
        row["lifetime_seconds"], row["policy_version"], row["kind"],
    )
    removal = row["removal_outcome"]
    record = MockRecord(
        action, MockStatus(row["status"]), _utc_value(row["updated_at"]),
        MockStatus(removal) if removal is not None else None,
        MockPermit(action, _utc_value(row["permit_valid_until"]), row["permit_scope"]),
        _utc_value(row["admitted_at"]),
    )
    validate_mock_record(record)
    if _utc_value(row["expires_at"]) != action.expires_at:
        raise ValueError("Invalid snapshot deadline.")
    return record


def _validate_records(records: tuple[MockRecord, ...]) -> None:
    if len(records) > MAX_MOCK_RECORDS:
        raise ValueError("Mock snapshot capacity exceeded.")
    action_ids: set[str] = set()
    decision_ids: set[int] = set()
    by_target: dict[str, MockRecord] = {}
    latest_admission: datetime | None = None
    for record in records:
        validate_mock_record(record)
        action = record.action
        previous = by_target.get(action.target)
        if (
            record.permit is None or record.admitted_at is None
            or action.action_id in action_ids or action.decision_id in decision_ids
            or (latest_admission is not None and record.admitted_at < latest_admission)
            or (previous is not None and (not previous.terminal or action.issued_at <= previous.updated_at))
        ):
            raise ValueError("Inconsistent mock snapshot history.")
        action_ids.add(action.action_id)
        decision_ids.add(action.decision_id)
        by_target[action.target] = record
        latest_admission = record.admitted_at


def _encode_snapshot(generation: str, records: tuple[MockRecord, ...]) -> bytes:
    _validate_records(records)
    payload = {
        "version": SNAPSHOT_VERSION, "generation": generation, "policy_version": POLICY_VERSION,
        "records": [_encode_record(record) for record in records],
    }
    image = _json_bytes({"payload": payload, "sha256": sha256(_json_bytes(payload)).hexdigest()})
    if len(image) > MAX_SNAPSHOT_BYTES:
        raise ValueError("Mock snapshot size exceeded.")
    return image


def _decode_snapshot(image: bytes, generation: str) -> tuple[MockRecord, ...]:
    try:
        envelope = _fields(json.loads(
            image.decode("utf-8"), object_pairs_hook=_strict_object, parse_int=_bounded_int,
            parse_float=_reject_number, parse_constant=_reject_number,
        ), "payload", "sha256")
        payload = _fields(envelope["payload"], "version", "generation", "policy_version", "records")
        if (
            type(payload["version"]) is not int or payload["version"] != SNAPSHOT_VERSION
            or type(payload["policy_version"]) is not int or payload["policy_version"] != POLICY_VERSION
        ):
            raise MockSnapshotError("Unsupported mock snapshot version.")
        if payload["generation"] != generation:
            raise MockSnapshotError("Mock snapshot generation does not match.")
        if envelope["sha256"] != sha256(_json_bytes(payload)).hexdigest():
            raise ValueError("Invalid mock snapshot digest.")
        rows = payload["records"]
        if not isinstance(rows, list) or len(rows) > MAX_MOCK_RECORDS:
            raise ValueError("Invalid mock snapshot size.")
        records = tuple(_decode_record(row) for row in rows)
        _validate_records(records)
        return records
    except (ValueError, TypeError, RecursionError, OverflowError):
        raise MockSnapshotError("Malformed or inconsistent mock snapshot.") from None


def _lstat(path: Path) -> os.stat_result | None:
    try:
        return path.lstat()
    except FileNotFoundError:
        return None


def _private(info: os.stat_result) -> bool:
    if getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        return False
    return os.name != "posix" or (info.st_uid == os.geteuid() and not info.st_mode & 0o077)


def _directory_info(directory: Path) -> os.stat_result:
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or not _private(info):
        raise MockSnapshotError("Mock snapshot requires a private local directory.")
    return info


def _check_file(info: os.stat_result) -> None:
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not _private(info):
        raise MockSnapshotError("Mock snapshot files must be private regular files without links.")


def _read_image(path: Path) -> bytes:
    before = path.lstat()
    _check_file(before)
    if not 0 < before.st_size <= MAX_SNAPSHOT_BYTES:
        raise MockSnapshotError("Mock snapshot size is invalid.")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    flags |= getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        _check_file(opened)
        if not os.path.samestat(before, opened):
            raise MockSnapshotError("Mock snapshot changed while opening.")
        image = stream.read(MAX_SNAPSHOT_BYTES + 1)
    if not 0 < len(image) <= MAX_SNAPSHOT_BYTES:
        raise MockSnapshotError("Mock snapshot size is invalid.")
    return image


def _sync_directory(directory: Path, expected: os.stat_result) -> None:
    if os.name == "posix":
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            if not os.path.samestat(expected, os.fstat(fd)):
                raise MockSnapshotError("Mock snapshot directory changed.")
            os.fsync(fd)
        finally:
            os.close(fd)


def _replace_image(directory: Path, expected: os.stat_result, image: bytes) -> None:
    temporary = directory / TEMP_NAME
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(temporary, flags, 0o600), "wb") as stream:
        if stream.write(image) != len(image):
            raise MockSnapshotError("Mock snapshot write was incomplete.")
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, directory / SNAPSHOT_NAME)
    _sync_directory(directory, expected)


class _DurableMockJournal(MockJournal):
    def __init__(self, directory: Path, expected: os.stat_result, generation: str, *, initialize: bool):
        super().__init__()
        self._directory = directory
        self._expected = expected
        self._generation = generation
        self._owner_thread = get_ident()
        self._closed = False
        self._failed = False
        path = directory / SNAPSHOT_NAME
        self._stale = _lstat(directory / TEMP_NAME) is not None
        if initialize:
            if self._stale or _lstat(path) is not None:
                raise MockSnapshotError("Mock snapshot initialization requires unused state.")
            self._image = _encode_snapshot(generation, ())
            _replace_image(directory, expected, self._image)
        else:
            self._image = _read_image(path)
            records = _decode_snapshot(self._image, generation)
            _sync_directory(directory, expected)
            self._records = {record.action.action_id: record for record in records}

    @property
    def degraded(self) -> bool:
        return self._closed or self._failed or self._stale or self._owner_thread != get_ident()

    def close(self) -> None:
        self._closed = True

    def _commit(self, record: MockRecord) -> None:
        if self.degraded:
            raise MockSnapshotError("Mock snapshot journal is unavailable.")
        records = self._records | {record.action.action_id: record}
        image = _encode_snapshot(self._generation, tuple(records.values()))
        try:
            if not os.path.samestat(self._expected, _directory_info(self._directory)):
                raise MockSnapshotError("Mock snapshot directory changed.")
            if _read_image(self._directory / SNAPSHOT_NAME) != self._image:
                raise MockSnapshotError("Mock snapshot changed outside its writer.")
            _replace_image(self._directory, self._expected, image)
        except OSError:
            self._failed = True
            raise MockSnapshotError("Mock snapshot commit could not be confirmed.") from None
        self._image = image
        self._records = records


@contextmanager
def open_mock_journal(directory: Path, generation: str, *, initialize: bool = False) -> Iterator[MockJournal]:
    """Open one synthetic recovery journal in a trusted, dedicated local directory."""
    if not isinstance(generation, str) or re.fullmatch(r"[a-f0-9]{32}", generation) is None:
        raise MockSnapshotError("Invalid mock snapshot generation.")
    directory = directory.absolute()
    try:
        expected = _directory_info(directory)
    except OSError:
        raise MockSnapshotError("Mock snapshot requires a private local directory.") from None
    lock_path = directory / LOCK_NAME
    try:
        with delivery_lock(lock_path):
            try:
                _check_file(lock_path.lstat())
                if not os.path.samestat(expected, _directory_info(directory)):
                    raise MockSnapshotError("Mock snapshot directory changed.")
                journal = _DurableMockJournal(directory, expected, generation, initialize=initialize)
            except MockSnapshotError:
                raise
            except OSError:
                raise MockSnapshotError("Mock snapshot could not be opened safely.") from None
            try:
                yield journal
            finally:
                journal.close()
    except (DeliveryBusyError, DeliveryLockError):
        raise MockSnapshotError("Mock snapshot writer is unavailable.") from None

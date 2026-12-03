import json
import os
import stat
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from threading import get_ident

from src.delivery_lock import DeliveryBusyError, DeliveryLockError, delivery_lock
from src.mock_response_executor import (
    LEGACY_ACTION_ID, MAX_MOCK_DECISION_ID, MAX_MOCK_RECORDS, MAX_MOCK_REQUEST_AGE, ORDERED_ACTION_ID,
    MockAction, MockMatch, MockPermit, canonical_mock_action, is_utc, ordered_action_id,
)
from src.mock_response_lifecycle import MAX_PENDING_PROPOSALS, MockJournal, MockRecord, MockStatus, validate_mock_record
from src.response_policy import POLICY_VERSION


LEGACY_SNAPSHOT_VERSION = 1
SNAPSHOT_VERSION = 2
MAX_SNAPSHOT_BYTES = 128 * 1024
MAX_COMPACTION_BATCH = 16
SNAPSHOT_NAME = "mock-response.snapshot.json"
TEMP_NAME = "mock-response.snapshot.tmp"
LOCK_NAME = "mock-response.snapshot.lock"


class MockSnapshotError(OSError):
    """Local mock recovery state is unavailable or cannot be trusted."""


@dataclass(frozen=True)
class _ReplayState:
    reserved_through: int = 0
    clock_floor: datetime | None = None
    legacy_ids: tuple[str, ...] = ()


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


def _validate_replay(
    replay: _ReplayState | None, records: tuple[MockRecord, ...], generation: str,
) -> None:
    if replay is None:
        if any(LEGACY_ACTION_ID.fullmatch(record.action.action_id) is None for record in records):
            raise ValueError("Invalid legacy snapshot identity.")
        return
    if (
        type(replay.reserved_through) is not int
        or not len(replay.legacy_ids) <= replay.reserved_through <= MAX_MOCK_DECISION_ID
        or len(replay.legacy_ids) > MAX_MOCK_RECORDS
        or any(not isinstance(value, str) or not LEGACY_ACTION_ID.fullmatch(value) for value in replay.legacy_ids)
        or tuple(sorted(set(replay.legacy_ids))) != replay.legacy_ids
        or (replay.reserved_through == 0) != (replay.clock_floor is None)
    ):
        raise ValueError("Invalid snapshot replay state.")
    for record in records:
        action = record.action
        if (
            replay.clock_floor is None or replay.clock_floor < record.updated_at
            or action.decision_id > replay.reserved_through
            or (
                action.action_id not in replay.legacy_ids
                and action.action_id != ordered_action_id(generation, action.decision_id)
            )
        ):
            raise ValueError("Mock record is outside the snapshot replay state.")


def _encode_snapshot(
    generation: str, records: tuple[MockRecord, ...], replay: _ReplayState | None,
) -> bytes:
    _validate_records(records)
    _validate_replay(replay, records, generation)
    payload = {
        "version": SNAPSHOT_VERSION if replay is not None else LEGACY_SNAPSHOT_VERSION,
        "generation": generation, "policy_version": POLICY_VERSION,
        "records": [_encode_record(record) for record in records],
    }
    if replay is not None:
        payload["replay"] = {
            "reserved_through": replay.reserved_through,
            "clock_floor": _utc_text(replay.clock_floor) if replay.clock_floor is not None else None,
            "legacy_ids": list(replay.legacy_ids),
        }
    image = _json_bytes({"payload": payload, "sha256": sha256(_json_bytes(payload)).hexdigest()})
    if len(image) > MAX_SNAPSHOT_BYTES:
        raise ValueError("Mock snapshot size exceeded.")
    return image


def _decode_snapshot(
    image: bytes, generation: str, version: int,
) -> tuple[tuple[MockRecord, ...], _ReplayState | None]:
    try:
        envelope = _fields(json.loads(
            image.decode("utf-8"), object_pairs_hook=_strict_object, parse_int=_bounded_int,
            parse_float=_reject_number, parse_constant=_reject_number,
        ), "payload", "sha256")
        keys = ("version", "generation", "policy_version", "records")
        if version == SNAPSHOT_VERSION:
            keys += ("replay",)
        payload = _fields(envelope["payload"], *keys)
        if (
            type(payload["version"]) is not int or payload["version"] != version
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
        replay = None
        if version == SNAPSHOT_VERSION:
            fields = _fields(payload["replay"], "reserved_through", "clock_floor", "legacy_ids")
            legacy = fields["legacy_ids"]
            if not isinstance(legacy, list) or len(legacy) > MAX_MOCK_RECORDS:
                raise ValueError("Invalid legacy identity list.")
            floor = fields["clock_floor"]
            replay = _ReplayState(
                fields["reserved_through"], _utc_value(floor) if floor is not None else None, tuple(legacy),
            )
        _validate_replay(replay, records, generation)
        return records, replay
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
    def __init__(
        self, directory: Path, expected: os.stat_result, generation: str, *,
        initialize: bool, ordered: bool, migrate: bool,
    ):
        super().__init__()
        self._directory = directory
        self._expected = expected
        self._generation = generation
        self._owner_thread = get_ident()
        self._closed = False
        self._failed = False
        self.ordered = ordered
        self._replay = _ReplayState() if ordered else None
        path = directory / SNAPSHOT_NAME
        self._stale = _lstat(directory / TEMP_NAME) is not None
        if initialize:
            if self._stale or _lstat(path) is not None:
                raise MockSnapshotError("Mock snapshot initialization requires unused state.")
            self._image = _encode_snapshot(generation, (), self._replay)
            _replace_image(directory, expected, self._image)
        else:
            self._image = _read_image(path)
            version = SNAPSHOT_VERSION if ordered and not migrate else LEGACY_SNAPSHOT_VERSION
            records, self._replay = _decode_snapshot(self._image, generation, version)
            _sync_directory(directory, expected)
            self._records = {record.action.action_id: record for record in records}
            if migrate:
                self._migrate(records)

    @property
    def degraded(self) -> bool:
        return self._closed or self._failed or self._stale or self._owner_thread != get_ident()

    @property
    def clock_floor(self) -> datetime | None:
        return self._replay.clock_floor if self._replay is not None else None

    def close(self) -> None:
        self._closed = True
        self._proposals.clear()

    def _migrate(self, records: tuple[MockRecord, ...]) -> None:
        replay = _ReplayState(
            max((record.action.decision_id for record in records), default=0),
            max((record.updated_at for record in records), default=None),
            tuple(sorted(record.action.action_id for record in records)),
        )
        self._publish(self._records, replay)

    def identity_refusal(self, action: MockAction) -> str | None:
        if not self.ordered:
            return super().identity_refusal(action)
        if action.action_id != ordered_action_id(self._generation, action.decision_id):
            return "invalid_action_id"
        return None

    def retired(self, action_id: str) -> bool:
        replay = self._replay
        if replay is None or action_id in self._records or action_id in self._proposals:
            return False
        if action_id in replay.legacy_ids:
            return True
        identity = ORDERED_ACTION_ID.fullmatch(action_id)
        return bool(identity and identity[1] == self._generation and int(identity[2], 16) <= replay.reserved_through)

    def reserve(self, action: MockAction, now: datetime) -> str | None:
        if self.degraded:
            raise MockSnapshotError("Mock snapshot journal is unavailable.")
        replay = self._replay
        if replay is None:
            return super().reserve(action, now)
        try:
            if canonical_mock_action(action) != action:
                return "invalid_action"
        except ValueError:
            return "invalid_action"
        refusal = self.identity_refusal(action)
        if refusal is not None:
            return refusal
        duplicate = self.proposal(action.action_id) == action
        if action.decision_id <= replay.reserved_through and not duplicate:
            return "decision_sequence_retired"
        if not is_utc(now) or (replay.clock_floor is not None and now < replay.clock_floor):
            return "utc_clock_regressed"
        if not action.issued_at <= now < action.expires_at or now - action.issued_at >= MAX_MOCK_REQUEST_AGE:
            if duplicate:
                self.discard_proposal(action.action_id)
            return "stale_action"
        if duplicate:
            return None
        if len(self._proposals) >= MAX_PENDING_PROPOSALS:
            return "proposal_capacity"
        self._publish(self._records, replace(replay, reserved_through=action.decision_id, clock_floor=now))
        self._proposals[action.action_id] = action
        return None

    def admission_refusal(self, action: MockAction) -> str | None:
        refusal = self.identity_refusal(action)
        if self.ordered and refusal is None and self.proposal(action.action_id) != action:
            return "action_not_reserved"
        return refusal

    def compact(self, now: datetime, inspect: Callable[[MockAction], MockMatch]) -> int:
        replay = self._replay
        if replay is None:
            return 0
        if self.degraded:
            raise MockSnapshotError("Mock snapshot journal is unavailable.")
        if not is_utc(now) or (replay.clock_floor is not None and now < replay.clock_floor):
            return 0
        retired: set[str] = set()
        for record in sorted(self._records.values(), key=lambda item: item.updated_at):
            if (
                record.terminal and now - record.updated_at >= MAX_MOCK_REQUEST_AGE
                and inspect(record.action) is MockMatch.ABSENT
            ):
                retired.add(record.action.action_id)
                if len(retired) == MAX_COMPACTION_BATCH:
                    break
        if retired:
            records = {key: record for key, record in self._records.items() if key not in retired}
            self._publish(records, replace(replay, clock_floor=now))
        return len(retired)

    def _commit(self, record: MockRecord) -> None:
        action_id = record.action.action_id
        replay = self._replay
        if replay is not None:
            if action_id not in self._records and replay.clock_floor is not None and record.updated_at < replay.clock_floor:
                raise MockSnapshotError("Mock admission clock is behind its snapshot.")
            floor = max(replay.clock_floor or record.updated_at, record.updated_at)
            replay = replace(replay, clock_floor=floor)
        self._publish(self._records | {action_id: record}, replay)
        self.discard_proposal(action_id)

    def _publish(self, records: dict[str, MockRecord], replay: _ReplayState | None) -> None:
        if self.degraded:
            raise MockSnapshotError("Mock snapshot journal is unavailable.")
        image = _encode_snapshot(self._generation, tuple(records.values()), replay)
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
        self._replay = replay


@contextmanager
def open_mock_journal(
    directory: Path, generation: str, *, initialize: bool = False, ordered: bool = False, migrate: bool = False,
) -> Iterator[MockJournal]:
    """Open one synthetic recovery journal in a trusted, dedicated local directory."""
    if not isinstance(generation, str) or LEGACY_ACTION_ID.fullmatch(generation) is None:
        raise MockSnapshotError("Invalid mock snapshot generation.")
    if migrate and (initialize or not ordered):
        raise MockSnapshotError("Mock migration requires an existing legacy snapshot and ordered mode.")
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
                journal = _DurableMockJournal(
                    directory, expected, generation, initialize=initialize, ordered=ordered, migrate=migrate,
                )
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

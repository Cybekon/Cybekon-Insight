"""Narrow JSON projection and readback contract for the synthetic firewall."""

import json
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from ipaddress import IPv4Network, IPv6Network, ip_address
from math import floor

from src.addresses import canonical_address
from src.mock_response_executor import (
    LEGACY_ACTION_ID, MAX_MOCK_LIFETIME_SECONDS, MAX_MOCK_RECORDS, MOCK_ACTION_KIND, MOCK_SCOPE,
    ORDERED_ACTION_ID, MockAction, MockEntry, MockMatch, is_utc, match_mock_entries,
    ordered_action_id, valid_mock_permit,
)
from src.mock_response_lifecycle import MockRecord, MockStatus, validate_mock_record
from src.response_policy import is_protected_address


TABLE = "cybekon_insight"
FAMILY = "inet"
ADDRESS_SETS = {4: ("ssh_ipv4", "ipv4_addr"), 6: ("ssh_ipv6", "ipv6_addr")}
MAX_OBSERVATION_BYTES = 16 * 1024
MAX_RECEIPT_BYTES = 512
MAX_REVISION = 2**31 - 1
_FIXTURE_VERSION = 1
_MARKER = "cybekon-mock"


class FirewallJsonError(ValueError):
    """The structured mock request or readback could not be verified."""


def _object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _integer(value: str) -> int:
    if len(value) > 10:
        raise ValueError
    return int(value)


def _reject_number(_value: str) -> None:
    raise ValueError


def _check_depth(text: str) -> None:
    depth = 0
    in_string = escaped = False
    for character in text:
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
        elif character == '"':
            in_string = True
        elif character in "{[":
            depth += 1
            if depth > 8:
                raise ValueError
        elif character in "}]":
            depth -= 1
            if depth < 0:
                raise ValueError


def _decode(raw: bytes, limit: int) -> object:
    if type(raw) is not bytes or not 0 < len(raw) <= limit:
        raise FirewallJsonError("Invalid synthetic JSON size.")
    try:
        text = raw.decode("utf-8")
        _check_depth(text)
        return json.loads(
            text, object_pairs_hook=_object, parse_int=_integer,
            parse_float=_reject_number, parse_constant=_reject_number,
        )
    except ValueError:
        raise FirewallJsonError("Invalid synthetic JSON.") from None


def _fields(value: object, *keys: str) -> dict:
    if type(value) is not dict or value.keys() != set(keys):
        raise FirewallJsonError("Unexpected synthetic JSON fields.")
    return value


def json_bytes(value: object) -> bytes:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def utc_text(value: datetime) -> str:
    return value.isoformat(timespec="microseconds")


def _utc_value(value: str) -> datetime:
    try:
        instant = datetime.fromisoformat(value)
    except ValueError:
        raise FirewallJsonError("Invalid synthetic timestamp.") from None
    if not is_utc(instant) or utc_text(instant) != value:
        raise FirewallJsonError("Invalid synthetic timestamp.")
    return instant


@dataclass(frozen=True)
class SyntheticScope:
    generation: str
    instance: str

    def __post_init__(self) -> None:
        for value in (self.generation, self.instance):
            if not isinstance(value, str) or LEGACY_ACTION_ID.fullmatch(value) is None:
                raise FirewallJsonError("Invalid synthetic scope identity.")

    def metadata(self, revision: int, now: datetime) -> dict:
        return {
            "version": _FIXTURE_VERSION, "generation": self.generation, "instance": self.instance,
            "revision": revision, "observed_at": utc_text(now),
        }


@dataclass(frozen=True)
class ObservedElement:
    entry: MockEntry
    timeout_seconds: int


@dataclass(frozen=True)
class FirewallObservation:
    scope: SyntheticScope
    revision: int
    sampled_at: datetime
    elements: tuple[ObservedElement, ...]

    @property
    def entries(self) -> tuple[MockEntry, ...]:
        return tuple(element.entry for element in self.elements)

    def match(self, action: MockAction) -> MockMatch:
        match = match_mock_entries(self.entries, action)
        if match is MockMatch.EXACT and any(
            element.entry.action_id == action.action_id and element.timeout_seconds > action.lifetime_seconds
            for element in self.elements
        ):
            return MockMatch.CONFLICT
        return match


def element_comment(entry: MockEntry) -> str:
    return f"{_MARKER}|{entry.action_id}|{utc_text(entry.expires_at)}"


def _entry(raw: object, family: int, scope: SyntheticScope, now: datetime) -> ObservedElement:
    element = _fields(_fields(raw, "elem")["elem"], "val", "comment", "timeout", "expires")
    target, comment = element["val"], element["comment"]
    if (
        not isinstance(target, str) or len(target) > 45
        or canonical_address(target) != target or ip_address(target).version != family
        or not isinstance(comment, str) or len(comment) > 100
    ):
        raise FirewallJsonError("Invalid synthetic element.")
    parts = comment.split("|")
    if len(parts) != 3 or parts[0] != _MARKER:
        raise FirewallJsonError("Unverified synthetic element owner.")
    identity = ORDERED_ACTION_ID.fullmatch(parts[1])
    if identity is None or identity[1] != scope.generation:
        raise FirewallJsonError("Unverified synthetic element generation.")
    deadline = _utc_value(parts[2])
    budget = (deadline - now).total_seconds()
    timeout, remaining = element["timeout"], element["expires"]
    if (
        not 0 < budget <= MAX_MOCK_LIFETIME_SECONDS
        or type(timeout) is not int or type(remaining) is not int
        or not 1 <= timeout <= MAX_MOCK_LIFETIME_SECONDS or not 0 <= remaining <= timeout
        or not floor(budget) - 1 <= remaining <= floor(budget)
    ):
        raise FirewallJsonError("Unverified synthetic element lifetime.")
    return ObservedElement(MockEntry(MOCK_SCOPE, parts[1], MOCK_ACTION_KIND, target, deadline), timeout)


def parse_observation(raw: bytes, scope: SyntheticScope, now: datetime) -> FirewallObservation:
    """Validate a complete paired-set fixture sampled at the caller's UTC time."""
    if not is_utc(now):
        raise FirewallJsonError("Invalid synthetic observation time.")
    envelope = _fields(_decode(raw, MAX_OBSERVATION_BYTES), "synthetic", "nftables")
    metadata = _fields(envelope["synthetic"], "version", "generation", "instance", "revision", "observed_at")
    revision = metadata["revision"]
    if (
        type(revision) is not int or not 0 <= revision <= MAX_REVISION
        or type(metadata["version"]) is not int or metadata != scope.metadata(revision, now)
    ):
        raise FirewallJsonError("Unverified synthetic scope or observation time.")
    sets = envelope["nftables"]
    if type(sets) is not list or len(sets) != len(ADDRESS_SETS):
        raise FirewallJsonError("Incomplete synthetic owned sets.")
    elements_seen: list[ObservedElement] = []
    seen: set[str] = set()
    for raw_set in sets:
        item = _fields(_fields(raw_set, "set")["set"], "family", "table", "name", "type", "flags", "elem")
        name, elements = item["name"], item["elem"]
        family = next((version for version, pair in ADDRESS_SETS.items() if pair == (name, item["type"])), None)
        if (
            family is None or name in seen or item["family"] != FAMILY or item["table"] != TABLE
            or item["flags"] != ["timeout"] or type(elements) is not list
            or len(elements_seen) + len(elements) > MAX_MOCK_RECORDS
        ):
            raise FirewallJsonError("Unverified synthetic set.")
        seen.add(name)
        elements_seen.extend(_entry(element, family, scope, now) for element in elements)
    entries = [element.entry for element in elements_seen]
    if len({entry.action_id for entry in entries}) != len(entries) or len({entry.target for entry in entries}) != len(entries):
        raise FirewallJsonError("Conflicting synthetic elements.")
    return FirewallObservation(scope, revision, now, tuple(elements_seen))


def observation_request() -> bytes:
    """Project a read of the two expected sets."""
    return json_bytes({"nftables": [
        {"list": {"set": {"family": FAMILY, "table": TABLE, "name": name}}}
        for name, _ in ADDRESS_SETS.values()
    ]})


class MutationKind(str, Enum):
    ADD = "add"
    REMOVE = "delete"


@dataclass(frozen=True)
class FirewallMutation:
    kind: MutationKind
    scope: SyntheticScope
    expected_revision: int
    entry: MockEntry
    timeout_seconds: int | None

    def __post_init__(self) -> None:
        entry = self.entry
        if (
            not isinstance(self.kind, MutationKind) or not isinstance(self.scope, SyntheticScope)
            or type(self.expected_revision) is not int or not 0 <= self.expected_revision <= MAX_REVISION
            or not isinstance(entry, MockEntry) or entry.owner != MOCK_SCOPE or entry.kind != MOCK_ACTION_KIND
            or not is_utc(entry.expires_at) or not isinstance(entry.target, str)
            or len(entry.target) > 45 or canonical_address(entry.target) != entry.target
            or not isinstance(entry.action_id, str)
        ):
            raise FirewallJsonError("Invalid synthetic mutation.")
        identity = ORDERED_ACTION_ID.fullmatch(entry.action_id)
        if identity is None or identity[1] != self.scope.generation:
            raise FirewallJsonError("Invalid synthetic mutation identity.")
        timeout = self.timeout_seconds
        if self.kind is MutationKind.ADD:
            if type(timeout) is not int or not 1 <= timeout <= MAX_MOCK_LIFETIME_SECONDS:
                raise FirewallJsonError("Invalid synthetic mutation timeout.")
        elif timeout is not None:
            raise FirewallJsonError("Unexpected synthetic removal timeout.")

    def nft_json(self) -> bytes:
        """Project one candidate operation without its synthetic comparison guard."""
        name, _ = ADDRESS_SETS[ip_address(self.entry.target).version]
        element: str | dict = self.entry.target
        verb = self.kind.value
        if self.kind is MutationKind.ADD:
            # The reviewed nftables JSON create path requests exclusive insertion.
            verb = "create"
            element = {"elem": {
                "val": self.entry.target, "timeout": self.timeout_seconds, "comment": element_comment(self.entry),
            }}
        return json_bytes({"nftables": [{verb: {
            "element": {"family": FAMILY, "table": TABLE, "name": name, "elem": element},
        }}]})


def build_mutation(
    record: MockRecord, observation: FirewallObservation, now: datetime, *,
    protected_networks: tuple[IPv4Network | IPv6Network, ...] = (),
) -> FirewallMutation:
    """Project only a confirmed pending intent against a fresh exact observation."""
    try:
        validate_mock_record(record)
    except ValueError:
        raise FirewallJsonError("Invalid synthetic intent.") from None
    action = record.action
    if (
        not is_utc(now) or observation.sampled_at != now or record.updated_at > now
        or action.action_id != ordered_action_id(observation.scope.generation, action.decision_id)
        or record.permit is None
    ):
        raise FirewallJsonError("Unverified synthetic intent scope.")
    entry = MockEntry.expected(action)
    match = observation.match(action)
    if record.status is MockStatus.APPLY_PENDING:
        budget = floor((action.expires_at - now).total_seconds())
        if (
            not valid_mock_permit(record.permit, action, now) or budget < 1
            or is_protected_address(ip_address(action.target), protected_networks)
            or match is not MockMatch.ABSENT or len(observation.entries) >= MAX_MOCK_RECORDS
        ):
            raise FirewallJsonError("Synthetic addition was refused.")
        return FirewallMutation(MutationKind.ADD, observation.scope, observation.revision, entry, budget)
    if record.status is MockStatus.REMOVAL_PENDING and match is MockMatch.EXACT:
        return FirewallMutation(MutationKind.REMOVE, observation.scope, observation.revision, entry, None)
    raise FirewallJsonError("Synthetic removal was refused.")


def receipt_bytes(mutation: FirewallMutation, accepted: bool) -> bytes:
    return json_bytes({
        "version": _FIXTURE_VERSION, "action_id": mutation.entry.action_id, "operation": mutation.kind.value,
        "expected_revision": mutation.expected_revision, "accepted": accepted,
    })


def parse_receipt(raw: bytes, mutation: FirewallMutation) -> bool:
    receipt = _fields(
        _decode(raw, MAX_RECEIPT_BYTES), "version", "action_id", "operation", "expected_revision", "accepted",
    )
    if (
        type(receipt["version"]) is not int or receipt["version"] != _FIXTURE_VERSION
        or receipt["action_id"] != mutation.entry.action_id or receipt["operation"] != mutation.kind.value
        or type(receipt["expected_revision"]) is not int
        or receipt["expected_revision"] != mutation.expected_revision or type(receipt["accepted"]) is not bool
    ):
        raise FirewallJsonError("Unverified synthetic mutation receipt.")
    return receipt["accepted"]

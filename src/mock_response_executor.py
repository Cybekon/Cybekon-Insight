import re
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from enum import Enum
from ipaddress import IPv4Network, IPv6Network, ip_address

from src.addresses import canonical_address
from src.response_policy import MAX_PROTECTED_NETWORKS, POLICY_VERSION, is_protected_address


MOCK_SCOPE = "cybekon-insight-mock"
MOCK_ACTION_KIND = "mock_block"
MAX_MOCK_RECORDS = 64
MAX_MOCK_LIFETIME_SECONDS = 300
MAX_MOCK_REQUEST_AGE = timedelta(seconds=60)
MAX_MOCK_DECISION_ID = 2**63 - 1
LEGACY_ACTION_ID = re.compile(r"[a-f0-9]{32}")
ORDERED_ACTION_ID = re.compile(r"([a-f0-9]{32})\.(?!0{16}\Z)([0-7][a-f0-9]{15})")


def ordered_action_id(generation: str, decision_id: int) -> str:
    """Derive the one action identity for a decision in this journal generation."""
    if (
        not isinstance(generation, str) or LEGACY_ACTION_ID.fullmatch(generation) is None
        or type(decision_id) is not int or not 1 <= decision_id <= MAX_MOCK_DECISION_ID
    ):
        raise ValueError("Invalid ordered mock identity.")
    return f"{generation}.{decision_id:016x}"


def is_utc(value: object) -> bool:
    return isinstance(value, datetime) and value.utcoffset() == timedelta(0)


def _literal_address(value: str) -> str | None:
    return canonical_address(value) if isinstance(value, str) and len(value) <= 45 else None


@dataclass(frozen=True)
class MockAction:
    action_id: str
    decision_id: int
    target: str
    issued_at: datetime
    lifetime_seconds: int
    policy_version: int = POLICY_VERSION
    kind: str = MOCK_ACTION_KIND

    @property
    def expires_at(self) -> datetime:
        return self.issued_at.astimezone(timezone.utc) + timedelta(seconds=self.lifetime_seconds)


def canonical_mock_action(action: MockAction) -> MockAction:
    if not isinstance(action, MockAction):
        raise ValueError("Invalid mock response action.")
    target = _literal_address(action.target)
    if (
        not isinstance(action.action_id, str)
        or type(action.decision_id) is not int or not 1 <= action.decision_id <= MAX_MOCK_DECISION_ID
        or action.kind != MOCK_ACTION_KIND
        or type(action.policy_version) is not int or action.policy_version != POLICY_VERSION
        or target is None or not is_utc(action.issued_at)
        or type(action.lifetime_seconds) is not int
        or not 1 <= action.lifetime_seconds <= MAX_MOCK_LIFETIME_SECONDS
    ):
        raise ValueError("Invalid mock response action.")
    if LEGACY_ACTION_ID.fullmatch(action.action_id) is None:
        identity = ORDERED_ACTION_ID.fullmatch(action.action_id)
        if identity is None or int(identity[2], 16) != action.decision_id:
            raise ValueError("Invalid ordered mock action.")
    issued_at = action.issued_at.astimezone(timezone.utc)
    if issued_at > datetime.max.replace(tzinfo=timezone.utc) - timedelta(
        seconds=action.lifetime_seconds,
    ):
        raise ValueError("Invalid mock response expiry.")
    return replace(action, target=target, issued_at=issued_at)


@dataclass(frozen=True)
class MockPermit:
    """Fixture permission for one canonical action in the mock ownership scope."""

    action: MockAction
    valid_until: datetime
    scope: str = MOCK_SCOPE


def valid_mock_permit(permit: MockPermit, action: MockAction, admitted_at: datetime) -> bool:
    return (
        isinstance(permit, MockPermit) and permit.scope == MOCK_SCOPE and permit.action == action
        and is_utc(admitted_at) and is_utc(permit.valid_until)
        and action.issued_at <= admitted_at < permit.valid_until <= action.expires_at
        and admitted_at - action.issued_at < MAX_MOCK_REQUEST_AGE
    )


@dataclass(frozen=True)
class MockEntry:
    owner: str
    action_id: str
    kind: str
    target: str
    expires_at: datetime | None

    @classmethod
    def expected(cls, action: MockAction) -> "MockEntry":
        return cls(MOCK_SCOPE, action.action_id, action.kind, action.target, action.expires_at)


class MockMatch(str, Enum):
    EXACT = "exact"
    ABSENT = "absent"
    CONFLICT = "conflict"
    UNKNOWN = "unknown"


def match_mock_entries(entries: Sequence[MockEntry], action: MockAction) -> MockMatch:
    expected = MockEntry.expected(canonical_mock_action(action))
    matches = [
        entry for entry in entries if (
            entry.action_id == expected.action_id or _literal_address(entry.target) == expected.target
        )
    ]
    if not matches:
        return MockMatch.ABSENT
    if len(matches) == 1 and matches[0] == expected and is_utc(matches[0].expires_at):
        return MockMatch.EXACT
    return MockMatch.CONFLICT


class MockExecutor:
    """Deterministic, in-memory executor with independently supplied fixture permits."""

    observes_autonomous_expiry = False

    def __init__(
        self,
        *,
        permits: tuple[MockPermit, ...] = (),
        entries: tuple[MockEntry, ...] = (),
        protected_networks: tuple[IPv4Network | IPv6Network, ...] = (),
    ):
        if (
            len(permits) > MAX_MOCK_RECORDS or len(entries) > MAX_MOCK_RECORDS
            or len(protected_networks) > MAX_PROTECTED_NETWORKS
        ):
            raise ValueError("Mock executor fixture capacity exceeded.")
        if any(not isinstance(network, (IPv4Network, IPv6Network)) for network in protected_networks):
            raise ValueError("Invalid mock protected network.")
        self._permits: dict[str, MockPermit] = {}
        for permit in permits:
            action = canonical_mock_action(permit.action)
            if action.target != permit.action.target or action.action_id in self._permits:
                raise ValueError("Invalid or duplicate mock permit.")
            self._permits[action.action_id] = replace(permit, action=action)
        self._entries = list(entries)
        self._protected_networks = tuple(protected_networks)

    def snapshot(self) -> tuple[MockEntry, ...]:
        return tuple(self._entries)

    def action_refusal(self, action: MockAction, now: datetime) -> str | None:
        """Check action freshness and the executor's own address protections."""
        try:
            action = canonical_mock_action(action)
        except ValueError:
            return "invalid_action"
        return self._action_refusal(action, now)

    def _action_refusal(self, action: MockAction, now: datetime) -> str | None:
        if not is_utc(now) or not (
            action.issued_at <= now < action.expires_at and now - action.issued_at < MAX_MOCK_REQUEST_AGE
        ):
            return "stale_action"
        if is_protected_address(ip_address(action.target), self._protected_networks):
            return "protected_target"
        return None

    @contextmanager
    def one_use_permit(self, permit: MockPermit) -> Iterator[None]:
        """Make a service-issued permit available for a single lifecycle call."""
        action_id = permit.action.action_id
        if action_id in self._permits or len(self._permits) >= MAX_MOCK_RECORDS:
            raise ValueError("Mock executor permit capacity or identity conflict.")
        self._permits[action_id] = permit
        try:
            yield
        finally:
            del self._permits[action_id]

    def authorize(self, action: MockAction, now: datetime) -> tuple[MockPermit | None, str | None]:
        """Return the exact grant and a sanitized refusal when applicable."""
        try:
            action = canonical_mock_action(action)
        except ValueError:
            return None, "invalid_action"
        refusal = self._action_refusal(action, now)
        if refusal is not None:
            return None, refusal
        permit = self._permits.get(action.action_id)
        if permit is None or not valid_mock_permit(permit, action, now):
            return None, "mock_permission_missing"
        return permit, None

    def refusal(self, action: MockAction, now: datetime) -> str | None:
        return self.authorize(action, now)[1]

    def inspect(self, action: MockAction) -> MockMatch:
        return match_mock_entries(self._entries, action)

    def apply(self, action: MockAction, now: datetime) -> bool:
        if self.refusal(action, now) is not None:
            return False
        action = canonical_mock_action(action)
        state = self.inspect(action)
        if state is MockMatch.EXACT:
            return True
        if state is not MockMatch.ABSENT or len(self._entries) >= MAX_MOCK_RECORDS:
            return False
        self._entries.append(MockEntry.expected(action))
        return True

    def remove(self, action: MockAction) -> bool:
        state = self.inspect(action)
        if state is MockMatch.ABSENT:
            return True
        if state is not MockMatch.EXACT:
            return False
        self._entries.remove(MockEntry.expected(canonical_mock_action(action)))
        return True

"""Fixture-only structured transport and mock lifecycle adapter."""

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Network, IPv6Network, ip_address
from math import floor
from threading import Lock

from src.firewall_json import (
    ADDRESS_SETS, FAMILY, MAX_REVISION, TABLE, FirewallJsonError, FirewallMutation, FirewallObservation,
    MutationKind, SyntheticScope, build_mutation, element_comment, json_bytes, parse_observation,
    parse_receipt, receipt_bytes,
)
from src.mock_response_executor import MAX_MOCK_RECORDS, MockAction, MockEntry, MockExecutor, MockMatch, MockPermit, is_utc
from src.mock_response_lifecycle import MockJournal, MockRecord, MockStatus
from src.synthetic_firewall_worker import SyntheticReceiptWorker


class SyntheticFirewallError(OSError):
    """The synthetic backend could not establish a safe observation or result."""


@dataclass(frozen=True)
class _Element:
    entry: MockEntry
    timeout_seconds: int
    ends_at: datetime


class SyntheticFirewall:
    """Own only a bounded in-memory fixture inventory."""

    def __init__(
        self, scope: SyntheticScope, *,
        unrelated: tuple[MockEntry, ...] = (), worker: SyntheticReceiptWorker | None = None,
    ) -> None:
        if (
            not isinstance(scope, SyntheticScope) or len(unrelated) > MAX_MOCK_RECORDS
            or (worker is not None and not isinstance(worker, SyntheticReceiptWorker))
        ):
            raise ValueError("Invalid synthetic firewall fixture.")
        self.scope = scope
        self.unrelated = tuple(unrelated)
        self._worker = worker
        self._entries: dict[str, _Element] = {}
        self._revision = 0
        self._latest_utc: datetime | None = None
        self._lock = Lock()

    @contextmanager
    def _exclusive(self) -> Iterator[None]:
        if not self._lock.acquire(blocking=False):
            raise SyntheticFirewallError("Synthetic firewall fixture is busy.")
        try:
            yield
        finally:
            self._lock.release()

    def _advance_revision(self) -> None:
        if self._revision == MAX_REVISION:
            raise SyntheticFirewallError("Synthetic firewall revision is exhausted.")
        self._revision += 1

    def _sample(self, now: datetime) -> None:
        if not is_utc(now) or (self._latest_utc is not None and now < self._latest_utc):
            raise SyntheticFirewallError("Synthetic firewall clock is unverified.")
        self._latest_utc = now
        expired = [target for target, element in self._entries.items() if element.ends_at <= now]
        if expired:
            self._advance_revision()
            for target in expired:
                del self._entries[target]

    def observe(self, now: datetime) -> bytes:
        with self._exclusive():
            self._sample(now)
            sets = []
            for version, (name, address_type) in ADDRESS_SETS.items():
                elements = [
                    {"elem": {
                        "val": element.entry.target, "timeout": element.timeout_seconds,
                        "expires": floor((element.ends_at - now).total_seconds()),
                        "comment": element_comment(element.entry),
                    }}
                    for element in self._entries.values() if ip_address(element.entry.target).version == version
                ]
                sets.append({"set": {
                    "family": FAMILY, "table": TABLE, "name": name, "type": address_type,
                    "flags": ["timeout"], "elem": elements,
                }})
            return json_bytes({"synthetic": self.scope.metadata(self._revision, now), "nftables": sets})

    def submit(self, mutation: FirewallMutation, now: datetime) -> bytes:
        if type(mutation) is not FirewallMutation:
            raise SyntheticFirewallError("Invalid synthetic mutation.")
        with self._exclusive():
            self._sample(now)
            accepted = False
            if mutation.scope == self.scope and mutation.expected_revision == self._revision:
                accepted = self._mutate(mutation, now)
            reply = receipt_bytes(mutation, accepted)
            # A lost receipt may follow a fake effect. The next step is observation.
            return self._worker.exchange(reply) if self._worker is not None else reply

    def _mutate(self, mutation: FirewallMutation, now: datetime) -> bool:
        entry = mutation.entry
        target = entry.target
        previous = self._entries.get(target)
        if mutation.kind is MutationKind.ADD:
            if (
                previous is not None or len(self._entries) >= MAX_MOCK_RECORDS
                or any(element.entry.action_id == entry.action_id for element in self._entries.values())
            ):
                return False
            budget = (entry.expires_at - now).total_seconds()
            if mutation.timeout_seconds != floor(budget):
                return False
            ends_at = now + timedelta(seconds=mutation.timeout_seconds)
            self._advance_revision()
            self._entries[target] = _Element(entry, mutation.timeout_seconds, ends_at)
            return True
        if previous is None or previous.entry != entry:
            return False
        self._advance_revision()
        del self._entries[target]
        return True


class StructuredMockExecutor(MockExecutor):
    """Reuse exact mock permits and adapt ordered pending records to the fake backend."""

    observes_autonomous_expiry = True

    def __init__(
        self, journal: MockJournal, firewall: SyntheticFirewall, *,
        protected_networks: tuple[IPv4Network | IPv6Network, ...] = (),
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        if not journal.ordered or not isinstance(firewall, SyntheticFirewall):
            raise ValueError("Structured mock execution requires ordered state and a synthetic firewall.")
        super().__init__(protected_networks=protected_networks)
        self._journal = journal
        self._firewall = firewall
        self._scope = firewall.scope
        self._clock = clock
        self._grant_active = False
        self._armed_permit: MockPermit | None = None

    @contextmanager
    def one_use_permit(self, permit: MockPermit) -> Iterator[None]:
        if self._grant_active:
            raise SyntheticFirewallError("A synthetic approval is already in progress.")
        self._grant_active = True
        try:
            with super().one_use_permit(permit):
                action = permit.action
                if (
                    not self._journal.degraded and self._journal.get(action.action_id) is None
                    and self._journal.proposal(action.action_id) == action
                ):
                    self._armed_permit = permit
                yield
        finally:
            self._armed_permit = None
            self._grant_active = False

    def _observe(self, now: datetime) -> FirewallObservation:
        try:
            return parse_observation(self._firewall.observe(now), self._scope, now)
        except FirewallJsonError:
            raise SyntheticFirewallError("Synthetic firewall readback is unverified.") from None

    def snapshot(self) -> tuple[MockEntry, ...]:
        return self._observe(self._clock()).entries

    def inspect(self, action: MockAction) -> MockMatch:
        observation = self._observe(self._clock())
        match = observation.match(action)
        if match is MockMatch.CONFLICT or self._known_inventory(observation):
            return match
        return MockMatch.UNKNOWN

    def _known_inventory(self, observation: FirewallObservation) -> bool:
        expected = {
            record.action.action_id: (MockEntry.expected(record.action), record.action.lifetime_seconds)
            for record in self._journal.snapshot() if not record.terminal
        }
        for element in observation.elements:
            action = expected.get(element.entry.action_id)
            if action is None or element.entry != action[0] or element.timeout_seconds > action[1]:
                return False
        return True

    def _submit(self, record: MockRecord, now: datetime) -> bool:
        observed = self._observe(now)
        if not self._known_inventory(observed):
            raise SyntheticFirewallError("Unexpected synthetic owned state.")
        try:
            mutation = build_mutation(record, observed, now, protected_networks=self._protected_networks)
        except FirewallJsonError:
            return False
        raw = self._firewall.submit(mutation, now)
        try:
            return parse_receipt(raw, mutation)
        except FirewallJsonError:
            raise SyntheticFirewallError("Synthetic submission is unconfirmed.") from None

    def apply(self, action: MockAction, now: datetime) -> bool:
        armed = self._armed_permit
        self._armed_permit = None
        record = self._journal.get(action.action_id)
        if (
            armed is None or self._journal.degraded or record is None
            or record.status is not MockStatus.APPLY_PENDING or record.action != action or record.permit != armed
        ):
            return False
        current = self._clock()
        if not is_utc(current) or current < now or self.refusal(action, current) is not None:
            return False
        return self._submit(record, current)

    def remove(self, action: MockAction) -> bool:
        record = self._journal.get(action.action_id)
        if (
            self._journal.degraded or record is None or record.action != action
            or record.status is not MockStatus.REMOVAL_PENDING
        ):
            return False
        return self._submit(record, self._clock())

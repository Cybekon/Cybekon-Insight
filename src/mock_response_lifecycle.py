from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from enum import Enum
from math import isfinite

from src.mock_response_executor import (
    LEGACY_ACTION_ID, MAX_MOCK_RECORDS, MOCK_SCOPE, MockAction, MockEntry, MockExecutor, MockMatch, MockPermit,
    canonical_mock_action, is_utc, valid_mock_permit,
)
from src.response_policy import Attribution, ResponseDecision


class MockStatus(str, Enum):
    WITHHELD = "mock_withheld"
    APPLY_PENDING = "mock_apply_pending"
    APPLIED = "mock_applied"
    APPLY_FAILED = "mock_apply_failed"
    REMOVAL_PENDING = "mock_removal_pending"
    EXPIRED = "mock_expired"
    ROLLED_BACK = "mock_rolled_back"
    RECONCILIATION_REQUIRED = "mock_reconciliation_required"
    EVIDENCE_DEGRADED = "mock_evidence_degraded"
    RETIRED = "mock_retired"


_TERMINAL = frozenset({MockStatus.APPLY_FAILED, MockStatus.EXPIRED, MockStatus.ROLLED_BACK})
_TRANSITIONS = {
    MockStatus.APPLY_PENDING: frozenset({MockStatus.APPLIED, MockStatus.APPLY_FAILED}),
    MockStatus.APPLIED: frozenset({MockStatus.REMOVAL_PENDING}),
    MockStatus.REMOVAL_PENDING: frozenset({MockStatus.APPLIED, MockStatus.EXPIRED, MockStatus.ROLLED_BACK}),
}
_RECORD_STATUSES = frozenset(_TRANSITIONS) | _TERMINAL


@dataclass(frozen=True)
class MockTime:
    utc: datetime
    elapsed: float

    def __post_init__(self) -> None:
        if not is_utc(self.utc) or type(self.elapsed) not in (int, float):
            raise ValueError("Invalid mock clock sample.")
        if not isfinite(self.elapsed) or self.elapsed < 0:
            raise ValueError("Invalid mock elapsed time.")
        object.__setattr__(self, "utc", self.utc.astimezone(timezone.utc))


@dataclass(frozen=True)
class MockRecord:
    action: MockAction
    status: MockStatus
    updated_at: datetime
    removal_outcome: MockStatus | None = None
    permit: MockPermit | None = None
    admitted_at: datetime | None = None

    @property
    def terminal(self) -> bool:
        return self.status in _TERMINAL


@dataclass(frozen=True)
class MockResult:
    status: MockStatus
    action_id: str | None = None
    reason: str | None = None


_JOURNAL_UNAVAILABLE = MockResult(MockStatus.EVIDENCE_DEGRADED, reason="journal_unavailable")
MAX_PENDING_PROPOSALS = 16


def validate_mock_record(record: MockRecord) -> None:
    if (
        type(record.status) is not MockStatus or record.status not in _RECORD_STATUSES
        or not is_utc(record.updated_at) or canonical_mock_action(record.action) != record.action
        or record.updated_at < record.action.issued_at
        or (record.permit is None) != (record.admitted_at is None)
    ):
        raise ValueError("Invalid mock lifecycle record.")
    if record.permit is not None and (
        record.admitted_at is None
        or not valid_mock_permit(record.permit, record.action, record.admitted_at)
        or record.admitted_at > record.updated_at
        or (record.status is MockStatus.APPLY_PENDING and record.admitted_at != record.updated_at)
    ):
        raise ValueError("Invalid consumed mock permit.")
    if record.status is MockStatus.REMOVAL_PENDING:
        if record.removal_outcome is not MockStatus.EXPIRED and record.removal_outcome is not MockStatus.ROLLED_BACK:
            raise ValueError("Invalid mock lifecycle transition.")
    elif record.removal_outcome is not None:
        raise ValueError("Invalid mock lifecycle transition.")


class MockJournal:
    """Bounded fixture state retained while a coordinator is reconstructed."""

    ordered = False
    clock_floor: datetime | None = None

    def __init__(self) -> None:
        self._records: dict[str, MockRecord] = {}
        self._proposals: dict[str, MockAction] = {}

    def get(self, action_id: str) -> MockRecord | None:
        return self._records.get(action_id)

    def snapshot(self) -> tuple[MockRecord, ...]:
        return tuple(self._records.values())

    def proposal(self, action_id: str) -> MockAction | None:
        return self._proposals.get(action_id)

    def proposals(self) -> tuple[MockAction, ...]:
        return tuple(self._proposals.values())

    def discard_proposal(self, action_id: str) -> None:
        self._proposals.pop(action_id, None)

    def identity_refusal(self, action: MockAction) -> str | None:
        if LEGACY_ACTION_ID.fullmatch(action.action_id) is None:
            return "invalid_action_id"
        return None

    def reserve(self, action: MockAction, now: datetime) -> str | None:
        refusal = self.identity_refusal(action)
        if refusal is not None:
            return refusal
        if len(self._proposals) >= MAX_PENDING_PROPOSALS:
            return "proposal_capacity"
        self._proposals[action.action_id] = action
        return None

    def retired(self, action_id: str) -> bool:
        return False

    def admission_refusal(self, action: MockAction) -> str | None:
        return self.identity_refusal(action)

    def compact(self, now: datetime, inspect: Callable[[MockAction], MockMatch]) -> int:
        return 0

    @property
    def degraded(self) -> bool:
        return False

    def save(self, record: MockRecord) -> None:
        validate_mock_record(record)
        previous = self.get(record.action.action_id)
        if previous is None:
            if self.admission_refusal(record.action) is not None:
                raise ValueError("Invalid mock admission identity.")
            allowed = record.status is MockStatus.APPLY_PENDING
            if len(self._records) >= MAX_MOCK_RECORDS:
                raise OSError("Mock journal capacity reached.")
        else:
            allowed = (
                record.action == previous.action
                and record.permit == previous.permit
                and record.admitted_at == previous.admitted_at
                and record.status in _TRANSITIONS.get(previous.status, ())
                and record.updated_at >= previous.updated_at
            )
        if record.status in (MockStatus.EXPIRED, MockStatus.ROLLED_BACK):
            allowed = allowed and previous is not None and record.status is previous.removal_outcome
        if not allowed:
            raise ValueError("Invalid mock lifecycle transition.")
        self._commit(record)

    def _commit(self, record: MockRecord) -> None:
        self._records[record.action.action_id] = record


class MockResponseLifecycle:
    """Single-coordinator lifecycle for synthetic state and explicit clock samples."""

    def __init__(
        self, journal: MockJournal, executor: MockExecutor, started: MockTime,
        *, may_mutate: Callable[[], bool] | None = None,
    ):
        self._journal = journal
        self._executor = executor
        self._may_mutate = may_mutate
        records = journal.snapshot()
        self._latest_utc = max((record.updated_at for record in records), default=started.utc)
        self._latest_utc = max(started.utc, journal.clock_floor or started.utc, self._latest_utc)
        self._last_elapsed = started.elapsed
        self._deadlines = {
            record.action.action_id: started.elapsed
            + max(0, (record.action.expires_at - self._latest_utc).total_seconds())
            for record in records if not record.terminal
        }

    def _note_time(self, at: MockTime) -> bool:
        if at.elapsed < self._last_elapsed:
            raise ValueError("Mock elapsed time must be nondecreasing.")
        self._last_elapsed = at.elapsed
        floor = self._journal.clock_floor
        if floor is not None:
            self._latest_utc = max(self._latest_utc, floor)
        if at.utc < self._latest_utc:
            return False
        self._latest_utc = at.utc
        return True

    def _inspect(self, action: MockAction) -> MockMatch:
        try:
            return self._executor.inspect(action)
        except OSError:
            return MockMatch.UNKNOWN

    def unexpected_owned(self) -> tuple[MockEntry, ...]:
        expected = [
            MockEntry.expected(record.action)
            for record in self._journal.snapshot() if not record.terminal
        ]
        unexpected = []
        for entry in self._executor.snapshot():
            if entry.owner != MOCK_SCOPE:
                continue
            if is_utc(entry.expires_at) and entry in expected:
                expected.remove(entry)
            else:
                unexpected.append(entry)
        return tuple(unexpected)

    def _requires_reconciliation(self, records: tuple[MockRecord, ...]) -> bool:
        try:
            unexpected = self.unexpected_owned()
        except OSError:
            return True
        return bool(unexpected) or any(
            not record.terminal and (
                record.status is not MockStatus.APPLIED or self._inspect(record.action) is not MockMatch.EXACT
            )
            for record in records
        )

    def _save(self, record: MockRecord) -> MockResult:
        action_id = record.action.action_id
        try:
            self._journal.save(record)
        except OSError:
            return MockResult(MockStatus.EVIDENCE_DEGRADED, action_id, "journal_write_unconfirmed")
        if record.terminal:
            self._deadlines.pop(action_id, None)
        return MockResult(record.status, action_id)

    def _finish(self, record: MockRecord, status: MockStatus, reason: str | None = None) -> MockResult:
        result = self._save(replace(record, status=status, updated_at=self._latest_utc, removal_outcome=None))
        return replace(result, reason=reason) if result.status is status else result

    def _existing(self, record: MockRecord, reason: str | None = None) -> MockResult:
        action_id = record.action.action_id
        if record.terminal:
            # A different action can use this target after the prior action is terminal.
            try:
                if not any(entry.action_id == action_id for entry in self._executor.snapshot()):
                    return MockResult(record.status, action_id, reason)
            except OSError:
                pass
        elif record.status is MockStatus.APPLIED and self._inspect(record.action) is MockMatch.EXACT:
            return MockResult(record.status, action_id, reason)
        return MockResult(MockStatus.RECONCILIATION_REQUIRED, action_id, "owned_state_unconfirmed")

    def status(self, action_id: str) -> MockResult:
        """Read the exact current outcome without changing recovery state."""
        if self._journal.degraded:
            return _JOURNAL_UNAVAILABLE
        record = self._journal.get(action_id)
        if record is None:
            return self._missing(action_id)
        return self._existing(record)

    def _missing(self, action_id: str) -> MockResult:
        try:
            unexpected = self.unexpected_owned()
        except OSError:
            return MockResult(MockStatus.RECONCILIATION_REQUIRED, action_id, "owned_state_unconfirmed")
        if any(entry.action_id == action_id for entry in unexpected):
            return MockResult(MockStatus.RECONCILIATION_REQUIRED, action_id, "untracked_owned_state")
        if self._journal.retired(action_id):
            return MockResult(MockStatus.RETIRED, action_id)
        return MockResult(MockStatus.WITHHELD, action_id, "unknown_action")

    def _mutation_window_open(self) -> bool:
        return self._may_mutate is None or self._may_mutate()

    def submit(self, proposed: MockAction, decision: ResponseDecision, at: MockTime) -> MockResult:
        if self._journal.degraded:
            return _JOURNAL_UNAVAILABLE
        fresh_clock = self._note_time(at)
        try:
            action = canonical_mock_action(proposed)
        except ValueError:
            return MockResult(MockStatus.WITHHELD, reason="invalid_action")
        action_id = action.action_id
        if not fresh_clock:
            return MockResult(MockStatus.WITHHELD, action_id, "utc_clock_regressed")
        if self._journal.retired(action_id):
            return self._missing(action_id)
        if (
            not isinstance(decision, ResponseDecision) or not decision.eligible_for_simulation
            or decision.attribution is not Attribution.OPERATOR_ATTESTED or decision.address != action.target
        ):
            return MockResult(MockStatus.WITHHELD, action_id, "policy_ineligible")
        permit, refusal = self._executor.authorize(action, at.utc)
        if permit is None:
            return MockResult(MockStatus.WITHHELD, action_id, refusal)

        previous = self._journal.get(action_id)
        if previous is not None:
            if previous.action != action:
                return MockResult(MockStatus.WITHHELD, action_id, "conflicting_action_id")
            return self._existing(previous, "duplicate_request")
        refusal = self._journal.admission_refusal(action)
        if refusal is not None:
            return MockResult(MockStatus.WITHHELD, action_id, refusal)
        records = self._journal.snapshot()
        original_decision = next(
            (record for record in records if record.action.decision_id == action.decision_id), None,
        )
        if original_decision is not None:
            if original_decision.action.target != action.target:
                return MockResult(MockStatus.WITHHELD, action_id, "conflicting_decision_reference")
            return self._existing(original_decision, "equivalent_candidate")
        for record in reversed(records):
            if record.action.target == action.target and (
                not record.terminal or action.issued_at <= record.updated_at
            ):
                return self._existing(record, "equivalent_candidate")
        if self._requires_reconciliation(records) or self._inspect(action) is not MockMatch.ABSENT:
            return MockResult(MockStatus.RECONCILIATION_REQUIRED, action_id, "unexpected_mock_state")
        if len(records) >= MAX_MOCK_RECORDS:
            if not self._mutation_window_open():
                return MockResult(MockStatus.WITHHELD, action_id, "processing_deadline")
            try:
                removed = self._journal.compact(at.utc, self._inspect)
            except OSError:
                return MockResult(MockStatus.EVIDENCE_DEGRADED, action_id, "journal_write_unconfirmed")
            if not removed:
                return MockResult(MockStatus.EVIDENCE_DEGRADED, action_id, "mock_journal_capacity")
        if not self._mutation_window_open():
            return MockResult(MockStatus.WITHHELD, action_id, "processing_deadline")
        pending = MockRecord(action, MockStatus.APPLY_PENDING, at.utc, permit=permit, admitted_at=at.utc)
        result = self._save(pending)
        if result.status is not MockStatus.APPLY_PENDING:
            return result
        self._deadlines[action_id] = at.elapsed + (action.expires_at - at.utc).total_seconds()
        if not self._mutation_window_open():
            return MockResult(MockStatus.RECONCILIATION_REQUIRED, action_id, "processing_deadline")
        try:
            accepted = self._executor.apply(action, at.utc)
        except OSError:
            return MockResult(MockStatus.RECONCILIATION_REQUIRED, action_id, "mock_apply_unconfirmed")
        observed = self._inspect(action)
        if accepted is True and observed is MockMatch.EXACT:
            return self._finish(pending, MockStatus.APPLIED)
        if accepted is False and observed is MockMatch.ABSENT:
            return self._finish(pending, MockStatus.APPLY_FAILED, "mock_application_refused")
        return MockResult(MockStatus.RECONCILIATION_REQUIRED, action_id, "mock_apply_unconfirmed")

    def reconcile(self, action_id: str, at: MockTime) -> MockResult:
        if self._journal.degraded:
            return _JOURNAL_UNAVAILABLE
        self._note_time(at)
        record = self._journal.get(action_id)
        if record is None:
            return self._missing(action_id)
        if record.status not in (MockStatus.APPLY_PENDING, MockStatus.REMOVAL_PENDING):
            return self._existing(record)

        observed = self._inspect(record.action)
        if record.status is MockStatus.APPLY_PENDING:
            if observed is MockMatch.EXACT:
                return self._finish(record, MockStatus.APPLIED)
            if observed is MockMatch.ABSENT:
                return self._finish(record, MockStatus.APPLY_FAILED, "mock_owned_entry_absent")
        else:
            if observed is MockMatch.ABSENT and record.removal_outcome is not None:
                return self._finish(record, record.removal_outcome)
            if observed is MockMatch.EXACT:
                return self._finish(record, MockStatus.APPLIED, "mock_removal_not_observed")
        return MockResult(MockStatus.RECONCILIATION_REQUIRED, action_id, "owned_state_unconfirmed")

    def _remove(self, record: MockRecord, outcome: MockStatus) -> MockResult:
        action = record.action
        action_id = action.action_id
        observed = self._inspect(action)
        already_expired = (
            observed is MockMatch.ABSENT and outcome is MockStatus.EXPIRED
            and self._executor.observes_autonomous_expiry
        )
        if observed is not MockMatch.EXACT and not already_expired:
            return MockResult(MockStatus.RECONCILIATION_REQUIRED, action_id, "owned_state_unconfirmed")
        if not self._mutation_window_open():
            return MockResult(MockStatus.WITHHELD, action_id, "processing_deadline")
        pending = replace(
            record, status=MockStatus.REMOVAL_PENDING, removal_outcome=outcome,
            updated_at=self._latest_utc,
        )
        result = self._save(pending)
        if result.status is not MockStatus.REMOVAL_PENDING:
            return result
        if not self._mutation_window_open():
            return MockResult(MockStatus.RECONCILIATION_REQUIRED, action_id, "processing_deadline")
        if already_expired:
            if self._inspect(action) is MockMatch.ABSENT:
                return self._finish(pending, outcome)
            return MockResult(MockStatus.RECONCILIATION_REQUIRED, action_id, "owned_state_unconfirmed")
        try:
            accepted = self._executor.remove(action)
        except OSError:
            accepted = False
        if accepted is True and self._inspect(action) is MockMatch.ABSENT:
            return self._finish(pending, outcome)
        return MockResult(MockStatus.RECONCILIATION_REQUIRED, action_id, "mock_removal_unconfirmed")

    def rollback(self, action_id: str, at: MockTime) -> MockResult:
        if self._journal.degraded:
            return _JOURNAL_UNAVAILABLE
        self._note_time(at)
        record = self._journal.get(action_id)
        if record is None:
            return self._missing(action_id)
        if record.status is MockStatus.APPLIED:
            return self._remove(record, MockStatus.ROLLED_BACK)
        return self._existing(record)

    def expire_due(self, at: MockTime) -> tuple[MockResult, ...]:
        if self._journal.degraded:
            return (_JOURNAL_UNAVAILABLE,)
        self._note_time(at)
        results = []
        for record in self._journal.snapshot():
            action_id = record.action.action_id
            deadline = self._deadlines.get(action_id)
            if record.terminal or (
                self._latest_utc < record.action.expires_at and (deadline is None or at.elapsed < deadline)
            ):
                continue
            if record.status is MockStatus.APPLIED:
                results.append(self._remove(record, MockStatus.EXPIRED))
            else:
                results.append(MockResult(MockStatus.RECONCILIATION_REQUIRED, action_id, "pending_lifecycle"))
        return tuple(results)

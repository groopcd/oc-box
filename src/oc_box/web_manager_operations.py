"""In-memory receipts for locally reviewed workspace manager operations.

No routes, workers, authorization, or mutation engines are provided here. The
host must authenticate the manager and supply its exact scope, never construct
it from request fields. Revoke this coordinator before retiring that authority
or replacing its generation. Only request, status and pre-dispatch cancellation
are suitable for an authenticated browser adapter. Local review and confirmation
must remain on an independent host UI, not callable through browser requests.
"""

from contextlib import nullcontext
from dataclasses import dataclass
from enum import Enum
import re
import secrets
from threading import Lock
from time import monotonic


MAX_RECEIPTS = 32
REVIEW_SECONDS = 5 * 60
RESULT_SECONDS = 10 * 60
_BINDING = re.compile(r"[A-Za-z0-9_-]{1,128}")
_RECEIPT = re.compile(r"[0-9a-f]{48}")


class Operation(str, Enum):
    SAVE_WORKSPACE_PREFERENCES = "save-workspace-preferences"
    SESSION_ARCHIVE = "session-archive"
    SESSION_UNARCHIVE = "session-unarchive"
    SESSION_DELETE_TREE = "session-delete-tree"
    WORKSPACE_PURGE = "workspace-purge"
    WORKSPACE_BACKUP = "workspace-backup"
    WORKSPACE_INSPECT = "workspace-inspect"
    WORKSPACE_RESTORE = "workspace-restore"
    SESSION_BACKUP = "session-backup"
    SESSION_INSPECT = "session-inspect"
    SESSION_RESTORE = "session-restore"


class State(str, Enum):
    WAITING = "waiting-local-review"
    REVIEWING = "reviewing"
    CANCELLED = "cancelled"
    EXPIRED = "expired"
    RUNNING = "running"
    REFUSED = "refused"
    REVIEWED = "reviewed-not-dispatched"
    COMPLETED = "completed"
    FAILED = "failed"
    UNCERTAIN = "uncertain"


class Stage(str, Enum):
    PREPARING = "preparing"
    APPLYING = "applying"
    VERIFYING = "verifying"
    CLEANUP = "cleanup"


class Outcome(str, Enum):
    """Verified native outcomes, not child exit codes.

    REFUSED means the adapter verified that no mutation was admitted; FAILED
    can include known partial results. Neither FAILED nor UNCERTAIN implies
    rollback. Use UNCERTAIN when completion or cleanup could not be verified.
    REVIEWED is an exact host review, with no writer admitted or retained.
    """

    REFUSED = "refused"
    REVIEWED = "reviewed-not-dispatched"
    COMPLETED = "completed"
    FAILED = "failed"
    UNCERTAIN = "uncertain"


@dataclass(frozen=True, repr=False)
class Scope:
    workspace: str
    manager_session: str
    generation: str

    def __post_init__(self):
        if not all(
            type(value) is str and _BINDING.fullmatch(value)
            for value in (self.workspace, self.manager_session, self.generation)
        ):
            raise ValueError("Invalid manager operation scope.")


@dataclass(frozen=True)
class Status:
    state: State
    stage: Stage | None


@dataclass(frozen=True, eq=False, repr=False)
class LocalReview:
    plan: object


@dataclass(frozen=True, repr=False)
class RevalidatedPlan:
    reviewed: object
    payload: object


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class LocalResult:
    """Read-only handle for one displayed operation; never a browser bearer."""

    _coordinator: object
    _entry: object

    def status(self):
        return self._coordinator._local_status(self)


@dataclass
class _Entry:
    operation: Operation
    deadline: float
    state: State = State.WAITING
    stage: Stage | None = None
    review: LocalReview | None = None
    local_result: LocalResult | None = None
    handoff_pending: bool = False
    handoff_payload: object = None


_PENDING = (State.WAITING, State.REVIEWING)
_NONTERMINAL = (*_PENDING, State.RUNNING)


def _call_adapter(callback, *args):
    try:
        return callback(*args)
    except Exception:
        # Do not retain or expose arbitrary host errors through the receipt.
        return None


class OperationCoordinator:
    """One exact scope and at most one local review or worker at a time.

    `prepare(scope, operation)` is host-only and returns an opaque plan (or
    None). Preparation and revalidation must not mutate any target or admit
    work. The local UI presents that plan unchanged. The trusted adapter owns
    plan disposal and must use immutable plans or detect plan tampering (e.g.
    existing OperationController confirmation). Do not put secret input in
    these plans; use the existing independent foreground/private PTY.

    `execute(scope, operation, payload, report_stage)` runs synchronously on
    the caller's host worker, never under the coordinator lock. Its payload
    comes from the successful local confirmation and revalidation, not the
    browser. The adapter must keep downstream identity, lock, and child-side
    revalidation checks, and return a verified Outcome (not thread admission
    or a raw exit status). An absent/bad result or interrupted worker becomes
    uncertain and fences further dispatch in this coordinator; host authority
    must handle recovery even across generation changes. A stuck worker keeps
    its slot; this code cannot stop it, verify cleanup, or guess its result.
    """

    def __init__(
        self, scope: Scope, *, operations: frozenset[Operation], prepare, execute
    ):
        if (
            type(scope) is not Scope
            or type(operations) is not frozenset
            or any(type(operation) is not Operation for operation in operations)
            or not callable(prepare)
            or not callable(execute)
        ):
            raise ValueError("Invalid manager operation policy.")
        self._scope = scope
        self._operations = operations
        self._prepare = prepare
        self._execute = execute
        self._lock = Lock()
        self._entries: dict[str, _Entry] = {}
        self._active: _Entry | None = None
        self._revoked = False
        self._uncertain = False

    def _matches(self, scope):
        return not self._revoked and type(scope) is Scope and scope == self._scope

    def _finish(self, entry, state, now):
        if entry.review is not None:
            # The plan is on display, with no coordinator callback in flight.
            entry.review = None
            self._active = None
        entry.state = state
        entry.deadline = now + RESULT_SECONDS

    def _prune(self, now):
        for token, entry in tuple(self._entries.items()):
            if entry.state in _PENDING and entry.deadline <= now:
                self._finish(entry, State.EXPIRED, entry.deadline)
            if entry.state not in _NONTERMINAL and entry.deadline <= now:
                del self._entries[token]

    def _find(self, scope, receipt, now):
        if (
            not self._matches(scope)
            or type(receipt) is not str
            or not _RECEIPT.fullmatch(receipt)
        ):
            return None
        self._prune(now)
        return self._entries.get(receipt)

    @staticmethod
    def _status(entry):
        return Status(entry.state, entry.stage)

    def request(self, scope: Scope, operation: Operation) -> str | None:
        """Allocate an opaque receipt; no plan construction or execution."""
        with self._lock:
            if (
                not self._matches(scope)
                or self._uncertain
                or type(operation) is not Operation
                or operation not in self._operations
            ):
                return None
            now = monotonic()
            self._prune(now)
            if len(self._entries) >= MAX_RECEIPTS:
                return None
            receipt = secrets.token_hex(24)
            if receipt in self._entries:
                return None
            self._entries[receipt] = _Entry(operation, now + REVIEW_SECONDS)
            return receipt

    def status(self, scope: Scope, receipt: str) -> Status | None:
        """Return a fixed-size snapshot, or None for absent/inaccessible receipts."""
        with self._lock:
            entry = self._find(scope, receipt, monotonic())
            return None if entry is None else self._status(entry)

    def cancel(self, scope: Scope, receipt: str) -> Status | None:
        """Cancel only before dispatch; otherwise return the unmodified state."""
        with self._lock:
            now = monotonic()
            entry = self._find(scope, receipt, now)
            if entry is None:
                return None
            if entry.state in _PENDING:
                self._finish(entry, State.CANCELLED, now)
            return self._status(entry)

    def revoke(self) -> None:
        """Invalidate browser receipts and unused reviews, not local results."""
        with self._lock:
            self._revoked = True
            if self._active is not None and self._active.state in _PENDING:
                self._finish(self._active, State.CANCELLED, monotonic())
            self._entries.clear()

    def _local_status(self, result):
        with self._lock:
            now = monotonic()
            entry = result._entry
            if (
                result._coordinator is not self
                or entry.local_result is not result
                or (entry.state is not State.RUNNING and entry.deadline <= now)
            ):
                return None
            return self._status(entry)

    def review(self, scope: Scope, receipt: str) -> LocalReview | None:
        """Host-only: construct one exact plan for local display."""
        claimed = False
        plan = None
        review = None
        try:
            with self._lock:
                entry = self._find(scope, receipt, monotonic())
                if (
                    entry is None
                    or entry.state is not State.WAITING
                    or self._active is not None
                    or self._uncertain
                ):
                    return None
                claimed = True
                self._active = entry
                entry.state = State.REVIEWING
            plan = _call_adapter(self._prepare, self._scope, entry.operation)
        finally:
            if claimed:
                with self._lock:
                    now = monotonic()
                    self._prune(now)
                    if entry.state is State.REVIEWING and plan is not None:
                        review = entry.review = LocalReview(plan)
                    else:
                        if entry.state is State.REVIEWING:
                            self._finish(entry, State.REFUSED, now)
                        self._active = None
        return review

    def _claim(self, review):
        self._prune(monotonic())
        entry = self._active
        if (
            self._revoked
            or type(review) is not LocalReview
            or entry is None
            or entry.review is not review
        ):
            return None
        entry.review = None
        return entry

    def _approved(self, entry, review, verified):
        self._prune(monotonic())
        return (
            not self._revoked
            and entry.state is State.REVIEWING
            and type(verified) is RevalidatedPlan
            and verified.reviewed is review.plan
        )

    def _settle(self, entry, outcome):
        now = monotonic()
        if entry.state is State.RUNNING:
            self._uncertain = outcome is Outcome.UNCERTAIN
            self._finish(entry, State(outcome.value), now)
            if self._uncertain:
                self._prune(now)
                for pending in self._entries.values():
                    if pending.state is State.WAITING:
                        self._finish(pending, State.REFUSED, now)
        elif entry.state is State.REVIEWING:
            self._finish(entry, State.REFUSED, now)
        self._active = None
        return self._status(entry)

    def begin_local_handoff(self, review, *, revalidate, admission=None):
        """Host-only: consume exact approval and fence the browser before draining.

        The foreground must hold on to the returned read handle and claim the
        continuation once, after checking the actual retirement evidence. The
        coordinator itself has no lifecycle authority. No executor runs here.
        An optional admission context guards only the final transition. It must
        be bounded and must not enter this coordinator while its lock is held.
        """
        with self._lock:
            entry = self._claim(review)
        if entry is None:
            return None
        retained = False
        try:
            verified = _call_adapter(revalidate, review.plan)
            with self._lock:
                if not self._approved(entry, review, verified):
                    return None
                guard = nullcontext(True) if admission is None else admission()
                with guard as admitted:
                    if admitted is not True or (
                        admission is not None
                        and not self._approved(entry, review, verified)
                    ):
                        return None
                    result = LocalResult(self, entry)
                    entry.local_result = result
                    entry.handoff_pending = True
                    entry.handoff_payload = verified.payload
                    entry.state = State.RUNNING
                    entry.stage = Stage.CLEANUP
                    self._revoked = True
                    self._entries.clear()
                    retained = True
                    return result
        finally:
            if not retained:
                with self._lock:
                    self._settle(entry, Outcome.UNCERTAIN)
        return None

    def finish_local_handoff(self, result, *, drained):
        """Host-only, one call. An unverified drain never calls the executor."""
        with self._lock:
            entry = self._active
            if (
                type(result) is not LocalResult
                or entry is None
                or entry.state is not State.RUNNING
                or entry.local_result is not result
                or not entry.handoff_pending
            ):
                return None
            entry.handoff_pending = False
            payload = entry.handoff_payload
            entry.handoff_payload = None
            entry.stage = Stage.PREPARING
        outcome = Outcome.UNCERTAIN
        try:
            if drained is True:
                reported = _call_adapter(
                    self._execute,
                    self._scope,
                    entry.operation,
                    payload,
                    lambda stage: self._progress(entry, stage),
                )
                if type(reported) is Outcome:
                    outcome = reported
        finally:
            with self._lock:
                status = self._settle(entry, outcome)
        return status

    def confirm_and_dispatch(self, review: LocalReview, *, revalidate) -> Status | None:
        """Host-only: consume this exact review after the user's local approval.

        `revalidate(plan)` performs the existing host confirmation (using local
        input only) and rechecks the exact displayed targets. Return
        RevalidatedPlan(original_plan, checked_payload) only on success. A
        refusal, stale plan, expiry, cancellation or revocation before the
        locked RUNNING transition prevents dispatch. That transition is the
        cancellation boundary; later cancellation never implies interruption.
        """
        claimed = False
        outcome = Outcome.UNCERTAIN
        try:
            with self._lock:
                entry = self._claim(review)
                if entry is None:
                    return None
                claimed = True
            verified = _call_adapter(revalidate, review.plan)
            with self._lock:
                dispatch = self._approved(entry, review, verified)
                if dispatch:
                    entry.state = State.RUNNING
            if dispatch:
                reported = _call_adapter(
                    self._execute,
                    self._scope,
                    entry.operation,
                    verified.payload,
                    lambda stage: self._progress(entry, stage),
                )
                if type(reported) is Outcome:
                    outcome = reported
        finally:
            if claimed:
                with self._lock:
                    status = self._settle(entry, outcome)
        return status

    def _progress(self, entry, stage):
        if type(stage) is Stage:
            with self._lock:
                if self._active is entry and entry.state is State.RUNNING:
                    entry.stage = stage

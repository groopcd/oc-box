"""Unserved host review and worker for future-client workspace booleans."""

from dataclasses import dataclass
import os
from secrets import token_hex
from threading import Lock
from time import monotonic
from typing import Callable

if __package__:
    from . import tui_storage, web_manager_access, web_manager_operations
    from . import web_manager_document_reads as documents, web_manager_owner as owners
    from . import workspace_preferences as preferences
else:
    import tui_storage
    import web_manager_access
    import web_manager_operations
    import web_manager_document_reads as documents
    import web_manager_owner as owners
    import workspace_preferences as preferences


_SAVE = web_manager_operations.Operation.SAVE_WORKSPACE_PREFERENCES
_CAPABILITY = web_manager_access.Capability.WORKSPACE_PREFERENCES
_REVIEW_SECONDS = 60


class SettingsError(ValueError):
    def __init__(self):
        super().__init__(
            "The selected workspace settings are unavailable for this review."
        )


def _record_binding(record):
    if (
        type(record) is not tui_storage.WorkspaceActionRecord
        or type(record.row) is not tui_storage.StorageRecord
        or record.project_condition != "present"
    ):
        raise SettingsError()
    return record.row, record.registry_identity, record.identity, record.fingerprint


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class SettingsPlan:
    """Host-only display data; show the selected target and exact old/new choices."""

    snapshot: preferences.BooleanSnapshot
    changes: tuple[tuple[str, bool], ...]


class SettingsWorker:
    """Adapter for one OperationCoordinator and one exact preapproved grant.

    The host supplies the original action record for the approved workspace.
    Bind ``prepare`` with the local proposed choices; a browser receipt supplies
    neither choices nor a target. Present its unchanged plan locally and call
    ``revalidate`` from ``confirm_and_dispatch`` only after explicit local
    approval. This adapter does not prompt, create a grant or run a service.
    Routes, current-selection retirement and coordinator lifetime are external;
    revoke the coordinator before replacing its authority. A coordinator fenced
    by an uncertain result must not be silently recreated to retry the write.
    """

    def __init__(
        self, box, scope, *, access, grant, record, read_only=False, demo=False
    ):
        if (
            read_only is not False
            or demo is not False
            or os.environ.get("OC_BOX_CONTAINER") == "1"
            or type(scope) is not web_manager_operations.Scope
            or type(access) is not web_manager_access.ManagerAccess
            or type(grant) is not web_manager_access.ManagerGrant
            or type(grant.scope) is not web_manager_access.ManagerScope
            or scope.workspace != grant.scope.workspace_id
            or scope.generation != grant.scope.owner_generation
        ):
            raise SettingsError()
        self._access = access
        self._grant = grant
        self._bind_record(box, scope, record)

    def _bind_record(self, box, scope, record):
        self._binding = _record_binding(record)
        if self._binding[0].workspace_id != scope.workspace:
            raise SettingsError()
        self._box = box
        self._scope = scope
        self._issued = None
        self._confirmed = None

    def _require_review(self, plan):
        # The legacy adapter has a distinct capability and the coordinator's
        # foreground confirmation. Document settings also pin the approval.
        pass

    def _require_permission(self, scope):
        if (
            os.environ.get("OC_BOX_CONTAINER") == "1"
            or type(scope) is not web_manager_operations.Scope
            or scope != self._scope
        ):
            raise SettingsError()
        grant = self._grant
        if (
            self._access.require(
                grant,
                browser=grant.browser,
                origin=grant.scope.manager_origin,
                capability=_CAPABILITY,
            )
            is not grant.scope
        ):
            raise SettingsError()

    def _require_current(self, scope):
        self._require_permission(scope)
        record = tui_storage.read_workspace_action(self._box, scope.workspace)
        if _record_binding(record) != self._binding:
            raise SettingsError()
        self._require_permission(scope)
        return True

    def _snapshot(self, scope):
        self._require_current(scope)
        row, registry, identity, fingerprint = self._binding
        snapshot = preferences.read_boolean_snapshot(row.record_path, scope.workspace)
        if (
            snapshot.directory_identity != registry[-1]
            or snapshot.registration_identity != identity
            or snapshot.registration_fingerprint != fingerprint
        ):
            raise SettingsError()
        self._require_permission(scope)
        return snapshot

    def prepare(self, scope, operation, *, changes):
        self._issued = self._confirmed = None
        if operation is not _SAVE:
            return None
        choices = preferences.boolean_changes(changes)
        plan = SettingsPlan(self._snapshot(scope), choices)
        self._issued = plan
        return plan

    def revalidate(self, plan):
        self._confirmed = None
        if type(plan) is not SettingsPlan or plan is not self._issued:
            return None
        self._require_review(plan)
        if self._snapshot(self._scope) != plan.snapshot:
            return None
        self._confirmed = plan
        return web_manager_operations.RevalidatedPlan(plan, plan)

    def execute(self, scope, operation, plan, report_stage):
        stage = web_manager_operations.Stage
        outcome = web_manager_operations.Outcome
        confirmed = self._confirmed
        self._issued = self._confirmed = None
        if (
            operation is not _SAVE
            or type(plan) is not SettingsPlan
            or plan is not confirmed
        ):
            return outcome.REFUSED
        try:
            self._require_review(plan)
            report_stage(stage.PREPARING)
            self._require_current(scope)

            def authorize():
                self._require_review(plan)
                self._require_current(scope)
                report_stage(stage.APPLYING)
                return True

            preferences.save_reviewed_booleans(
                plan.snapshot, dict(plan.changes), authorize=authorize
            )
        except preferences.ReviewedSaveUnverified:
            return outcome.UNCERTAIN
        except (
            SettingsError,
            preferences.PreferenceError,
            tui_storage.StorageError,
            web_manager_access.ManagerAccessError,
        ):
            return outcome.REFUSED
        try:
            report_stage(stage.VERIFYING)
            self._require_current(scope)
        except (
            SettingsError,
            tui_storage.StorageError,
            web_manager_access.ManagerAccessError,
        ):
            return outcome.UNCERTAIN
        return outcome.COMPLETED


@dataclass(frozen=True, slots=True, eq=False, init=False)
class SettingsRequest:
    """Only proposed finite booleans, with no target or approval fields."""

    changes: tuple[tuple[str, bool], ...]

    def __init__(self, changes):
        object.__setattr__(self, "changes", preferences.boolean_changes(changes))


@dataclass(frozen=True, slots=True, eq=False)
class LocalSettingsReview:
    """Foreground display of the exact old and proposed values; no paths."""

    workspace: str
    changes: tuple[tuple[str, bool | None, bool], ...]
    saved: tuple[tuple[str, bool | None], ...]


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _PendingSettings:
    receipt: str
    request: SettingsRequest
    observe: Callable[[], SettingsRequest | None]
    deadline: float


class _DocumentSettingsWorker(SettingsWorker):
    def __init__(self, bridge, record):
        self._bridge = bridge
        self._bind_record(bridge._owner.owner.box, bridge._scope, record)

    def _require_permission(self, scope):
        if (
            scope is not self._scope
            or os.environ.get("OC_BOX_CONTAINER") == "1"
            or not owners._foreground(self._bridge._owner)
        ):
            raise SettingsError()
        self._bridge._require_current()

    def _require_review(self, plan):
        with self._bridge._lock:
            if self._bridge._closed or self._bridge._approved is not plan:
                raise SettingsError()


class SettingsReviewBridge:
    """One host-owned broker for the original document; no transport is installed.

    The read grant anchors only launch continuity. A future mutation transport
    must separately admit an operation-bound settings proposal for this exact
    document, and supply a bounded, revocable host observation of that request.
    No read request, origin header or ReadGrant can approve a write. Only the
    original foreground can present and confirm an exact proposed change.
    """

    def __init__(self, document, grant, *, read_only=False, demo=False):
        if (
            read_only is not False
            or demo is not False
            or os.environ.get("OC_BOX_CONTAINER") == "1"
            or type(document) is not documents._DocumentReads
            or type(grant) is not documents.ReadGrant
            or not owners._foreground(document._owner)
        ):
            raise SettingsError()
        self._owner, self._document, self._grant = document._owner, document, grant
        deadline = monotonic() + owners._OBSERVE_SECONDS
        if not document._observe_grant(grant, deadline=deadline):
            raise SettingsError()
        identity = grant.scope.service
        self._scope = web_manager_operations.Scope(
            identity.workspace_id, token_hex(16), identity.generation
        )
        try:
            record = tui_storage.read_workspace_action(
                self._owner.owner.box, identity.workspace_id
            )
            if (
                record.row.record_path != self._owner.owner.path
                or record.data != self._owner.data
                or not document._claim_settings_context(grant)
            ):
                raise SettingsError()
            self._worker = _DocumentSettingsWorker(self, record)
        except Exception:
            raise SettingsError() from None
        self._lock = Lock()
        self._closed = self._reviewing = False
        self._pending = self._approved = None
        self._used = set()
        self._coordinator = web_manager_operations.OperationCoordinator(
            self._scope,
            operations=frozenset({_SAVE}),
            prepare=self._prepare,
            execute=self._worker.execute,
        )

    def _observe(self, request, observe, deadline):
        try:
            return (
                monotonic() < deadline
                and observe() is request
                and self._document._observe_grant(
                    self._grant,
                    deadline=min(deadline, monotonic() + owners._OBSERVE_SECONDS),
                )
                and observe() is request
                and monotonic() < deadline
            )
        except Exception:
            return False

    def _require_current(self):
        with self._lock:
            pending = self._pending
            if self._closed or not self._reviewing or pending is None:
                raise SettingsError()
        if not self._observe(pending.request, pending.observe, pending.deadline):
            raise SettingsError()
        with self._lock:
            if (
                self._closed
                or self._pending is not pending
                or monotonic() >= pending.deadline
            ):
                raise SettingsError()
        return pending

    def _prepare(self, scope, operation):
        pending = self._require_current()
        return self._worker.prepare(
            scope, operation, changes=dict(pending.request.changes)
        )

    def request(self, proposal, *, observe, expires_at=None):
        """Queue one proposal already independently authenticated by host transport.

        ``observe`` must return this exact immutable proposal only while its
        original settings proof and document are current. Not an HTTP callback,
        browser assertion, read proof, or a request-worker lifetime.
        """
        if type(proposal) is not SettingsRequest or not callable(observe):
            return None
        deadline = min(self._grant.expires_at, monotonic() + _REVIEW_SECONDS)
        if expires_at is not None:
            if type(expires_at) not in (
                int,
                float,
            ) or not monotonic() < expires_at < float("inf"):
                return None
            deadline = min(deadline, expires_at)
        if not self._observe(proposal, observe, deadline):
            return None
        with self._lock:
            if (
                self._closed
                or self._reviewing
                or monotonic() >= deadline
                or proposal in self._used
                or len(self._used) >= web_manager_operations.MAX_RECEIPTS
                or not self._document._grant_is_current(self._grant)
            ):
                return None
            if self._pending is not None:
                if monotonic() < self._pending.deadline:
                    return None
                self._coordinator.cancel(self._scope, self._pending.receipt)
                self._pending = None
            receipt = self._coordinator.request(self._scope, _SAVE)
            if receipt is not None:
                self._used.add(proposal)
                self._pending = _PendingSettings(receipt, proposal, observe, deadline)
            return receipt

    def review_local(self, receipt, *, confirm_local):
        """Foreground only; return a fixed coordinator result, never the plan."""
        if (
            type(receipt) is not str
            or not callable(confirm_local)
            or not owners._foreground(self._owner)
        ):
            return None
        with self._lock:
            pending = self._pending
            if (
                self._closed
                or self._reviewing
                or pending is None
                or pending.receipt != receipt
            ):
                return None
            self._reviewing = True
        try:
            local = self._coordinator.review(self._scope, receipt)
            if local is None:
                return self._coordinator.status(self._scope, receipt)
            plan = local.plan
            saved = dict(plan.snapshot.saved)
            displayed = LocalSettingsReview(
                self._scope.workspace,
                tuple((name, saved[name], value) for name, value in plan.changes),
                plan.snapshot.saved,
            )

            def cancelled():
                return (
                    self._closed
                    or monotonic() >= pending.deadline
                    or not self._document._grant_is_current(self._grant)
                )

            def revalidate(exact):
                self._require_current()
                if (
                    cancelled()
                    or confirm_local(
                        displayed, deadline=pending.deadline, cancelled=cancelled
                    )
                    is not displayed
                    or cancelled()
                    or not owners._foreground(self._owner)
                ):
                    return None
                self._require_current()
                with self._lock:
                    if self._closed:
                        return None
                    self._approved = exact
                return self._worker.revalidate(exact)

            return self._coordinator.confirm_and_dispatch(local, revalidate=revalidate)
        finally:
            with self._lock:
                self._pending = self._approved = None
                self._reviewing = False

    def close(self):
        with self._lock:
            self._closed = True
            self._pending = self._approved = None
        self._coordinator.revoke()

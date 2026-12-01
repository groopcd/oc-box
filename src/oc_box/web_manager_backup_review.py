"""Unserved, exact-workspace Backup/Restore review and private inspection."""

from dataclasses import dataclass
from enum import Enum
import os
from pathlib import Path

if __package__:
    from . import tui_operations, tui_sessions, tui_storage, web_manager_access
    from . import web_manager_operations as operations
    from .web_manager_session_actions import SessionSelection, _Metadata
else:
    import tui_operations
    import tui_sessions
    import tui_storage
    import web_manager_access
    import web_manager_operations as operations
    from web_manager_session_actions import SessionSelection, _Metadata


_WB = operations.Operation.WORKSPACE_BACKUP
_WI = operations.Operation.WORKSPACE_INSPECT
_WR = operations.Operation.WORKSPACE_RESTORE
_SB = operations.Operation.SESSION_BACKUP
_SI = operations.Operation.SESSION_INSPECT
_SR = operations.Operation.SESSION_RESTORE
_SESSION = frozenset({_SB, _SI, _SR})
_CREATE = frozenset({_WB, _SB})
_RESTORE = frozenset({_WR, _SR})
_INSPECT = frozenset({_WI, _SI})
OPERATIONS = _CREATE | _RESTORE | _INSPECT


class ArchiveKind(Enum):
    FULL = "full"
    PORTABLE = "portable"
    WORKSPACE = "workspace"  # Full/portable remains unauthenticated until unlock.
    SESSION = "session"


class ExecutionGap(Enum):
    WORKSPACE_DRAIN_REQUIRED = "workspace-drain-and-exclusivity-unavailable"
    WORKSPACE_RESTORE_UNAVAILABLE = "fresh-workspace-restore-handoff-unavailable"
    SESSION_SOURCE_REQUIRED = "original-session-catalog-and-reviewed-paths-unavailable"
    SESSION_INSPECTION_UNAVAILABLE = "reviewed-session-archive-inspection-unavailable"


_GAPS = {
    _WB: ExecutionGap.WORKSPACE_DRAIN_REQUIRED,
    _WR: ExecutionGap.WORKSPACE_RESTORE_UNAVAILABLE,
    _SB: ExecutionGap.SESSION_SOURCE_REQUIRED,
    _SR: ExecutionGap.SESSION_SOURCE_REQUIRED,
    _SI: ExecutionGap.SESSION_INSPECTION_UNAVAILABLE,
}


class BackupReviewError(ValueError):
    def __init__(self):
        super().__init__("The selected workspace archive review is unavailable.")


def _absolute(path):
    return (
        type(path) is str
        and 0 < len(path) <= 4096
        and Path(path).is_absolute()
        and all(char.isprintable() for char in path)
    )


@dataclass(frozen=True, slots=True, repr=False)
class ArchiveChoice:
    """Local only. No host configuration, native auth, identities or recipients."""

    archive: str
    destination: str | None = None
    portable: bool = False

    def __post_init__(self):
        if (
            not _absolute(self.archive)
            or (self.destination is not None and not _absolute(self.destination))
            or type(self.portable) is not bool
        ):
            raise BackupReviewError()


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class BackupPlan:
    """Display locally only; browser receipts never contain this plan."""

    operation: operations.Operation
    workspace: str
    session_id: str | None
    archive_kind: ArchiveKind
    archive: str
    destination: str | None
    review: str
    execution_gap: ExecutionGap | None


def _record_binding(record):
    if (
        type(record) is not tui_storage.WorkspaceActionRecord
        or type(record.row) is not tui_storage.StorageRecord
        or record.project_condition != "present"
    ):
        raise BackupReviewError()
    return record.row, tui_operations._workspace_bindings(record)


def _review_archive_kind(operation, request):
    session_action = operation in _SESSION
    if operation in _CREATE:
        if session_action:
            return ArchiveKind.SESSION
        return ArchiveKind.PORTABLE if request["portable"] else ArchiveKind.FULL
    kind = ArchiveKind.SESSION if session_action else ArchiveKind.WORKSPACE
    if (
        tui_operations.archive_kind(
            request["backup"], expected=request["bindings"]["backup_file"]
        )
        != kind.value
    ):
        raise BackupReviewError()
    return kind


_REFUSALS = (
    BackupReviewError,
    tui_operations.OperationError,
    tui_sessions.CatalogError,
    tui_storage.StorageError,
    web_manager_access.ManagerAccessError,
    OSError,
)


class BackupReviewWorker:
    """One local foreground coordinator for one original workspace/grant.

    Bind ``prepare`` to a typed choice selected independently on the host. A
    browser supplies only an operation enum and receives coordinator status.
    Pass ``approved=True`` only after showing the exact plan locally. For
    session reviews the producer keeps its original counted lease and attests
    the exact current selection object with a bounded observation.

    Only workspace inspection has an executable path. The other plans carry
    fixed gaps and always refuse dispatch; they cannot be turned into raw
    TUI requests. Do not retry an uncertain inspection automatically.
    """

    def __init__(
        self,
        runtime,
        scope,
        *,
        access,
        grant,
        record,
        selection=None,
        observe_selection=None,
        read_only=False,
        demo=False,
    ):
        if (
            os.environ.get("OC_BOX_CONTAINER") == "1"
            or demo is not False
            or type(read_only) is not bool
            or type(scope) is not operations.Scope
            or type(access) is not web_manager_access.ManagerAccess
            or type(grant) is not web_manager_access.ManagerGrant
            or type(grant.scope) is not web_manager_access.ManagerScope
            or scope.workspace != grant.scope.workspace_id
            or scope.generation != grant.scope.owner_generation
            or (
                selection is not None
                and (
                    type(selection) is not SessionSelection
                    or selection.grant is not grant
                    or not callable(observe_selection)
                )
            )
        ):
            raise BackupReviewError()
        self._binding = _record_binding(record)
        if self._binding[0].workspace_id != scope.workspace:
            raise BackupReviewError()
        self._runtime, self._scope = runtime, scope
        self._access, self._grant = access, grant
        self._selection, self._observe_selection = selection, observe_selection
        self._read_only = read_only
        self._controller = tui_operations.OperationController(
            runtime, read_only=read_only
        )
        self._issued = self._desktop = self._choice = self._confirmed = None

    def _require_grant(self, scope, operation):
        grant = self._grant
        if (
            os.environ.get("OC_BOX_CONTAINER") == "1"
            or type(scope) is not operations.Scope
            or scope != self._scope
            or (self._read_only and operation not in _INSPECT)
            or self._access.require(
                grant,
                browser=grant.browser,
                origin=grant.scope.manager_origin,
                capability=(
                    web_manager_access.Capability.RESTORE
                    if operation in _RESTORE
                    else web_manager_access.Capability.BACKUP
                ),
            )
            is not grant.scope
        ):
            raise BackupReviewError()

    def _session_row(self, directory):
        selected = self._selection
        if selected is None or selected.directory != directory:
            raise BackupReviewError()
        catalog = selected.catalog
        try:
            live = self._observe_selection()
        except Exception:
            raise BackupReviewError() from None
        if (
            live is not selected
            or catalog.origin != "workspace"
            or catalog.store != self._scope.workspace
            or catalog.request is not selected._request
            or catalog.ownership is not selected._ownership
            or catalog.managed_ids
        ):
            raise BackupReviewError()
        row = catalog.retained_session(selected.session_id, directory=directory)
        if _Metadata.from_row(row) != selected._metadata:
            raise BackupReviewError()
        return row

    def _current(self, scope, operation):
        self._require_grant(scope, operation)
        record = tui_storage.read_workspace_action(self._runtime, scope.workspace)
        if _record_binding(record) != self._binding:
            raise BackupReviewError()
        row, directory = None, None
        if operation in _SESSION:
            directory = self._runtime.container_project(record.data)
            row = self._session_row(directory)
            selected = self._selection
            if selected.catalog.read_session(selected.session_id) != row:
                raise BackupReviewError()
            selected.catalog.observe_ownership((selected.session_id,))
            if self._session_row(directory) != row:
                raise BackupReviewError()
        self._require_grant(scope, operation)
        return row, directory

    def _desktop_plan(self, scope, operation, choice):
        row, directory = self._current(scope, operation)
        if (
            type(choice) is not ArchiveChoice
            or (choice.portable and operation is not _WB)
            or ((choice.destination is not None) != (operation is _WR))
        ):
            raise BackupReviewError()
        session_action = operation in _SESSION
        desktop = self._controller.prepare(
            operation.value,
            workspace=scope.workspace,
            backup=choice.archive,
            destination=directory if operation is _SR else choice.destination,
            portable=choice.portable,
            origin="workspace" if session_action else None,
            store=scope.workspace if session_action else None,
            session=row if operation is _SB else None,
        )
        try:
            request = desktop.request
            if request["project"] != self._binding[0].project or any(
                request["bindings"].get(key) != value
                for key, value in self._binding[1].items()
            ):
                raise BackupReviewError()
            kind = _review_archive_kind(operation, request)
            if self._current(scope, operation) != (row, directory):
                raise BackupReviewError()
            return desktop, kind, row
        except BaseException:
            self._controller.cancel(desktop)
            raise

    def prepare(self, scope, operation, *, choice):
        self._controller.cancel(self._desktop)
        self._issued = self._desktop = self._choice = self._confirmed = None
        if type(operation) is not operations.Operation or operation not in OPERATIONS:
            return None
        desktop, kind, row = self._desktop_plan(scope, operation, choice)
        self._choice, self._desktop = choice, desktop
        self._issued = plan = BackupPlan(
            operation,
            scope.workspace,
            row["id"] if row else None,
            kind,
            desktop.request["backup"],
            desktop.request["destination"],
            desktop.review,
            _GAPS.get(operation),
        )
        return plan

    def revalidate(self, plan, *, approved=False):
        self._confirmed = None
        if (
            approved is not True
            or type(plan) is not BackupPlan
            or plan is not self._issued
        ):
            return None
        self._current(self._scope, plan.operation)
        request = self._controller.confirm(self._desktop, self._desktop.confirmation)
        self._current(self._scope, plan.operation)
        self._confirmed = request
        return operations.RevalidatedPlan(plan, plan)

    def execute(self, scope, operation, plan, report_stage):
        issued, request, choice = self._issued, self._confirmed, self._choice
        self._issued = self._desktop = self._choice = self._confirmed = None
        if (
            type(plan) is not BackupPlan
            or plan is not issued
            or operation is not plan.operation
            or request is None
        ):
            return operations.Outcome.REFUSED
        try:
            report_stage(operations.Stage.PREPARING)
            fresh, kind, _ = self._desktop_plan(scope, operation, choice)
            self._controller.cancel(fresh)
            if (
                fresh.request != request
                or kind is not plan.archive_kind
                or plan.execution_gap is not None
            ):
                return operations.Outcome.REFUSED
        except _REFUSALS:
            return operations.Outcome.REFUSED
        # A regular child exit is insufficient; the pinned foreground child
        # must independently acknowledge the authenticated workspace inspection.
        report_stage(operations.Stage.APPLYING)
        result = tui_operations.handoff_reviewed_workspace_inspection(
            self._runtime, request
        )
        if result is tui_operations.InspectionOutcome.REFUSED:
            return operations.Outcome.REFUSED
        if result is not tui_operations.InspectionOutcome.VERIFIED:
            return operations.Outcome.UNCERTAIN
        try:
            report_stage(operations.Stage.VERIFYING)
            self._current(scope, operation)
        except _REFUSALS:
            return operations.Outcome.UNCERTAIN
        return operations.Outcome.COMPLETED

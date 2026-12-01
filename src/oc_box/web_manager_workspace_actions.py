"""Foreground review and retired handoff for Studio workspace operations.

An authenticated document adapter may call only request/status/cancel, with
its own exact grant. It cannot provide paths, approvals, or retirement
evidence. The foreground owner consumes the one surviving LocalResult.
"""

from dataclasses import dataclass
from enum import Enum
from pathlib import Path
import os
import secrets
import select
import sys
from threading import Lock, current_thread, main_thread
from time import monotonic

if __package__:
    from . import tui_operations, tui_storage, web_manager_backup_review as backup
    from . import (
        web_manager_operations as operations,
        workspace_control,
        workspace_service,
    )
    from . import web_studio_guest_durable_fence as guest_fence
    from .web_guest_worker_drain import DrainReview, _PendingTerminal
    from .web_manager_document_reads import ReadGrant
else:
    import tui_operations
    import tui_storage
    import web_manager_backup_review as backup
    import web_manager_operations as operations
    import web_studio_guest_durable_fence as guest_fence
    import workspace_control
    import workspace_service
    from web_guest_worker_drain import DrainReview, _PendingTerminal
    from web_manager_document_reads import ReadGrant


_BACKUP = operations.Operation.WORKSPACE_BACKUP
_INSPECT = operations.Operation.WORKSPACE_INSPECT
_RESTORE = operations.Operation.WORKSPACE_RESTORE
_REMOVE = operations.Operation.WORKSPACE_PURGE
_SESSION_BACKUP = operations.Operation.SESSION_BACKUP
_EFFECT_OPERATIONS = frozenset({_BACKUP, _INSPECT, _RESTORE})
_WRITERS = frozenset({_BACKUP, _RESTORE, _SESSION_BACKUP})
OPERATIONS = _EFFECT_OPERATIONS | {_REMOVE}
_REVIEW_SECONDS = 120
_HANDOFF_SECONDS = 300
_ARCHIVE_RESULT_SECONDS = 300
_HANDOFF_REFUSALS = backup._REFUSALS + (
    guest_fence.GuestFenceError,
    workspace_control.ControlError,
)


class _RemovalBlock(Enum):
    ORIGINAL_NOT_FINALIZED = "The original Studio run has not finalized."
    MANAGED_LIFETIME_UNRESOLVED = (
        "The managed-guest lifetime is unresolved; this workspace remains fenced. "
        "A stored retirement receipt cannot authorize removal."
    )
    LIFETIME_UNVERIFIED = "The original workspace lifetime could not be verified."


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _RemovalReview:
    """Local identity display only. Not a purge plan or a stopped witness."""

    workspace: str
    project: str
    container_name: str
    container_id: str
    volume_name: str
    block: _RemovalBlock

    def display(self):
        return (
            f"\nStorage removal review for workspace {self.workspace}\n"
            f"Project (retain): {self.project!a}\n"
            f"Original container: {self.container_name} ({self.container_id})\n"
            f"Registered private home: {self.volume_name}\n"
            f"{self.block.value}\n"
            "Studio has no removal path for this workspace. Guarded discard "
            "requires its own matching runtime fence; stale cleanup requires "
            "a missing project. The available volume removal selector is a "
            "name, not an immutable volume identity. Studio will not restart "
            "the container for ordinary purge or remove an unverified volume. "
            "The project, history, archives and resources were not changed.\n"
        )


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _SessionBackupPlan:
    root: str
    members: tuple
    output: Path
    parent_identity: tuple


def _session_member_matches(info, member):
    ident, parent, project, directory, subpath, _ = member
    return (
        type(info) is dict
        and info.get("id") == ident
        and info.get("parentID") == parent
        and ("parentID" in info) == (parent is not None)
        and info.get("projectID") == project
        and type(location := info.get("location")) is dict
        and location.get("directory") == directory
        and "workspaceID" not in location
        and "workspaceID" not in info
        and info.get("subpath") == subpath
        and ("subpath" in info) == (subpath is not None)
    )


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _Review:
    operation: operations.Operation
    choice: backup.ArchiveChoice | None
    plan: tui_operations.OperationPlan | _RemovalReview | _SessionBackupPlan


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _ArchiveResultAudience:
    """Identity minted by the original document's verified proposal broker."""

    scope: operations.Scope
    proposal: bytes
    operation: operations.Operation

    def __post_init__(self):
        if (
            type(self.scope) is not operations.Scope
            or type(self.proposal) is not bytes
            or len(self.proposal) != 32
            or any(self.proposal[24:])
            or type(self.operation) is not operations.Operation
            or self.operation not in _WRITERS
        ):
            raise ValueError("Invalid archive result audience.")


class _ArchiveResult:
    """One detached fixed result; only its exact in-process audience may take it.

    The proposal bytes alone are not authorization. A future carrier must
    prove the audience independently before drain and retain that object.
    """

    __slots__ = ("_audience", "_deadline", "_state", "_lock")

    def __init__(self, audience, deadline, state):
        self._audience, self._deadline, self._state = audience, deadline, state
        self._lock = Lock()

    def __reduce__(self):
        raise TypeError("An archive result cannot be copied or serialized.")

    def take(self, audience):
        with self._lock:
            if monotonic() >= self._deadline:
                self._audience = self._state = None
            if self._audience is None or self._audience is not audience:
                return None
            result = (audience.operation, self._state)
            self._audience = self._state = None
            return result


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _FinishedArchive:
    status: operations.Status
    delivery: _ArchiveResult | None


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _ResidentArchiveHandoff:
    """Local only: identity of one approved writer and its original launch."""

    actions: "WorkspaceActions"
    result: operations.LocalResult
    audience: _ArchiveResultAudience | None = None
    result_deadline: float = 0
    session_backup: _SessionBackupPlan | None = None

    def verified_release(self, retained, archive_receipt, release):
        if __package__:
            from . import web_manager_foreground as foreground
            from . import web_manager_retained as lifetime
            from . import web_studio_guest_host_history as history
            from . import web_studio_guest_native_host as native
            from . import web_studio_guest_passive_stop as passive
            from . import web_studio_guest_prepared_carrier as prepared
        else:
            import web_manager_foreground as foreground
            import web_manager_retained as lifetime
            import web_studio_guest_host_history as history
            import web_studio_guest_native_host as native
            import web_studio_guest_passive_stop as passive
            import web_studio_guest_prepared_carrier as prepared

        action = self.actions
        launch, resident = action._launch, action._resident
        custody, producer, run = resident.custody, resident._producer, resident.run
        # A durable receipt alone says nothing about the live owner's reap,
        # which engine stopped it, or whether the retained lock was released.
        stop = getattr(custody, passive._CLAIM, None)
        if not (
            retained is action._retained
            and lifetime._active is None
            and type(release) is lifetime.Release
            and release is retained._release
            and release.verdict is DrainReview.VERIFIED
            and retained._resident_launch is launch
            and launch._workspace_handoff is self
            and launch.outcome is foreground.Outcome.CLOSED
            and retained._resident_owner is launch.owner is resident
            and resident.identity is launch._identity
            and retained._resident_producer is producer
            and producer._owner is retained.owner
            and retained.owner._retained_studio is None
            and retained._held[1] is producer._proof._lock_file
            and retained._held[1].closed
            and retained._context.get(workspace_service.LIFECYCLE_LOCK) is None
            and workspace_service.LIFECYCLE_LOCK.get() is None
            and workspace_service.live_connection() is None
            and action._runtime.runtime_safeguard.current() is None
            and resident._same_custody()
            and custody._on_owner_thread()
            and custody._result is native.Result.RECEIPT_RECORDED
            and type(custody.exit_code) is int
            and custody.exit_code == custody._child.returncode == 0
            and custody._input.closed
            and custody._output.closed
            and type(stop) is passive._Pass
            and stop.foreground is launch
            and stop.owner is resident
            and stop.producer is producer
            and stop.custody is custody
            and stop.run is run
            and stop.ticket is run._ticket
            and stop.receipt is archive_receipt
            and stop.attempted
            and stop.child is None
            and run._release_attempted
            and run._blocked
            and run._target is producer._plan.target
        ):
            return False
        # Stop and release already verified the selected history disposition.
        # Use the receipt issued by this custody without reopening either store.
        if type(archive_receipt) is prepared.WorkspaceHistoryReceipt:
            if not (
                archive_receipt is custody._workspace_receipt
                and type(archive_receipt.source) is prepared.CheckedHistory
                and archive_receipt.source is launch._history is custody._checked
                and archive_receipt.source.identity is resident.identity
                and getattr(custody, history._CLAIM, None) is None
            ):
                return False
            pending = archive_receipt.source._terminal_pending
            if pending is None:
                return launch.retirement is DrainReview.VERIFIED
            # Only the exact workspace-only terminal closure that went
            # through the original stopped-runtime verifier qualifies here.
            return (
                type(pending) is _PendingTerminal
                and launch._workspace_only
                and launch.retirement is DrainReview.UNCONFIRMED
                and stop.terminal_pending is stop.terminal_stopped is pending
                and stop.terminal is not None
                and launch.terminal_prepared is stop.terminal
            )
        return (
            launch.retirement is DrainReview.VERIFIED
            and type(archive_receipt) is history.HostHistoryReceipt
            and archive_receipt.source is launch._history is custody._checked
            and type(archive_receipt._pass) is history._Pass
            and archive_receipt._pass is getattr(custody, history._CLAIM, None)
            and archive_receipt._pass.receipt is archive_receipt
        )


def _writer_copy(operation, state, *, finalized):
    if not finalized:
        return "Original Studio finalization was not verified. No archive writer ran."
    if state is operations.State.COMPLETED:
        if operation is _BACKUP:
            return "The encrypted workspace backup was saved and verified."
        if operation is _SESSION_BACKUP:
            return "The encrypted session tree was saved and verified."
        return "The workspace was restored to the reviewed fresh destination and verified stopped."
    if state is operations.State.REFUSED:
        return "The archive operation was refused before writer dispatch."
    return (
        "The archive operation could not be verified. No automatic retry; "
        "check the host terminal and the reviewed paths before proceeding."
    )


def finish_resident_archive(retained, *, archive_receipt, release):
    """Finish the original Studio launch's sole writer handoff, if any.

    The lifecycle caller invokes this once, outside its retained context,
    after the existing history/reap/stop/release sequence, with the exact
    workspace-history or host-archive receipt used for that stop. Pass None for
    missing release/receipt on a terminal lifecycle failure; this abandons
    the handoff without running a writer. Nothing here does lifecycle work.
    """
    if current_thread() is not main_thread():
        return None
    launch = retained._resident_launch
    handoff = getattr(launch, "_workspace_handoff", None)
    if type(handoff) is not _ResidentArchiveHandoff:
        return None
    action = handoff.actions
    if retained is not action._retained or launch is not action._launch:
        return None
    return action._finish_resident(handoff, archive_receipt, release)


def _local_line(terminal, prompt, *, deadline, cancelled):
    """Canonical host input only, bounded to a single full line."""
    terminal.discard_typeahead()
    terminal.write(prompt, deadline=deadline)
    while not cancelled() and monotonic() < deadline:
        terminal.check()
        if not select.select([terminal.fd], [], [], 0.1)[0]:
            continue
        terminal.check()
        if cancelled() or monotonic() >= deadline:
            return None
        try:
            data = os.read(terminal.fd, 4097)
        except BlockingIOError:
            continue
        if not data.endswith(b"\n") or data.count(b"\n") != 1:
            return None
        return data[:-1].decode("utf-8").removesuffix("\r")
    return None


def _terminal_copy(text):
    # Never run escape sequences or Unicode display controls embedded in paths.
    return "".join(
        char if char == "\n" or 32 <= ord(char) <= 126 else ascii(char)[1:-1]
        for char in text
    )


class WorkspaceActions:
    """One exact original Studio launch, with a separate local operation review.

    Construct on the held foreground after a distinct host capability approval.
    Browser transport still has to authenticate its exact document and admit a
    closed Operation; passing a read grant to this class does not grant writes.
    The producer stops serving after review_local returns a LocalResult, runs its
    existing retirement, then calls finish_local on the SAME launch. A pending
    drain may be observed again; the operation never repeats. No stop, restart,
    sync, purge fallback, or caller-supplied command is provided here.
    A resident writer additionally requires the exact retained-scope finalization
    via finish_resident_archive; a legacy retirement is not resident evidence.
    """

    def __init__(self, launch, grant, *, approved_operations, read_only=False):
        if __package__:
            from . import web_manager_foreground, web_manager_retained
            from .web_studio_guest_resident_producer import HeldResidentOwner
        else:
            import web_manager_foreground
            import web_manager_retained
            from web_studio_guest_resident_producer import HeldResidentOwner

        tui_operations._host_guard()
        tui_operations._require_foreground()
        if (
            type(launch) is not web_manager_foreground._ForegroundLaunch
            or type(grant) is not ReadGrant
            or grant.scope.service is not launch._identity
            or launch.state is None
            or launch.state._reads._owner is not launch.owner
            or type(approved_operations) is not frozenset
            or not approved_operations
            or any(
                type(operation) is not operations.Operation
                for operation in approved_operations
            )
            or (
                not approved_operations <= OPERATIONS
                and not (
                    launch._settings
                    and approved_operations == frozenset({_SESSION_BACKUP})
                )
            )
            or type(read_only) is not bool
            or (read_only and approved_operations != frozenset({_INSPECT}))
        ):
            raise backup.BackupReviewError()
        resident = launch.owner if type(launch.owner) is HeldResidentOwner else None
        if _SESSION_BACKUP in approved_operations and resident is None:
            raise backup.BackupReviewError()
        proof = launch.owner if resident is None else resident._producer._proof
        retained = proof.owner._retained_studio
        if (
            type(retained) is not web_manager_retained._RetainedStudio
            or (resident is None and proof._foreground_studio is not launch)
            or (
                resident is not None
                and (
                    resident.owner is not proof.owner
                    or resident.identity is not launch._identity
                    or retained._original_resident_launch() is not launch
                    or resident._producer._reviewed_gateway is not launch.transport
                    or not resident._control_withheld()
                )
            )
        ):
            raise backup.BackupReviewError()
        retained._require_held()
        self._launch, self._retained, self._grant = launch, retained, grant
        self._reads = launch.state._reads
        self._resident = resident
        self._runtime = proof.owner.box
        self._controller = tui_operations.OperationController(
            self._runtime, read_only=read_only
        )
        self._approved = approved_operations
        self._scope = operations.Scope(
            grant.scope.workspace_id, secrets.token_hex(16), launch._identity.generation
        )
        self._check_document()
        record = tui_storage.read_workspace_action(self._runtime, self._scope.workspace)
        self._binding = backup._record_binding(record)
        if record.row.record_path != proof.owner.path or record.data != proof.data:
            raise backup.BackupReviewError()
        self._coordinator = operations.OperationCoordinator(
            self._scope,
            operations=self._approved,
            prepare=self._prepare,
            execute=self._execute,
        )
        self._choice = self._result = self._opened = None
        self._resident_finalization = None

    def _check_document(self):
        self._retained._require_held()
        if (
            self._resident is not None
            and (
                self._retained._original_resident_launch() is not self._launch
                or not self._resident._control_withheld()
            )
        ) or not self._reads._observe_grant(self._grant, deadline=monotonic() + 3):
            raise backup.BackupReviewError()

    def _current(self):
        proof = (
            self._launch.owner
            if self._resident is None
            else self._resident._producer._proof
        )
        record = tui_storage.read_workspace_action(self._runtime, self._scope.workspace)
        if (
            backup._record_binding(record) != self._binding
            or record.row.record_path != proof.owner.path
            or record.data != proof.data
            or self._runtime.maintenance_host_env() != proof._engine_env
        ):
            raise backup.BackupReviewError()
        return record

    def _review_removal(self, record):
        identity = self._launch._identity
        workspace = self._scope.workspace
        name, volume = "oc-box-" + workspace, "oc-box-home-" + workspace
        if (
            identity.workspace_id != workspace
            or record.row.workspace_id != workspace
            or record.data.get("container") != name
            or record.data.get("home_volume") != volume
        ):
            raise backup.BackupReviewError()
        # lookup() is read-only and advisory. Even an absent slot or a visible
        # receipt is not a finalized-scope outcome from the original owner.
        block = _RemovalBlock.LIFETIME_UNVERIFIED
        try:
            observed = guest_fence.lookup(record.row.record_path, workspace)
        except guest_fence.GuestFenceError:
            pass
        else:
            if observed.status is guest_fence.Status.ABSENT:
                # This review still runs while the original owner is held.
                block = _RemovalBlock.ORIGINAL_NOT_FINALIZED
            elif observed.status is guest_fence.Status.UNRESOLVED:
                block = _RemovalBlock.MANAGED_LIFETIME_UNRESOLVED
        return _RemovalReview(
            workspace, record.row.project, name, identity.container_id, volume, block
        )

    def _browser_current(self, grant):
        return grant is self._grant and self._reads._grant_is_current(grant)

    def request(self, grant, operation):
        if self._browser_current(grant):
            return self._coordinator.request(self._scope, operation)
        return None

    def status(self, grant, receipt):
        if self._browser_current(grant):
            return self._coordinator.status(self._scope, receipt)
        return None

    def cancel(self, grant, receipt):
        if self._browser_current(grant):
            return self._coordinator.cancel(self._scope, receipt)
        return None

    def _plan(self, operation, choice):
        if type(choice) is not backup.ArchiveChoice:
            raise backup.BackupReviewError()
        if operation is _RESTORE:
            project = Path(self._binding[0].project)
            target = Path(choice.destination)
            if target.is_relative_to(project) or project.is_relative_to(target):
                raise backup.BackupReviewError()
        plan = self._controller.prepare(
            operation.value,
            workspace=self._scope.workspace,
            backup=choice.archive,
            destination=choice.destination,
            portable=choice.portable,
        )
        try:
            backup._review_archive_kind(operation, plan.request)
            self._current()
            return plan
        except BaseException:
            self._controller.cancel(plan)
            raise

    def _session_output(self, output):
        if __package__:
            from . import session_backups
        else:
            import session_backups
        if not backup._absolute(str(output)):
            raise backup.BackupReviewError()
        output = tui_operations.real_path(output)
        if any(
            output.is_relative_to(Path(path))
            for path in (self._binding[0].project, self._binding[0].state_root)
        ):
            raise backup.BackupReviewError()
        with session_backups._parent(output, writing=True) as (parent, name):
            session_backups._absent(parent, name)
            info = os.fstat(parent)
            return output, (info.st_dev, info.st_ino)

    def _prepare_session_backup(self, choice, terminal, line, deadline, cancelled):
        if __package__:
            from . import (
                web_manager_resident_sessions as native,
                web_manager_tree_preflight as tree,
            )
        else:
            import web_manager_resident_sessions as native
            import web_manager_tree_preflight as tree

        if (
            type(choice) is not native._CatalogChoice
            or choice.identity is not self._launch._identity
        ):
            return None

        def confirm(scope, *, deadline, cancelled):
            if (
                scope.identity is not choice.identity
                or scope.session_id != choice.session_id
                or cancelled()
            ):
                return None
            answer = _local_line(
                terminal,
                f"\nSession backup source review: {scope.session_id}\n"
                "Inspect metadata across the original private store to verify its tree. "
                "Type REVIEW SESSION BACKUP to allow this read: ",
                deadline=deadline,
                cancelled=cancelled,
            )
            return scope if answer == "REVIEW SESSION BACKUP" else None

        observed = tree.inspect_tree(
            self._launch.transport,
            choice,
            confirm_local=confirm,
            current_choice=lambda: None if cancelled() else choice,
            deadline=deadline,
        )
        if (
            type(observed) is not tree.TreeObservation
            or observed.identity is not choice.identity
            or not observed.members
            or observed.members[0].session_id != choice.session_id
            or cancelled()
        ):
            return None
        output = line(
            "\nAbsolute, new .ocsession output on this host (Enter to decline): "
        )
        if not output or cancelled():
            return None
        output, parent = self._session_output(output)
        return _Review(
            _SESSION_BACKUP,
            None,
            _SessionBackupPlan(
                choice.session_id,
                tuple(
                    (
                        row.session_id,
                        row.parent_id,
                        row.project_id,
                        row.directory,
                        choice.project[3],
                        None,
                    )
                    for row in observed.members
                ),
                output,
                parent,
            ),
        )

    def _prepare(self, scope, operation):
        # _choice exists only within an explicitly invoked host review.
        if scope is not self._scope or self._choice is None:
            return None
        terminal, deadline, cancelled, archive_proven, session_choice = self._choice
        self._check_document()
        record = self._current()
        if not archive_proven(operation):
            return None

        def line(prompt):
            return _local_line(terminal, prompt, deadline=deadline, cancelled=cancelled)

        if operation is _SESSION_BACKUP:
            self._opened = self._prepare_session_backup(
                session_choice, terminal, line, deadline, cancelled
            )
        elif operation is _REMOVE:
            self._opened = _Review(operation, None, self._review_removal(record))
        else:
            path = line("\nAbsolute archive path on this host (Enter to decline): ")
            if not path:
                return None
            destination, portable = None, False
            if operation is _RESTORE:
                destination = line(
                    "Absolute NEW project path on this host (Enter to decline): "
                )
                if not destination:
                    return None
            elif operation is _BACKUP:
                kind = line("Type FULL or PORTABLE for the new backup: ")
                if kind not in {"FULL", "PORTABLE"}:
                    return None
                portable = kind == "PORTABLE"
            choice = backup.ArchiveChoice(path, destination, portable)
            self._opened = _Review(operation, choice, self._plan(operation, choice))
        return self._opened

    def review_local(
        self,
        terminal,
        receipt,
        *,
        until=None,
        archive_audience=None,
        session_choice=None,
    ):
        """Review one browser proposal on the original foreground only.

        LocalResult (legacy) or _ResidentArchiveHandoff means admission is
        fenced; retire the original launch next.
        A Status/None does not authorize retirement or imply approval.
        """
        tui_operations._require_foreground()
        self._check_document()
        if self._result is not None or self._choice is not None:
            return None
        deadline = min(self._grant.expires_at, monotonic() + _REVIEW_SECONDS)
        if until is not None:
            deadline = min(deadline, until)
        resident = getattr(self, "_resident", None)
        archive_broker = None
        if resident is not None and type(archive_audience) is _ArchiveResultAudience:
            if __package__:
                from .web_manager_workspace_proposals import WorkspaceProposals
            else:
                from web_manager_workspace_proposals import WorkspaceProposals

            broker = (
                self._reads._session_backup_proposals
                if archive_audience.operation is _SESSION_BACKUP
                else self._reads._workspace_proposals
            )
            if (
                type(broker) is WorkspaceProposals
                and broker._actions is self
                and broker._document is self._reads
            ):
                archive_broker = broker

        def archive_proven(operation):
            if resident is None or operation not in _WRITERS:
                return True
            return (
                archive_broker is not None
                and archive_audience.scope is self._scope
                and archive_audience.operation is operation
                and archive_broker.archive_proven(
                    archive_audience,
                    **(
                        {"session_choice": session_choice}
                        if operation is _SESSION_BACKUP
                        else {}
                    ),
                )
            )

        def cancelled():
            return (
                not self._reads._grant_is_current(self._grant)
                or monotonic() >= deadline
                or (status := self.status(self._grant, receipt)) is None
                or status.state is not operations.State.REVIEWING
                or (
                    archive_broker is not None
                    and not archive_proven(archive_audience.operation)
                )
            )

        def approve(review):
            if cancelled():
                return None
            if review.operation is _REMOVE:
                self._check_document()
                fresh = self._review_removal(self._current())
                # Do not solicit typed destructive approval when neither the
                # finalized owner nor the exclusive native executor is admitted.
                # No ordinary purge plan, argv, or handoff receipt is created.
                terminal.write(fresh.display(), deadline=deadline)
                return None
            if review.operation is _SESSION_BACKUP:
                plan = review.plan
                display = (
                    f"Workspace: {self._scope.workspace}\n"
                    f"Native project: {plan.members[0][2]!a}\n"
                    f"Directory: {plan.members[0][3]!a}\n"
                    f"Native subpath: {plan.members[0][4]!a}\n"
                    f"Archive: {str(plan.output)!a}\n"
                    "Ordered tree (local workspace, no remote worktree IDs):\n"
                    + "".join(
                        f"  {member[0]!a} parent={member[1]!a}\n"
                        for member in plan.members
                    )
                )
                instruction = (
                    "Approval disconnects Studio. The exact tree will be checked again on "
                    "the original owner. Only verified release permits the encrypted writer. "
                    "The password stays on this terminal.\n"
                )
                expected = "APPROVE SESSION BACKUP"
            elif resident is None:
                instruction = (
                    "\nStudio will disconnect the browser. Backup requires the original "
                    "container to be independently verified stopped; Studio will not stop it. "
                    "Restore targets the reviewed new directory only. Passwords are entered "
                    "later in the pinned controlling terminal.\n"
                )
                expected = "APPROVE HANDOFF"
                display = review.plan.review
            else:
                # Do not advertise the dashboard's legacy implicit stop.
                display = (
                    f"Workspace: {self._scope.workspace}\n"
                    f"Project: {review.plan.request['project']!a}\n"
                    f"Archive: {review.plan.request['backup']!a}\n"
                )
                if review.operation is _INSPECT:
                    instruction = (
                        "Inspection is read-only. The password prompt and authenticated "
                        "archive summary stay on this terminal.\n"
                    )
                    expected = "INSPECT ARCHIVE"
                else:
                    if review.operation is _BACKUP:
                        display += f"Backup kind: {'portable' if review.choice.portable else 'full'}\n"
                    else:
                        display += f"Fresh restore destination: {review.plan.request['destination']!a}\n"
                    instruction = (
                        "Approval closes this Studio connection and starts the original "
                        "owner's normal history and shutdown sequence. No writer will "
                        "run unless its native exit, stop and release are verified. "
                        "Studio rechecks the verified result connection before "
                        "committing. A later disconnect does not cancel a committed handoff. "
                        "The archive password stays on this terminal. The final result is "
                        "printed here and can be shown by a verified browser result connection.\n"
                    )
                    expected = "APPROVE ARCHIVE HANDOFF"
            phrase = _local_line(
                terminal,
                "\n"
                + _terminal_copy(display)
                + instruction
                + f"Type {expected} and press Enter: ",
                deadline=deadline,
                cancelled=cancelled,
            )
            if phrase != expected or cancelled():
                return None
            self._check_document()
            self._current()
            if review.operation is _SESSION_BACKUP:
                if self._session_output(review.plan.output) != (
                    review.plan.output,
                    review.plan.parent_identity,
                ):
                    return None
                if __package__:
                    from . import tui_operation_io
                else:
                    import tui_operation_io
                try:
                    tui_operation_io.protect_private_input()
                except tui_operation_io.CoreDumpPolicyError:
                    terminal.write(
                        "\nSession backup requires a verified file-based host core-dump policy.\n",
                        deadline=deadline,
                    )
                    return None
                request = review.plan
            else:
                request = self._controller.confirm(
                    review.plan, review.plan.confirmation
                )
            self._current()
            self._check_document()
            after_review = (
                monotonic() + _HANDOFF_SECONDS
                if resident is not None and review.operation in _WRITERS
                else deadline
            )
            return operations.RevalidatedPlan(
                review, (review.choice, request, after_review)
            )

        result_deadline = 0

        def admit_archive():
            nonlocal result_deadline
            result_deadline = monotonic() + _ARCHIVE_RESULT_SECONDS
            return archive_broker.seal_archive(
                archive_audience, deadline=result_deadline
            )

        self._choice = terminal, deadline, cancelled, archive_proven, session_choice
        try:
            displayed = self._coordinator.review(self._scope, receipt)
            if displayed is None:
                return self.status(self._grant, receipt)
            if resident is not None and displayed.plan.operation not in _WRITERS:
                return self._coordinator.confirm_and_dispatch(
                    displayed, revalidate=approve
                )
            self._result = self._coordinator.begin_local_handoff(
                displayed,
                revalidate=approve,
                admission=admit_archive if resident is not None else None,
            )
            if resident is not None and self._result is not None:
                handoff = _ResidentArchiveHandoff(
                    self,
                    self._result,
                    archive_audience,
                    result_deadline,
                    displayed.plan.plan
                    if displayed.plan.operation is _SESSION_BACKUP
                    else None,
                )
                self._launch._workspace_handoff = handoff
                return handoff
            return self._result or self.status(self._grant, receipt)
        finally:
            if self._opened is not None and self._opened.operation not in (
                _REMOVE,
                _SESSION_BACKUP,
            ):
                self._controller.cancel(self._opened.plan)
            self._choice = self._opened = None

    def finish_local(self, result):
        """Consume once after the exact launch/owner's existing retirement.

        Call outside the original lifecycle scope after retained.release() for
        writers; inspection can instead finish in the still-held original
        scope. An observed WAITING leaves the receipt alive without dispatch.
        """
        tui_operations._require_foreground()
        if getattr(self, "_resident", None) is not None:
            return None
        if result is None or result is not self._result:
            return None
        browser = self._launch.retirement
        if browser in (None, DrainReview.WAITING):
            return result.status()
        if browser is DrainReview.VERIFIED and result._entry.operation is not _INSPECT:
            release = self._retained._release
            if release is None or release.verdict is DrainReview.WAITING:
                return result.status()
            browser = release.verdict
        return self._coordinator.finish_local_handoff(
            result, drained=browser is DrainReview.VERIFIED
        )

    def _finish_resident(self, handoff, archive_receipt, release):
        result = handoff.result
        if result is not self._result or self._resident_finalization is not None:
            return None
        # Spend before observing evidence or dispatch. A failure is not permission
        # to try again, including loss of the controlling terminal.
        self._resident_finalization = (handoff, None)
        verified = False
        try:
            verified = handoff.verified_release(
                self._retained, archive_receipt, release
            )
        except (KeyboardInterrupt, Exception):
            pass
        self._resident_finalization = (handoff, archive_receipt if verified else None)
        try:
            status = self._coordinator.finish_local_handoff(result, drained=verified)
        except KeyboardInterrupt:
            status = result.status()  # The coordinator settles before unwinding.
        finally:
            self._resident_finalization = (handoff, None)
        if type(status) is not operations.Status:
            return None
        operation = result._entry.operation
        audience = handoff.audience
        delivery = None
        if (
            verified is True
            and type(audience) is _ArchiveResultAudience
            and audience.scope is self._scope
            and audience.operation is operation
            and monotonic() < handoff.result_deadline
        ):
            state = status.state
            if (
                state is not operations.State.COMPLETED
                and state is not operations.State.REFUSED
            ):
                state = operations.State.UNCERTAIN
            delivery = _ArchiveResult(audience, handoff.result_deadline, state)
        copy = _writer_copy(operation, status.state, finalized=verified)
        try:
            print("\n" + copy, file=sys.stderr, flush=True)
        except OSError:
            pass  # The caller still receives the exact fixed-category result.
        return _FinishedArchive(status, delivery)

    def _execute(self, scope, operation, payload, report_stage):
        if scope is not self._scope or (
            operation not in _EFFECT_OPERATIONS and operation is not _SESSION_BACKUP
        ):
            return operations.Outcome.REFUSED
        choice, request, deadline = payload
        resident = getattr(self, "_resident", None)
        if resident is not None and operation in _WRITERS:
            finalization = getattr(self, "_resident_finalization", None)
            if (
                finalization is None
                or finalization[1] is None
                or finalization[0] is not self._launch._workspace_handoff
            ):
                return operations.Outcome.REFUSED
            self._resident_finalization = (finalization[0], None)
        if resident is not None and operation is _INSPECT:
            if monotonic() >= deadline:
                return operations.Outcome.REFUSED
            self._check_document()
            self._current()
            report_stage(operations.Stage.APPLYING)
            result = tui_operations.handoff_reviewed_workspace_inspection(
                self._runtime, request
            )
            if result is tui_operations.InspectionOutcome.REFUSED:
                return operations.Outcome.REFUSED
            if result is not tui_operations.InspectionOutcome.VERIFIED:
                return operations.Outcome.UNCERTAIN
            report_stage(operations.Stage.VERIFYING)
            self._current()
            self._check_document()
            return operations.Outcome.COMPLETED
        proof = self._launch.owner if resident is None else resident._producer._proof
        if monotonic() >= deadline or (
            resident is None
            and (
                proof._foreground_studio is not self._launch
                or self._launch.retirement is not DrainReview.VERIFIED
            )
        ):
            return operations.Outcome.REFUSED
        if resident is None and (
            operation is not _INSPECT or not proof._in_original_scope()
        ):
            release = self._retained._release
            if (
                release is None
                or release.verdict is not DrainReview.VERIFIED
                or not proof._retired
                or not proof._lock_file.closed
                or proof.owner._retained_studio is not None
                or workspace_service.LIFECYCLE_LOCK.get() is not None
                or workspace_service.live_connection() is not None
            ):
                return operations.Outcome.UNCERTAIN
        elif resident is None:
            self._retained._require_held()
        try:
            record = self._current()
            if resident is not None:
                tui_operations._host_guard()
                tui_operations._require_foreground()
                path = record.row.record_path
                if (
                    guest_fence.lookup(path, self._scope.workspace).status
                    is not guest_fence.Status.ABSENT
                    or not workspace_control.unchanged(path, resident.stop_token)
                ):
                    return operations.Outcome.REFUSED
            if operation is _SESSION_BACKUP:
                if (
                    resident is None
                    or type(request) is not _SessionBackupPlan
                    or request is not finalization[0].session_backup
                    or self._session_output(request.output)
                    != (request.output, request.parent_identity)
                ):
                    return operations.Outcome.REFUSED
            else:
                fresh = self._plan(operation, choice)
                self._controller.cancel(fresh)
                if fresh.request != request:
                    return operations.Outcome.REFUSED
        except _HANDOFF_REFUSALS:
            return operations.Outcome.REFUSED
        if monotonic() >= deadline:
            return operations.Outcome.REFUSED

        report_stage(operations.Stage.APPLYING)
        if operation is _SESSION_BACKUP:
            return self._publish_session_backup(finalization[0], request)
        if operation is _INSPECT:
            outcome = tui_operations.handoff_reviewed_workspace_inspection(
                self._runtime, request
            )
        else:
            identity = self._launch._identity
            scoped = {}
            if resident is not None:
                if __package__:
                    from . import backups
                    from .web_studio_guest_prepared_carrier import (
                        WorkspaceHistoryReceipt,
                    )
                else:
                    import backups
                    from web_studio_guest_prepared_carrier import (
                        WorkspaceHistoryReceipt,
                    )
                if type(finalization[1]) is WorkspaceHistoryReceipt:
                    source = finalization[1].source.identity
                    try:
                        scoped["studio_scope"] = backups._StudioWorkspaceScope(
                            source.workspace_id, source.container_id, source.started_at
                        )
                    except backups.BackupError:
                        return operations.Outcome.REFUSED
            outcome = tui_operations.handoff_reviewed_workspace_effect(
                self._runtime,
                request,
                original=(identity.container_id, identity.started_at)
                if operation is _BACKUP
                else None,
                **scoped,
            )
        if outcome is tui_operations.InspectionOutcome.REFUSED:
            return operations.Outcome.REFUSED
        if outcome is not tui_operations.InspectionOutcome.VERIFIED:
            return operations.Outcome.UNCERTAIN
        report_stage(operations.Stage.VERIFYING)
        self._current()
        return operations.Outcome.COMPLETED

    def _publish_session_backup(self, handoff, plan):
        if __package__:
            from . import session_backups, studio_session_provenance, tui_operation_io
            from .web_studio_guest_prepared_carrier import _SessionTreeResult
            from .web_studio_guest_prepared_wire import TreePathKind
        else:
            import session_backups
            import studio_session_provenance
            import tui_operation_io
            from web_studio_guest_prepared_carrier import _SessionTreeResult
            from web_studio_guest_prepared_wire import TreePathKind

        custody = self._resident.custody
        proof = custody._tree_result
        if (
            type(proof) is not _SessionTreeResult
            or proof.handoff is not handoff
            or proof.source is not self._launch._history
            or proof.source is not custody._checked
        ):
            return operations.Outcome.UNCERTAIN
        if not proof.matched:
            return operations.Outcome.REFUSED
        if proof.path_kind is not None and type(proof.path_kind) is not TreePathKind:
            return operations.Outcome.UNCERTAIN

        try:
            selected = self._checked_backup_exports(
                proof.source, plan, raise_policy_error=True
            )
            if selected is None:
                return operations.Outcome.REFUSED
            source = record = None
            if proof.path_kind is not None and plan.members[0][2] != "global":
                subpath = plan.members[0][4]
                if (proof.path_kind is TreePathKind.NONEMPTY) != bool(subpath):
                    return operations.Outcome.UNCERTAIN
                if proof.path_kind is TreePathKind.EMPTY:
                    subpath = ""
                source = studio_session_provenance.checked_source(
                    self._scope.workspace, plan.root, plan.members, subpath=subpath
                )
                record = self._current()
            payload = {
                "source": {
                    "origin": "workspace",
                    "store": self._scope.workspace,
                    "id": plan.root,
                },
                "sessions": selected,
            }
            ciphertext = session_backups._publish_studio_tree(
                plan.output,
                plan.parent_identity,
                payload,
                protect=tui_operation_io.protect_private_input,
            )
            if source is not None:
                studio_session_provenance.record(
                    record.row.state_root,
                    record.row.record_path,
                    record.data,
                    source,
                    ciphertext,
                )
        except tui_operation_io.CoreDumpPolicyError as error:
            try:
                print(str(error), file=sys.stderr, flush=True)
            except OSError:
                pass  # The refusal stands without a host terminal diagnostic.
            return operations.Outcome.REFUSED
        return operations.Outcome.COMPLETED

    def _checked_backup_exports(self, checked, plan, *, raise_policy_error=False):
        if __package__:
            from . import tui_operation_io
        else:
            import tui_operation_io
        try:
            tui_operation_io.protect_private_input()
        except tui_operation_io.CoreDumpPolicyError:
            if raise_policy_error:
                raise
            return None
        inventory, exports = checked.unpack()
        by_id = {
            row["id"]: (row, exported)
            for row, exported in zip(inventory, exports, strict=True)
        }
        selected = []
        for member in plan.members:
            row, exported = by_id.get(member[0], (None, None))
            if (
                not _session_member_matches(row, member)
                or type(exported) is not dict
                or not _session_member_matches(exported.get("info"), member)
            ):
                return None
            selected.append(exported)
        return selected

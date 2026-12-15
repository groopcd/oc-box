"""Unserved host worker for reviewed mutations of a private workspace session."""

from dataclasses import dataclass, field
import os
import re
import secrets

if __package__:
    from . import tui_sessions, web_manager_access, web_manager_operations
else:
    import tui_sessions
    import web_manager_access
    import web_manager_operations


_ARCHIVE = web_manager_operations.Operation.SESSION_ARCHIVE
_UNARCHIVE = web_manager_operations.Operation.SESSION_UNARCHIVE
_DELETE = web_manager_operations.Operation.SESSION_DELETE_TREE
_ARCHIVE_CAP = web_manager_access.Capability.SESSION_ARCHIVE
_DELETE_CAP = web_manager_access.Capability.SESSION_DELETE
_SESSION_ID = re.compile(r"ses[A-Za-z0-9_-]{1,200}")
MAX_DELETE_ROWS = 50


class SessionActionError(ValueError):
    def __init__(self):
        super().__init__(
            "The selected workspace session is unavailable for this review."
        )


@dataclass(frozen=True, slots=True, repr=False)
class _Metadata:
    identity: tuple
    title: str | None
    times: tuple

    @classmethod
    def from_row(cls, row):
        return cls(
            (
                row["id"],
                row["projectID"],
                row["location"]["directory"],
                row.get("parentID"),
                row["time"]["created"],
            ),
            row.get("title"),
            tuple(sorted(row["time"].items())),
        )

    @property
    def archived(self):
        return any(key == "archived" for key, _ in self.times)


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class SessionSelection:
    """Host's exact original selection of a row in its counted native catalog.

    Construct only from the host's verified owner/project, completed
    project-scoped inventory and selected row, never from request fields.
    This retains metadata without a native request; it is not lease proof.
    """

    grant: web_manager_access.ManagerGrant
    catalog: tui_sessions.SessionCatalog = field(repr=False)
    directory: str
    session_id: str
    generation: int
    _metadata: _Metadata = field(init=False, repr=False)
    _request: object = field(init=False, repr=False)
    _ownership: object = field(init=False, repr=False)

    def __post_init__(self):
        if (
            os.environ.get("OC_BOX_CONTAINER") == "1"
            or type(self.grant) is not web_manager_access.ManagerGrant
            or type(self.grant.scope) is not web_manager_access.ManagerScope
            or type(self.catalog) is not tui_sessions.SessionCatalog
            or self.catalog.origin != "workspace"
            or self.catalog.store != self.grant.scope.workspace_id
            or self.catalog.managed_ids
            or not callable(self.catalog.ownership)
            or type(self.directory) is not str
            or type(self.session_id) is not str
            or len(self.session_id) > 203
            or _SESSION_ID.fullmatch(self.session_id) is None
            or type(self.generation) is not int
            or not 1 <= self.generation <= 2**53 - 1
        ):
            raise SessionActionError()
        try:
            row = self.catalog.retained_session(
                self.session_id, directory=self.directory
            )
        except tui_sessions.CatalogError:
            raise SessionActionError() from None
        object.__setattr__(self, "_metadata", _Metadata.from_row(row))
        object.__setattr__(self, "_request", self.catalog.request)
        object.__setattr__(self, "_ownership", self.catalog.ownership)


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class SessionActionPlan:
    """Host-only display: exact workspace, source/project, IDs and old/new state."""

    selection: SessionSelection
    affected_ids: tuple[str, ...]
    was_archived: bool
    archived: bool


@dataclass(frozen=True, slots=True, repr=False)
class SessionDeleteRow:
    """One bounded, metadata-only native entry in the local delete review."""

    session_id: str
    parent_id: str | None
    project_id: str
    directory: str
    archived: bool


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class SessionDeletePlan:
    """Host-only display: the exact source and every row in the native cascade."""

    selection: SessionSelection
    tree: tuple[SessionDeleteRow, ...]
    ownership: str
    _challenge: str

    @property
    def affected_ids(self):
        return tuple(row.session_id for row in self.tree)

    @property
    def confirmation_phrase(self):
        workspace = self.selection.grant.scope.workspace_id
        return f"DELETE {workspace} {self.selection.session_id} {self._challenge}"

    @property
    def warning(self):
        return (
            "Only the displayed tree in this private workspace store is approved. "
            "A native client can still link a new descendant before the cascade."
        )


class SessionActionsWorker:
    """Adapter for one OperationCoordinator and one exact SessionSelection.

    The producer holds the original counted workspace lease and its catalog
    throughout review/dispatch. ``observe_selection()`` must be bounded and
    return the same selection object only while that same source, counted use
    and selection generation are still current. Do not repair lost authority
    with a new lease, selection, inventory, or owner probe. The host serializes
    catalog actions and retires the coordinator before replacing authority.

    Present the exact plan independently on the host. Archive uses explicit
    local ``approved=True``. For delete, show every row and the race warning,
    and pass ``typed_confirmation`` directly from the independent local review
    of this plan. No browser data, boolean approval, or stored text authorizes
    deletion. No prompt, selection change, service lifecycle or lease acquisition
    is done here. After uncertainty do not recreate a coordinator to retry.
    """

    def __init__(
        self,
        scope,
        *,
        access,
        selection,
        observe_selection,
        read_only=False,
        demo=False,
    ):
        if (
            read_only is not False
            or demo is not False
            or os.environ.get("OC_BOX_CONTAINER") == "1"
            or type(scope) is not web_manager_operations.Scope
            or type(access) is not web_manager_access.ManagerAccess
            or type(selection) is not SessionSelection
            or scope.workspace != selection.grant.scope.workspace_id
            or scope.generation != selection.grant.scope.owner_generation
            or not callable(observe_selection)
        ):
            raise SessionActionError()
        self._scope = scope
        self._access = access
        self._selection = selection
        self._observe_selection = observe_selection
        self._issued = None
        self._confirmed = None
        self._delete_preview = None
        self._delete_admitted = False

    def _require_current(self, scope, capability=_ARCHIVE_CAP):
        selected = self._selection
        grant, catalog = selected.grant, selected.catalog
        if (
            os.environ.get("OC_BOX_CONTAINER") == "1"
            or type(scope) is not web_manager_operations.Scope
            or scope != self._scope
            or catalog.origin != "workspace"
            or catalog.store != scope.workspace
            or catalog.request is not selected._request
            or catalog.ownership is not selected._ownership
            or catalog.managed_ids
        ):
            raise SessionActionError()
        try:
            current = self._observe_selection()
        except Exception:
            raise SessionActionError() from None
        if (
            current is not selected
            or self._access.require(
                grant,
                browser=grant.browser,
                origin=grant.scope.manager_origin,
                capability=capability,
            )
            is not grant.scope
        ):
            raise SessionActionError()

    def _require_retained(self, scope, capability=_ARCHIVE_CAP):
        self._require_current(scope, capability)
        selected = self._selection
        row = selected.catalog.retained_session(
            selected.session_id, directory=selected.directory
        )
        if _Metadata.from_row(row) != selected._metadata:
            raise SessionActionError()

    def _project_delete_tree(self, rows):
        selected = self._selection
        if (
            not 1 <= len(rows) <= MAX_DELETE_ROWS
            or _Metadata.from_row(rows[0]) != selected._metadata
        ):
            raise SessionActionError()
        tree, seen = [], set()
        for row in rows:
            ident, parent = row["id"], row.get("parentID")
            directory, project_id = row["location"]["directory"], row["projectID"]
            if (
                len(ident) > 203
                or _SESSION_ID.fullmatch(ident) is None
                or ident in seen
                or (
                    parent is not None
                    and (len(parent) > 203 or _SESSION_ID.fullmatch(parent) is None)
                )
                or (tree and parent not in seen)
                or directory != selected.directory
                or project_id != selected._metadata.identity[1]
            ):
                raise SessionActionError()
            tree.append(
                SessionDeleteRow(
                    ident, parent, project_id, directory, "archived" in row["time"]
                )
            )
            seen.add(ident)
        return tuple(tree)

    def _prepare_delete(self, scope):
        if self._delete_admitted:
            return None
        self._require_retained(scope, _DELETE_CAP)
        selected = self._selection
        tree = None

        def check_tree(rows):
            nonlocal tree
            tree = self._project_delete_tree(rows)
            return True

        preview = selected.catalog.prepare_reviewed_delete(
            selected.session_id, check_tree=check_tree
        )
        self._require_retained(scope, _DELETE_CAP)
        if tree is None or self._project_delete_tree(preview["sessions"]) != tree:
            raise SessionActionError()
        self._delete_preview = preview
        self._issued = plan = SessionDeletePlan(
            selected, tree, preview["ownership"], secrets.token_hex(8)
        )
        return plan

    def _reviewable(self, scope):
        self._require_retained(scope)
        selected = self._selection
        row = selected.catalog.read_session(selected.session_id)
        if _Metadata.from_row(row) != selected._metadata:
            raise SessionActionError()
        self._require_retained(scope)

    def prepare(self, scope, operation):
        self._issued = self._confirmed = self._delete_preview = None
        if operation is _DELETE:
            return self._prepare_delete(scope)
        if operation is not _ARCHIVE and operation is not _UNARCHIVE:
            return None
        self._reviewable(scope)
        selected = self._selection
        was_archived = selected._metadata.archived
        archived = operation is _ARCHIVE
        if archived == was_archived:
            return None
        plan = SessionActionPlan(
            selected, (selected.session_id,), was_archived, archived
        )
        self._issued = plan
        return plan

    def revalidate(self, plan, *, approved=False, typed_confirmation=None):
        self._confirmed = None
        if plan is not self._issued:
            return None
        if type(plan) is SessionDeletePlan:
            if (
                self._delete_admitted
                or self._delete_preview is None
                or type(typed_confirmation) is not str
                or typed_confirmation != plan.confirmation_phrase
            ):
                return None
            self._require_retained(self._scope, _DELETE_CAP)
            self._selection.catalog.revalidate_reviewed_delete(self._delete_preview)
            self._require_retained(self._scope, _DELETE_CAP)
        elif type(plan) is SessionActionPlan and approved is True:
            self._reviewable(self._scope)
        else:
            return None
        self._confirmed = plan
        return web_manager_operations.RevalidatedPlan(plan, plan)

    def _execute_delete(self, scope, plan, preview, report_stage):
        stage = web_manager_operations.Stage
        outcome = web_manager_operations.Outcome
        if self._delete_admitted or preview is None:
            return outcome.REFUSED
        try:
            report_stage(stage.PREPARING)
            self._require_retained(scope, _DELETE_CAP)

            def authorize(rows, addressed, ownership):
                if (
                    self._delete_admitted
                    or addressed != plan.affected_ids
                    or ownership != plan.ownership
                    or self._project_delete_tree(rows) != plan.tree
                ):
                    return False
                report_stage(stage.APPLYING)
                self._require_retained(scope, _DELETE_CAP)
                self._delete_admitted = True
                return True

            def verifying():
                report_stage(stage.VERIFYING)
                self._require_current(scope, _DELETE_CAP)
                return True

            addressed = self._selection.catalog.delete_reviewed(
                preview, authorize=authorize, verifying=verifying
            )
            if not self._delete_admitted or addressed != plan.affected_ids:
                return outcome.UNCERTAIN
            self._require_current(scope, _DELETE_CAP)
        except (
            SessionActionError,
            tui_sessions.CatalogError,
            web_manager_access.ManagerAccessError,
        ):
            return outcome.UNCERTAIN if self._delete_admitted else outcome.REFUSED
        return outcome.COMPLETED

    def execute(self, scope, operation, plan, report_stage):
        stage = web_manager_operations.Stage
        outcome = web_manager_operations.Outcome
        confirmed, preview = self._confirmed, self._delete_preview
        self._issued = self._confirmed = self._delete_preview = None
        if (
            operation is _DELETE
            and type(plan) is SessionDeletePlan
            and plan is confirmed
        ):
            return self._execute_delete(scope, plan, preview, report_stage)
        if (
            type(plan) is not SessionActionPlan
            or plan is not confirmed
            or operation is not (_ARCHIVE if plan.archived else _UNARCHIVE)
        ):
            return outcome.REFUSED
        selected = self._selection
        admitted_ownership = None
        try:
            report_stage(stage.PREPARING)
            self._require_retained(scope)

            def authorize(expected, addressed, ownership):
                nonlocal admitted_ownership
                if (
                    admitted_ownership is not None
                    or addressed != plan.affected_ids
                    or _Metadata.from_row(expected) != selected._metadata
                ):
                    return False
                report_stage(stage.APPLYING)
                self._require_retained(scope)
                admitted_ownership = ownership
                return True

            addressed = selected.catalog.archive_reviewed(
                selected.session_id, plan.archived, authorize=authorize
            )
            if admitted_ownership is None or addressed != plan.affected_ids:
                return outcome.UNCERTAIN
            report_stage(stage.VERIFYING)
            self._require_current(scope)
            reread = _Metadata.from_row(
                selected.catalog.read_session(selected.session_id)
            )
            self._require_current(scope)
            if (
                reread.identity != selected._metadata.identity
                or reread.archived != plan.archived
                or selected.catalog.observe_ownership(addressed) != admitted_ownership
            ):
                return outcome.UNCERTAIN
            self._require_current(scope)
        except (
            SessionActionError,
            tui_sessions.CatalogError,
            web_manager_access.ManagerAccessError,
        ):
            return (
                outcome.UNCERTAIN if admitted_ownership is not None else outcome.REFUSED
            )
        return outcome.COMPLETED

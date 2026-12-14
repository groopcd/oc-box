"""Manager-document read authorization for one original owner."""

import base64
from dataclasses import dataclass
import hmac
import json
import secrets
from threading import Event, Lock
from time import monotonic

if __package__:
    from . import web_manager_ingress as ingress, web_manager_owner as owners
    from . import web_manager_reads as reads, web_manager_reservations as ports
    from .web_manager_access import Capability
    from .web_studio_guest_owner import GuestOwnerIdentity
    from .web_studio_guest_resident_producer import HeldResidentOwner
    from . import web_manager_resident_sessions as resident_sessions
    from .web_manager_session_proposals import SessionProposals
else:
    import web_manager_ingress as ingress
    import web_manager_owner as owners
    import web_manager_reads as reads
    import web_manager_reservations as ports
    from web_manager_access import Capability
    from web_studio_guest_owner import GuestOwnerIdentity
    from web_studio_guest_resident_producer import HeldResidentOwner
    import web_manager_resident_sessions as resident_sessions
    from web_manager_session_proposals import SessionProposals


_REVIEW_SECONDS = 60
_GRANT_SECONDS = 600
_CHALLENGE_SECONDS = 8
_KEY_DOMAIN = b"oc-box/studio-manager/read-key/v1\0"
_PROOF_DOMAIN = b"oc-box/studio-manager/read-proof/v1\0"
_CAPABILITIES = frozenset(reads._CAPABILITY.values())


def _read_key(enrolled, slot):
    return hmac.digest(enrolled, _KEY_DOMAIN + slot, "sha256")


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class ReadScope:
    """Derived from exact pinned records, never from browser-supplied values."""

    service: GuestOwnerIdentity
    native_origin: str
    manager_origin: str

    @property
    def workspace_id(self):
        return self.service.workspace_id

    @property
    def container_id(self):
        return self.service.container_id


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class ReadReview:
    """Independent host review; the subject is not the native iframe."""

    scope: ReadScope
    project: str
    subject: str
    capabilities: frozenset[Capability]
    expires_at: float


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class ReadGrant:
    """Private receipt, never serialized or sufficient to dispatch a read."""

    scope: ReadScope
    capabilities: frozenset[Capability]
    expires_at: float


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _SessionView:
    catalog: resident_sessions._PairedCatalog
    index: int
    nonce: bytes

    def step(self, query):
        return self.index + (1 if query.session_step == "older" else -1)


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _PendingRead:
    nonce: bytes
    query: reads.ReadQuery | None  # None is the distinct approval result, not a read.
    expires_at: float
    session_view: _SessionView | None = None


class _DocumentReads:
    def __init__(
        self,
        owner,
        coordinator,
        paired_for,
        handler,
        *,
        status=False,
        workspace_reads=False,
        browser_page=False,
    ):
        self._owner, self._coordinator = owner, coordinator
        self._paired_for, self._handler = paired_for, handler
        self._builtin = status or workspace_reads
        self._browser_page = browser_page
        self._approval_reported = False
        if status:
            self.capabilities = frozenset({Capability.STATUS})
        elif workspace_reads:
            self.capabilities = _CAPABILITIES
        else:
            # The older injected adapter need not own an original catalog.
            self.capabilities = _CAPABILITIES - {Capability.SESSIONS}
        self._listening = coordinator._listening
        self._snapshot = ingress.PhaseSnapshot(
            self._listening, ingress.Phase.MANAGER_READS
        )
        self._lock = Lock()
        self._closed = Event()
        self._launch = self._key = self._review = self._grant = None
        self._pending = self._using = None
        self._session_view = None
        self._settings_bound = False
        self._session_proposals = None
        self._session_backup_proposals = None
        self._workspace_review_pending = False
        self._workspace_proposals = None

    def _close_locked(self):
        self._closed.set()
        self._launch = self._key = self._review = self._grant = None
        self._pending = self._using = None
        self._session_view = None
        if self._session_proposals is not None:
            self._session_proposals.close()
            self._session_proposals = None
        if self._session_backup_proposals is not None:
            self._session_backup_proposals.close()
            self._session_backup_proposals = None
        if self._workspace_proposals is not None:
            self._workspace_proposals.close()
            self._workspace_proposals = None

    def close(self):
        with self._lock:
            self._close_locked()

    def _service_current(self, launch, deadline):
        return (
            not self._closed.is_set()
            and self._coordinator._scope_current(deadline=deadline)
            and self._paired_for(launch.document.response) is launch.document.pairing
            and not self._closed.is_set()
            and monotonic() < deadline
        )

    def approve(self, launch, key, capabilities, *, confirm_local, grant_seconds=None):
        """Only after the original producer privately consumes both receipts."""
        if not owners._foreground(self._owner):
            return None
        ttl = (
            grant_seconds
            if grant_seconds is not None and owners._is_attached(self._owner)
            else _GRANT_SECONDS
        )
        deadline = monotonic() + _REVIEW_SECONDS
        pair = self._listening.prelisten
        scope = ReadScope(
            self._listening._scope, pair.native.origin, pair.manager.origin
        )
        review = ReadReview(
            scope,
            self._owner.data["project"],
            "Current Studio manager document (not the native iframe)",
            capabilities,
            deadline,
        )
        with self._lock:
            if self._closed.is_set() or self._launch is not None:
                return None
            self._launch, self._review = launch, review

        approved = False

        def cancelled():
            return (
                self._closed.is_set()
                or not self._coordinator._live()
                or monotonic() >= deadline
            )

        try:
            if (
                not self._service_current(launch, deadline)
                or confirm_local(review, deadline=deadline, cancelled=cancelled)
                is not review
                or not owners._foreground(self._owner)
                or not self._service_current(launch, deadline)
            ):
                return None
            with self._lock:
                if self._review is not review or cancelled():
                    return None
                self._key = key
                self._grant = ReadGrant(scope, capabilities, monotonic() + ttl)
                self._review = None
                approved = True
                return self._grant
        except Exception:  # Fail closed without exposing foreground diagnostics.
            return None
        finally:
            if not approved:
                self.close()

    def _live(self):
        # Called under the state lock. No callbacks that may acquire it.
        now = monotonic()
        if self._grant is not None:
            if (
                self._pending is not None
                and now >= self._pending.expires_at
                and owners._is_attached(self._owner)
            ):
                self._pending = None
            if (
                now >= self._grant.expires_at
                or (self._pending is not None and now >= self._pending.expires_at)
                or not self._coordinator._live()
            ):
                self._close_locked()
        return self._grant is not None

    def phase(self, listening, *, deadline):
        with self._lock:
            if self._live() and listening is self._listening and monotonic() < deadline:
                return self._snapshot
        return None

    def _grant_is_current(self, grant):
        with self._lock:
            return self._live() and self._grant is grant

    def _approved_browser_document(self, mount, document):
        """Match the current host grant and signed approval reply to both receipts."""
        with self._lock:
            return (
                self._live()
                and self._approval_reported
                and self._launch.before_mount is mount
                and self._launch.document is document
            )

    def _observe_grant(self, grant, *, deadline):
        """Observe launch continuity only, not current request or write authority."""
        with self._lock:
            if not self._live() or self._grant is not grant:
                return False
            launch = self._launch
            deadline = min(deadline, grant.expires_at)
        return self._service_current(launch, deadline) and self._grant_is_current(grant)

    def _claim_settings_context(self, grant):
        if not owners._foreground(self._owner):
            return False
        with self._lock:
            if self._settings_bound or not self._live() or self._grant is not grant:
                return False
            self._settings_bound = True
            return True

    def arm_session_actions(self, grant):
        """A reviewed foreground may accept proposals, never preapprove an effect."""
        if (
            (
                type(self._owner) is not HeldResidentOwner
                and not owners._is_attached(self._owner)
            )
            or not self._browser_page
            or not owners._foreground(self._owner)
        ):
            return None
        with self._lock:
            if (
                not self._live()
                or self._grant is not grant
                or Capability.SESSIONS not in grant.capabilities
                or self._session_proposals is not None
            ):
                return None
            self._session_proposals = SessionProposals(self, grant, self._key)
            return self._session_proposals

    def dispatch_session_action(self, request):
        proposals = self._session_proposals
        if proposals is not None:
            proposals.dispatch(request)

    def arm_session_backup(self, launch, grant):
        if __package__:
            from . import web_manager_workspace_actions as actions
            from .web_manager_workspace_proposals import WorkspaceProposals
        else:
            import web_manager_workspace_actions as actions
            from web_manager_workspace_proposals import WorkspaceProposals

        if (
            launch.owner is not self._owner
            or not launch._settings
            or launch._archive_receiver is None
            or not owners._foreground(self._owner)
        ):
            return None
        with self._lock:
            sessions = self._session_proposals
            if not self._live() or grant is not self._grant or sessions is None:
                return None
        reviewed = actions.WorkspaceActions(
            launch, grant, approved_operations=frozenset({actions._SESSION_BACKUP})
        )
        with self._lock:
            if (
                not self._live()
                or grant is not self._grant
                or sessions is not self._session_proposals
                or self._session_backup_proposals is not None
            ):
                return None
            self._session_backup_proposals = WorkspaceProposals(
                self,
                grant,
                self._key,
                reviewed,
                receiver=launch._archive_receiver,
                sessions=sessions,
            )
            return self._session_backup_proposals

    def expect_workspace_review(self):
        """Do not spend the one approval reply before separate host opt-in."""
        if (
            type(self._owner) is not HeldResidentOwner
            or not self._browser_page
            or not owners._foreground(self._owner)
        ):
            return False
        with self._lock:
            if self._closed.is_set() or self._launch is not None:
                return False
            self._workspace_review_pending = True
            return True

    def finish_workspace_review(self, grant, reviewed):
        if not owners._foreground(self._owner):
            return None
        if __package__:
            from .web_manager_workspace_actions import WorkspaceActions
            from .web_manager_workspace_proposals import WorkspaceProposals
        else:
            from web_manager_workspace_actions import WorkspaceActions
            from web_manager_workspace_proposals import WorkspaceProposals

        with self._lock:
            if (
                not self._workspace_review_pending
                or not self._live()
                or grant is not self._grant
            ):
                return None
            self._workspace_review_pending = False
            if (
                type(reviewed) is not WorkspaceActions
                or reviewed._grant is not grant
                or reviewed._reads is not self
                or reviewed._resident is not self._owner
                or Capability.STORAGE not in grant.capabilities
            ):
                return None
            self._workspace_proposals = WorkspaceProposals(
                self,
                grant,
                self._key,
                reviewed,
                receiver=reviewed._launch._archive_receiver,
            )
            return self._workspace_proposals

    def expect_attached_review(self):
        """Hold approval until all live Studio brokers are armed."""
        if (
            not owners._is_attached(self._owner)
            or not self._browser_page
            or not owners._foreground(self._owner)
        ):
            return False
        with self._lock:
            if self._closed.is_set() or self._launch is not None:
                return False
            self._workspace_review_pending = True
            return True

    def finish_attached_review(self, grant):
        """Release approval once all live Studio brokers are armed."""
        if not owners._is_attached(self._owner) or not owners._foreground(self._owner):
            return False
        with self._lock:
            if (
                not self._workspace_review_pending
                or not self._live()
                or grant is not self._grant
            ):
                return False
            self._workspace_review_pending = False
            return True

    def arm_attached_workspace_actions(self, grant, reviewed):
        """Arm live attached/owned workspace actions (with honest stopped-only gates)."""
        if not owners._is_attached(self._owner) or not owners._foreground(self._owner):
            return None
        if __package__:
            from .web_manager_workspace_proposals import WorkspaceProposals
        else:
            from web_manager_workspace_proposals import WorkspaceProposals
        with self._lock:
            if (
                not self._live()
                or grant is not self._grant
                or Capability.STORAGE not in grant.capabilities
                or self._workspace_proposals is not None
            ):
                return None
            self._workspace_proposals = WorkspaceProposals(
                self, grant, self._key, reviewed, receiver=None
            )
            return self._workspace_proposals

    def arm_attached_session_backup(self, grant, reviewed):
        """Arm live session-backup proposals against the attached workspace."""
        if not owners._is_attached(self._owner) or not owners._foreground(self._owner):
            return None
        if __package__:
            from .web_manager_workspace_proposals import WorkspaceProposals
        else:
            from web_manager_workspace_proposals import WorkspaceProposals
        with self._lock:
            sessions = self._session_proposals
            if (
                not self._live()
                or grant is not self._grant
                or sessions is None
                or self._session_backup_proposals is not None
            ):
                return None
            self._session_backup_proposals = WorkspaceProposals(
                self, grant, self._key, reviewed, receiver=None, sessions=sessions
            )
            return self._session_backup_proposals

    def dispatch_workspace_action(self, request):
        proposals = (
            self._session_backup_proposals
            if request.operation in ingress._SESSION_BACKUP_ACTIONS
            else self._workspace_proposals
        )
        if proposals is not None:
            proposals.dispatch(request)

    def dispatch(self, request):
        exchange = request._exchange
        query = request.read_query
        if query is not None and type(query) is not reads.ReadQuery:
            return
        approval = request.operation in ingress._APPROVAL_OPERATIONS
        resident_catalog = (
            (type(self._owner) is HeldResidentOwner or owners._is_attached(self._owner))
            and query is not None
            and query.kind is reads.ReadKind.SESSIONS
            and self._builtin
        )
        browse = resident_catalog and self._browser_page
        step = query is not None and query.session_step is not None
        if (
            request.role is not ports.Role.MANAGER
            or request.origin != self._listening.prelisten.manager.origin
            or request._native_cookie is not None
            or approval != (query is None)
            or (approval and not self._browser_page)
            or (step and not browse)
            or type(exchange) is not ingress._RequestExchange
            or exchange.snapshot is not self._snapshot
            or getattr(self._coordinator._active, "exchange", None) is not exchange
            or not exchange.current(request)
        ):
            return
        with self._lock:
            if not self._live() or not exchange.local(request):
                return
            if approval and self._workspace_review_pending:
                return
            if self._browser_page and approval == self._approval_reported:
                # The original document proves itself for this one result
                # before its ordinary read challenges can begin.
                return
            grant, launch = self._grant, self._launch
            if (
                self._paired_for(launch.document.response)
                is not launch.document.pairing
            ):
                self._close_locked()
                return
            deadline = min(exchange.deadline, grant.expires_at)
            if request.operation in (
                ingress.Operation.READ_CHALLENGE,
                ingress.Operation.APPROVAL_CHALLENGE,
            ):
                session_view = self._session_view if step else None
                if (
                    self._pending is not None
                    or self._using is not None
                    or (
                        not approval
                        and reads._CAPABILITY[query.kind] not in grant.capabilities
                    )
                    or (
                        step
                        and (
                            session_view is None
                            or not session_view.catalog.contains_page(
                                session_view.step(query)
                            )
                        )
                    )
                ):
                    return
                nonce = secrets.token_bytes(32)
                self._pending = _PendingRead(
                    nonce,
                    query,
                    min(grant.expires_at, monotonic() + _CHALLENGE_SECONDS),
                    session_view,
                )
                # Only this exact worker may write the fixed public nonce.
                written = False
                try:
                    written = exchange._write_read_nonce(request, nonce, deadline)
                finally:
                    if not written:
                        if approval or not owners._is_attached(self._owner):
                            self._close_locked()
                        else:
                            self._pending = None
                return
            if (
                request.operation
                not in (ingress.Operation.READ_PROOF, ingress.Operation.APPROVAL_PROOF)
                or self._pending is None
            ):
                return
            nonce, proof = request.fields
            pending = self._pending
            if not hmac.compare_digest(nonce, pending.nonce):
                return
            # The matching attempt spends the nonce even on refusal.
            self._pending = None
            wanted = pending.query
            live_attached = not approval and owners._is_attached(self._owner)
            challenge_deadline = min(grant.expires_at, pending.expires_at)
            if not live_attached:
                deadline = min(deadline, challenge_deadline)
            target = b"approval" if wanted is None else ingress._READ_TARGETS[wanted]
            transcript = _PROOF_DOMAIN + target + b"\0" + nonce
            session_view = pending.session_view
            if session_view is not None:
                # The destination is derived from the last published page.
                # The proof must name that same page, not a cursor or offset.
                transcript += session_view.nonce
            if (
                wanted != query
                or (step and session_view is not self._session_view)
                or monotonic() >= challenge_deadline
                or monotonic() >= deadline
                or not hmac.compare_digest(
                    hmac.digest(self._key, transcript, "sha256"), proof
                )
            ):
                if not live_attached:
                    self._close_locked()
                return
            identity = exchange.identity
            proposals = self._session_proposals if browse else None
            shown = offered = None

            def retired(confirmed):
                with self._lock:
                    if confirmed is not True:
                        if not live_attached:
                            self._close_locked()
                        elif self._using is identity:
                            self._using = None
                        return False
                    if self._using is not identity:
                        return True
                    self._using = None
                    if monotonic() >= deadline:
                        if not live_attached:
                            self._close_locked()
                    elif shown is not None and self._grant is grant:
                        self._session_view = shown
                        if offered is not None:
                            proposals.offer_catalog(nonce, offered, deadline=deadline)
                return True

            active = getattr(self._coordinator._active, "registration", None)
            if (
                active is None
                or active[0] is not self._coordinator._manager
                or not self._coordinator._workers.on_retirement(active[2], retired)
            ):
                self._close_locked()
                return
            # Hold the single use until this exact worker really retires, not
            # just until the adapter returns. The registry still owns closure.
            self._using = identity
            if browse:
                self._session_view = None
            if proposals is not None:
                proposals.invalidate_catalog()

        def current():
            if not exchange.local(request):
                return False
            with self._lock:
                if not self._live() or self._using is not identity:
                    return False
            pairing_ok = (
                self._paired_for(launch.document.response) is launch.document.pairing
            )
            if not pairing_ok:
                self.close()
                return False
            if not exchange.current_after_phase(request, deadline):
                if not live_attached:
                    self.close()
                return False
            with self._lock:
                return (
                    self._live()
                    and self._using is identity
                    and exchange.local(request)
                    and monotonic() < deadline
                )

        try:
            if not current():
                return
            if approval:
                result = {
                    "capabilities": sorted(
                        capability.value for capability in grant.capabilities
                    )
                }
                if self._workspace_proposals is not None:
                    result["workspaceActions"] = True
            elif not self._builtin:
                self._handler(grant, query, deadline=deadline, current=current)
                return
            else:
                if reads._CAPABILITY[query.kind] not in grant.capabilities:
                    self.close()
                    return
                if resident_catalog:
                    catalog = resident_sessions.paired_catalog(
                        self._owner,
                        grant.scope.service,
                        self._coordinator,
                        active[2],
                        deadline=deadline,
                        live=lambda: exchange.local(request),
                        retained=(
                            None if session_view is None else session_view.catalog
                        ),
                        legacy=not browse,
                    )
                    if browse:
                        index = 0 if session_view is None else session_view.step(query)
                        result, choices = catalog.page(index)
                        result["view"] = (
                            base64.urlsafe_b64encode(nonce).rstrip(b"=").decode("ascii")
                        )
                        if proposals is not None and choices:
                            result["archiveReview"] = result["view"]
                            result["treeReview"] = result["view"]
                            if getattr(proposals, "_delete_enabled", False):
                                result["deleteReview"] = result["view"]
                            if self._session_backup_proposals is not None:
                                result["sessionBackupReview"] = result["view"]
                    else:
                        result = catalog
                else:
                    result = reads.original_workspace_read(
                        self._owner,
                        grant.scope.service,
                        query,
                        deadline=deadline,
                        current=current,
                    )
            body = json.dumps(result, allow_nan=False, separators=(",", ":")).encode(
                "ascii"
            )
            if not current():
                return
            # Serialize the small bounded release against local grant
            # revocation. Ingress still rechecks the exact socket and deadline.
            with self._lock:
                if self._live() and self._grant is grant and self._using is identity:
                    if not exchange._write_read_result(request, query, body, deadline):
                        if not live_attached:
                            self._close_locked()
                    elif approval:
                        self._approval_reported = True
                    elif browse:
                        shown = _SessionView(catalog, index, nonce)
                        if proposals is not None and choices:
                            offered = choices
        except Exception:  # Never expose trusted handler diagnostics to ingress.
            if approval or not owners._is_attached(self._owner):
                self.close()

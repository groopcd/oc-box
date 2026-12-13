"""Signed proposals for one original manager document, no browser execution."""

import base64
from contextlib import contextmanager
from dataclasses import dataclass, field
import hmac
from threading import Lock
from time import monotonic

if __package__:
    from . import web_manager_ingress as ingress, web_manager_owner as owners
    from . import web_manager_workspace_actions as actions
    from .web_manager_access import Capability
    from .web_manager_archive_receiver import Receiver
    from .web_manager_operations import Operation, State, Status
    from .web_studio_guest_resident_producer import HeldResidentOwner
else:
    import web_manager_ingress as ingress
    import web_manager_owner as owners
    import web_manager_workspace_actions as actions
    from web_manager_access import Capability
    from web_manager_archive_receiver import Receiver
    from web_manager_operations import Operation, State, Status
    from web_studio_guest_resident_producer import HeldResidentOwner


_RESIDENT_CODES = {
    ord("b"): Operation.WORKSPACE_BACKUP,
    ord("i"): Operation.WORKSPACE_INSPECT,
    ord("r"): Operation.WORKSPACE_RESTORE,
}
_CODES = {
    **_RESIDENT_CODES,
    ord("n"): Operation.SESSION_INSPECT,
    ord("t"): Operation.SESSION_RESTORE,
    ord("p"): Operation.WORKSPACE_PURGE,
}
_RESULTS = {
    State.COMPLETED: b"s",
    State.REVIEWED: b"h",
    State.REFUSED: b"n",
    State.CANCELLED: b"n",
    State.EXPIRED: b"n",
    State.UNCERTAIN: b"u",
}
_HOST_COPY = {
    b"s": "Archive inspection was verified; its summary is on this terminal only.",
    b"h": "Workspace plan reviewed. No writer was dispatched.",
    b"n": "No workspace operation was admitted.",
    b"u": "The operation could not be verified. Do not retry from Studio.",
}
_LIMIT = 16
_REVIEW_SECONDS = 120


def _mac(key, stage, data=b""):
    return hmac.digest(
        key,
        b"oc-box/studio-manager/workspace-operation-" + stage + b"/v1\0" + data,
        "sha256",
    )


@dataclass(slots=True, eq=False, repr=False)
class _Proposal:
    token: bytes
    operation: Operation
    deadline: float
    audience: actions._ArchiveResultAudience | None = None
    selection: tuple | None = None
    checks: set[bytes] = field(default_factory=set)
    ready: bool = False
    code: bytes = b"p"


def review_arm(launch, terminal, grant, *, held):
    """A read grant is context only. A second host gesture enables proposals."""
    resident, reads = launch.owner, launch.state._reads
    if (
        type(resident) is not HeldResidentOwner
        or grant.scope.service is not launch._identity
        or Capability.STORAGE not in grant.capabilities
        or not owners._foreground(resident)
    ):
        return None
    deadline = min(grant.expires_at, monotonic() + 60)

    def cancelled():
        return (
            monotonic() >= deadline or not held() or not reads._grant_is_current(grant)
        )

    if cancelled() or not reads._observe_grant(grant, deadline=deadline):
        return None
    terminal.discard_typeahead()
    terminal.write(
        f"\nStudio Backup/Restore and Storage proposal review for {grant.scope.workspace_id}\n"
        "Allow only the original manager document to request an independent host review. "
        "Paths and archive passwords stay here. An approved backup or restore "
        "disconnects Studio and requires a verified shutdown before any writer runs. "
        "Storage removal is not available from Studio.\n"
        "Type ENABLE WORKSPACE and press Enter to allow these proposals: ",
        deadline=deadline,
    )
    answer = terminal.line(deadline=deadline, cancelled=cancelled)
    if answer not in (b"ENABLE WORKSPACE\n", b"ENABLE WORKSPACE\r\n") or cancelled():
        return None
    return actions.WorkspaceActions(
        launch, grant, approved_operations=frozenset(_RESIDENT_CODES.values())
    )


class WorkspaceProposals:
    """One bounded proposal at a time; no plan, path, secret, or auth in replies."""

    def __init__(
        self,
        document,
        grant,
        read_key,
        reviewed_actions,
        *,
        receiver=None,
        sessions=None,
    ):
        self._document, self._grant, self._actions = document, grant, reviewed_actions
        self._key = _mac(
            read_key, b"key" if sessions is None else b"session-backup-key"
        )
        self._proposal = None
        self._seen = set()
        self._lock = Lock()
        self._receiver = receiver
        self._sessions = sessions
        self._propose, self._check_status = (
            (
                ingress.Operation.WORKSPACE_ACTION_PROPOSE,
                ingress.Operation.WORKSPACE_ACTION_STATUS,
            )
            if sessions is None
            else ingress._SESSION_BACKUP_ACTIONS
        )

    def _live(self):
        # Called under the broker lock. Never acquire the document lock here.
        return (
            self._key is not None
            and not self._document._closed.is_set()
            and monotonic() < self._grant.expires_at
            and self._document._coordinator._live()
        )

    def close(self):
        with self._lock:
            self._key = self._proposal = None
            if self._receiver is not None:
                self._receiver.stop_unsealed()

    def _installed(self):
        current = (
            self._document._workspace_proposals
            if self._sessions is None
            else self._document._session_backup_proposals
        )
        return current is self and self._document._grant is self._grant

    def _selection_current(self, proposal):
        return self._sessions is None or self._sessions.backup_choice_current(
            proposal.selection
        )

    def _receiver_for(self, proposal):
        receiver, audience = self._receiver, proposal.audience
        if (
            type(receiver) is Receiver
            and receiver is self._actions._launch._archive_receiver
            and type(audience) is actions._ArchiveResultAudience
            and audience.scope is self._actions._scope
            and audience.operation is proposal.operation
            and audience.proposal == proposal.token
        ):
            return receiver
        return None

    def _reviewing_archive(self, audience):
        # Called under the document and broker locks, in that order.
        proposal = self._proposal
        if (
            self._installed()
            and self._live()
            and proposal is not None
            and proposal.ready
            and proposal.code == b"r"
            and proposal.audience is audience
            and monotonic() < proposal.deadline
            and self._selection_current(proposal)
        ):
            return proposal
        return None

    def archive_proven(self, audience, *, session_choice=None):
        with self._document._lock, self._lock:
            proposal = self._reviewing_archive(audience)
            if self._sessions is not None and (
                proposal is None or proposal.selection[1] is not session_choice
            ):
                return False
            if proposal is not None and (receiver := self._receiver_for(proposal)):
                return receiver.proof_current(audience, until=proposal.deadline)
        return False

    @contextmanager
    def seal_archive(self, audience, *, deadline):
        """Only the live original proposal may guard a foreground commit."""
        with self._document._lock, self._lock:
            proposal = self._reviewing_archive(audience)
            if proposal is not None and (receiver := self._receiver_for(proposal)):
                with receiver.seal(
                    audience, until=proposal.deadline, deadline=deadline
                ) as sealed:
                    yield sealed and self._reviewing_archive(audience) is proposal
                return
            yield False

    def dispatch(self, request):
        document, exchange = self._document, request._exchange
        coord = document._coordinator
        active = getattr(coord._active, "registration", None)
        if (
            request.role is not ingress.ports.Role.MANAGER
            or request.origin != self._grant.scope.manager_origin
            or request._native_cookie is not None
            or type(exchange) is not ingress._RequestExchange
            or exchange.snapshot is not document._snapshot
            or getattr(coord._active, "exchange", None) is not exchange
            or active is None
            or active[0] is not coord._manager
            or not exchange.current(request)
            or not document._observe_grant(self._grant, deadline=exchange.deadline)
        ):
            return
        if request.operation not in (self._propose, self._check_status):
            return
        token, *parts, word, proof = request.fields
        with self._lock:
            if not self._live() or not exchange.local(request):
                return
            proposal, now = self._proposal, monotonic()
            if (
                proposal is not None
                and proposal.code == b"p"
                and now >= proposal.deadline
            ):
                proposal.code = b"n"
                if (receiver := self._receiver_for(proposal)) is not None:
                    receiver.abandon(proposal.audience)
            if request.operation is self._check_status:
                self._status(request, token, word, proof, proposal)
                return
            session_backup = self._sessions is not None
            if (
                token in self._seen
                or len(self._seen) >= _LIMIT
                or any(token[24:])
                or (proposal is not None and proposal.code in (b"p", b"r", b"a", b"u"))
                or not hmac.compare_digest(
                    proof, _mac(self._key, b"propose", token + b"".join(parts) + word)
                )
            ):
                return
            selection = None
            if session_backup:
                if word[0] != ord("s") or any(word[2:]) or len(parts) != 1:
                    return
                selection = self._sessions.take_backup_choice(parts[0], word[1])
                if selection is None:
                    return
                operation = Operation.SESSION_BACKUP
            else:
                codes = (
                    _CODES
                    if getattr(self._actions, "_live_execution", False)
                    else _RESIDENT_CODES
                )
                if word[0] not in codes or any(word[1:]) or parts:
                    return
                operation = codes[word[0]]
            audience = (
                actions._ArchiveResultAudience(self._actions._scope, token, operation)
                if operation in actions._WRITERS
                else None
            )
            proposal = _Proposal(
                token,
                operation,
                min(self._grant.expires_at, now + _REVIEW_SECONDS),
                audience,
                selection,
            )
            accepted = False

            def retired(confirmed):
                with self._lock:
                    if self._proposal is proposal and proposal.code == b"p":
                        proposal.ready = confirmed is True and accepted and self._live()
                        if not proposal.ready:
                            proposal.code = b"n" if confirmed is True else b"u"
                            if receiver is not None:
                                receiver.abandon(audience)
                return confirmed is True

            if not coord._workers.on_retirement(active[2], retired):
                return
            self._proposal = proposal
            self._seen.add(token)  # Spend even on a lost acknowledgement.
            receiver = self._receiver_for(proposal)
            if receiver is not None:
                receiver.arm(
                    audience,
                    _mac(
                        self._key,
                        b"archive-receiver-key",
                        token + b"".join(parts) + word,
                    ),
                    deadline=proposal.deadline,
                )
            accepted = exchange._write_workspace_action(
                request, None, proposal.deadline
            )

    def _status(self, request, token, word, proof, proposal):
        binding = token + word
        if (
            proposal is None
            or not hmac.compare_digest(token, proposal.token)
            or len(proposal.checks) >= _LIMIT
            or word in proposal.checks
            or not hmac.compare_digest(proof, _mac(self._key, b"status", binding))
        ):
            return
        proposal.checks.add(word)
        result = proposal.code
        tag = _mac(self._key, b"result", result + binding)
        request._exchange._write_workspace_action(
            request,
            result + base64.urlsafe_b64encode(tag).rstrip(b"="),
            self._grant.expires_at,
        )

    def service(self, terminal, *, held):
        if not owners._foreground(self._document._owner):
            return
        with self._document._lock, self._lock:
            proposal = self._proposal
            if (
                not self._installed()
                or not self._live()
                or proposal is None
                or proposal.code != b"p"
            ):
                return
            receiver = self._receiver_for(proposal)
            if monotonic() >= proposal.deadline or not self._selection_current(
                proposal
            ):
                proposal.code = b"n"
                if receiver is not None:
                    receiver.abandon(proposal.audience)
                return
            if not proposal.ready:
                return
            if proposal.operation in actions._WRITERS and not getattr(
                self._actions, "_live_execution", False
            ):
                if receiver is not None and receiver.waiting(proposal.audience):
                    return  # Keep the owner while this short proof can still settle.
                if receiver is None or not receiver.proof_current(
                    proposal.audience, until=proposal.deadline
                ):
                    proposal.code = b"n"
                    if receiver is not None:
                        receiver.abandon(proposal.audience)
                    return
            proposal.code = b"r"
        result, handoff = b"u", None
        try:
            receipt = (
                self._actions.request(self._grant, proposal.operation)
                if held()
                else None
            )
            if receipt is None:
                result = b"n"
            else:
                status = self._actions.review_local(
                    terminal,
                    receipt,
                    until=proposal.deadline,
                    archive_audience=proposal.audience,
                    **(
                        {"session_choice": proposal.selection[1]}
                        if proposal.selection
                        else {}
                    ),
                )
                if (
                    type(status) is actions._ResidentArchiveHandoff
                    and status.actions is self._actions
                    and status.audience is proposal.audience
                ):
                    handoff, result = status, b"a"
                elif (
                    getattr(self._actions, "_live_execution", False)
                    and type(status).__name__ == "PendingOwnedBackup"
                ):
                    handoff, result = status, b"a"
                elif type(status) is Status:
                    result = _RESULTS.get(status.state, b"u")
                    if (
                        result == b"s"
                        and proposal.operation is not Operation.WORKSPACE_INSPECT
                        and not getattr(self._actions, "_live_execution", False)
                    ):
                        result = b"u"
        except Exception:
            pass
        finally:
            with self._lock:
                if receiver is not None and handoff is None:
                    # The seal can have succeeded before the coordinator
                    # refused a now-stale review. It grants no result delivery.
                    receiver.abandon(proposal.audience)
                if self._proposal is proposal:
                    proposal.code = result
        if handoff is None and held():
            message = (
                "No session backup was admitted."
                if self._sessions is not None and result == b"n"
                else _HOST_COPY[result]
            )
            terminal.write("\n" + message + "\n", deadline=monotonic() + 3)
        return handoff

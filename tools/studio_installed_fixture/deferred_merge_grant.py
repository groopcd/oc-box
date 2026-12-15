"""Retain the exact approved document and transfer one genuinely retired scope."""

from dataclasses import dataclass
import json
import re
import socket
from time import monotonic
from weakref import WeakSet

from oc_box import web_manager_ingress as ingress
from oc_box import web_manager_possession as possession
from oc_box.web_manager_access import Capability
from oc_box.web_manager_native_pair import OriginalPairTransport

from . import deferred_merge_witness as merge
from . import foreground_controls as controls
from . import send_coordination as send
from . import workspace_release_coordination as relay


_require = merge._require
_HEX = re.compile(r"[0-9a-f]{32}")
_MAGIC = b"ODM1"
_ISSUED = WeakSet()
_CAPTURED = WeakSet()
_NO_ROUTE = (
    b"/oc-box/studio/session-restore/propose",
    b"/oc-box/studio/session-restore/status",
    b"/oc-box/studio/session-merge/propose",
    b"/oc-box/studio/session-merge/status",
    b"/api/experimental/session/import",
)


def _manager_route_absence(site):
    def route(path, names):
        # In-memory classification only. No request or payload is delivered
        # to ingress, either document, or a native service.
        head = (
            b"POST "
            + path
            + b" HTTP/1.1\r\nHost: "
            + site.authority.encode("ascii")
            + b"\r\nOrigin: "
            + site.origin.encode("ascii")
            + b"\r\nContent-Type: "
            + ingress._FORM
            + b"\r\nContent-Length: "
            + str(ingress._form_size(names)).encode("ascii")
        )
        return ingress._head(
            head,
            site,
            manager_reads=True,
            manager_settings=True,
            workspace_only=True,
            send_only_chat=True,
            chat=True,
        )

    fields = b"ticket", b"catalog", b"word", b"proof"
    operation, phases, names, *_ = route(ingress.SESSION_BACKUP_PROPOSE_PATH, fields)
    _require(
        operation is ingress.Operation.SESSION_BACKUP_PROPOSE
        and phases == (ingress.Phase.MANAGER_READS,)
        and names == fields
    )
    for path in _NO_ROUTE:
        start = b"POST " + path + b" HTTP/1.1"
        _require(
            all(
                start not in table
                for table in (
                    ingress._READ_RULES,
                    ingress._SETTINGS_RULES,
                    ingress._SESSION_ACTION_RULES,
                    ingress._WORKSPACE_ACTION_RULES,
                )
            )
            and all(
                method != b"POST" or target != path
                for _, method, target, *_ in ingress._RULES + ingress._PAGE_RULES
            )
        )
        try:
            route(path, fields)
        except ingress.IngressError:
            continue
        raise merge.DeferredMergeUnverified()
    return _NO_ROUTE


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class DocumentObservation:
    """Original signed approval, effective operation vocabulary and absent routes."""

    read_capabilities: tuple
    operation_capabilities: tuple
    absent_routes: tuple


class OriginalDocument:
    def __init__(self, admission):
        _require(type(admission) is merge.AdmissionWitness)
        self.admission = admission
        self._launch = admission._reads._launch
        self._chat = admission._state._chat
        self._pair = admission._transport._pair
        self.sample()

    def sample(self):
        a, launch, chat = self.admission, self._launch, self._chat
        a._current()
        state, transport, reads = a._state, a._transport, a._reads
        pair = self._pair
        _require(
            type(transport) is OriginalPairTransport
            and transport._state is state
            and transport._pair is a._run.pair is pair
            and type(pair) is ingress.ports._PrelistenPair
            and type(pair.manager) is type(pair.native) is ingress.ports._ReservedSite
            and pair.manager.role is ingress.ports.Role.MANAGER
            and pair.native.role is ingress.ports.Role.NATIVE
            and type(state) is possession._Possession
            and transport._workspace_only is True
            and a._run._send_only_chat is True
            and a._run._settings is True
            and type(launch) is possession._ReadLaunch
            and type(chat) is possession._ChatAdmission
            and type(launch.document) is possession.DocumentPossession
            and type(launch.before_mount) is possession.BeforeMountAssociation
            and launch.document is chat.document
            and launch.before_mount is chat.mount
            and launch.document.response is launch.before_mount.response
            and launch.document.pairing is launch.before_mount.pairing
            and reads._listening
            is transport._listening
            is launch.document.response.listening
            and reads._listening.prelisten is pair
            and reads._coordinator is transport._coordinator
            and a._grant.scope.manager_origin == pair.manager.origin
            and a._grant.scope.native_origin == pair.native.origin
            and reads._observe_grant(a._grant, deadline=a._deadline)
        )
        with state._lock, reads._lock:
            _require(
                reads._launch is launch
                and reads._grant is a._grant
                and reads._approval_reported is True
                and state._chat is chat
                and state._response is launch.document.response
                and state._pairing is launch.document.pairing
                and state._selected_session is chat.proof.profile is a._selection
                and reads._workspace_review_pending is False
                and type(a._grant.capabilities) is frozenset
                and Capability.SESSIONS in a._grant.capabilities
                and all(type(value) is Capability for value in a._grant.capabilities)
            )
            # Check both generic workspace proposals and the separate session
            # backup slot. A read grant alone says nothing about their routes.
            general = reads._workspace_proposals
            granted = a._actions._approved
            if general is not None:
                _require(
                    type(general) is merge.proposals.WorkspaceProposals
                    and general._document is reads
                    and general._grant is a._grant
                    and type(general._actions) is merge.actions.WorkspaceActions
                    and general._actions._launch is a._run
                    and type(general._actions._coordinator)
                    is merge.operations.OperationCoordinator
                    and general._actions._coordinator._operations
                    is general._actions._approved
                )
                granted |= general._actions._approved
            _require(
                type(granted) is frozenset
                and all(type(value) is merge.operations.Operation for value in granted)
                and merge._MERGE not in granted
                and merge._MERGE not in merge.proposals._CODES.values()
                and (a._broker._propose, a._broker._check_status)
                == ingress._SESSION_BACKUP_ACTIONS
            )
        absent = _manager_route_absence(pair.manager)
        a._current()
        with state._lock, reads._lock:
            _require(
                reads._launch is launch
                and reads._grant is a._grant
                and state._chat is chat
                and reads._workspace_proposals is general
            )
        return DocumentObservation(
            tuple(sorted(value.value for value in a._grant.capabilities)),
            tuple(sorted(value.value for value in granted)),
            absent,
        )


class EarlierGrant:
    """Capture the original document while live; require real retirement later."""

    def __init__(self, run, *, deadline):
        a = merge.AdmissionWitness(run, deadline=deadline)
        _require(a._observation not in _CAPTURED)
        _CAPTURED.add(a._observation)
        self._document = OriginalDocument(a)
        self._spent = False

    def _retired(self, observation, scope):
        _require(not self._spent)
        self._spent = True
        a = self._document.admission
        run, reads, broker = a._run, a._reads, a._broker
        _require(
            type(scope) is relay.ReleaseScope
            and scope._matches(a._identity, a._observation._root)
            and observation is a._observation
            and a._stopped_result() is observation.result
            and run.cleanup_verified
            and run.state._closed is True
            and observation.result.archive_receiver_retirement
            is merge.installed.ArchiveReceiverRetirement.VERIFIED
            and type(run.owner.custody.exit_code) is int
            and run.owner.custody.exit_code == 0
            and a._retained._held[1].closed
        )
        with reads._lock, broker._lock, a._coordinator._lock:
            _require(
                reads._closed.is_set()
                and reads._launch is reads._key is reads._grant is None
                and reads._session_backup_proposals is None
                and broker._document is reads
                and broker._grant is a._grant
                and broker._key is broker._proposal is None
                and not broker._seen
                and a._coordinator._scope is a._scope
                and not a._coordinator._entries
                and a._coordinator._active is None
                and not a._coordinator._uncertain
            )
        custody = run.owner.custody
        stop = getattr(custody, merge.installed.passive._CLAIM, None)
        _require(
            type(custody) is merge.installed.passive.prepared.Custody
            and type(stop) is merge.installed.passive._Pass
            and stop.owner is run.owner
            and stop.foreground is run
            and stop.custody is custody
            and stop.receipt is observation.result.history
            and stop.attempted is True
            and stop.child is None
            and custody._result is merge.installed.native.Result.RECEIPT_RECORDED
        )
        frame = _encode(scope, a._scope, relay._digest(a._identity.started_at))
        _decode(frame, scope)
        return frame


def _encode(scope, record, started):
    return _MAGIC + json.dumps(
        [
            scope._wire(),
            record.workspace,
            record.manager_session,
            record.generation,
            started,
        ],
        ensure_ascii=True,
        separators=(",", ":"),
    ).encode("ascii")


def _decode(raw, scope):
    _require(type(raw) is bytes and raw.startswith(_MAGIC) and len(raw) == 514)
    binding, workspace, manager, generation, started = json.loads(raw[len(_MAGIC) :])
    _require(
        binding == scope._wire()
        and all(
            type(value) is str and _HEX.fullmatch(value)
            for value in (workspace, manager, generation)
        )
        and relay._digest(workspace) == scope.workspace_sha256
        and relay._sha(started)
    )
    stale = merge.operations.Scope(workspace, manager, generation)
    _require(_encode(scope, stale, started) == raw)
    return stale, started


@dataclass(frozen=True, eq=False, repr=False)
class RetiredGrant:
    _scope: merge.operations.Scope
    _binding: relay.ReleaseScope
    _started: str


def take_retired(grant, admission):
    _require(type(grant) is RetiredGrant and grant in _ISSUED)
    _ISSUED.remove(grant)
    a = admission
    a._current()
    _require(
        grant._binding._matches(a._identity, a._observation._root)
        and grant._scope.generation != a._identity.generation
        and grant._scope.manager_session != a._scope.manager_session
        and grant._started != relay._digest(a._identity.started_at)
    )
    return grant._scope


class EarlierGrantChannel(relay._ReleaseChild):
    def publish(self, earlier, observation):
        with self._use():
            _require(type(earlier) is EarlierGrant)
            frame = earlier._retired(observation, self._scope)
            relay._write_one(self._sock, frame, self._current)


class CurrentGrantChannel(relay._ReleaseChild):
    def receive(self, run):
        with self._use():
            initial = relay._live_repeat(
                run, self._scope_root(run), self._scope, self._deadline
            )
            raw = controls._read_parent_authenticated_one(
                self._sock,
                self._parent,
                self._current,
                self._deadline,
                limit=514,
            )
            stale, started = _decode(raw, self._scope)
            final = relay._repeat_binding(run, self._scope_root(run), self._scope)
            _require(relay._same_binding(initial, final))
            result = RetiredGrant(stale, self._scope, started)
            _ISSUED.add(result)
            return result

    def _scope_root(self, run):
        root = run.transport._selected.session
        _require(relay._digest(root) == self._scope.root_sha256)
        return root


def receive_on(result, run):
    """Consume one parent-delivered ODM1 packet on the primary result socket."""
    try:
        _require(
            type(result) is controls._ChildResult
            and result._role == "primary"
            and result._deferred_enabled is True
            and not result._deferred_grant_spent
            and not result._spent
        )
        result._deferred_grant_spent = True
        result._owned()
        result._current()
        root = run.transport._selected.session
        _require(relay._digest(root) == result._scope.root_sha256)
        initial = relay._live_repeat(run, root, result._scope, result._deadline)
        raw = controls._read_parent_authenticated_one(
            result._sock,
            result._parent,
            result._current,
            result._deadline,
            limit=514,
        )
        stale, started = _decode(raw, result._scope)
        final = relay._repeat_binding(run, root, result._scope)
        _require(relay._same_binding(initial, final))
        result._deferred_grant_received = True
        retired = RetiredGrant(stale, result._scope, started)
        _ISSUED.add(retired)
        return retired
    except merge.DeferredMergeUnverified:
        raise
    except Exception:
        raise merge.DeferredMergeUnverified() from None


class GrantRelay(relay.WorkspaceReleaseRelay):
    """Use its primary/repeat fd loans for earlier/current, respectively."""

    def collect_earlier(self, earlier):
        self._owned()
        _require(self._phase == "primary" and self._loan.fileno() < 0)
        self._phase = "spent"
        with self._sock, relay._fixed_errors():
            _require(type(earlier) is send.HeldSendChild and earlier.exit_code is None)
            earlier._owned()

            def current():
                send._remaining(self._deadline)
                earlier._peek()

            raw = controls._read_authenticated_one(
                self._sock, earlier, current, self._deadline, limit=514
            )
            _decode(raw, self._scope)
            code = earlier.reap(
                deadline=min(self._deadline, monotonic() + send._MAX_SECONDS)
            )
            _require(type(code) is int and code == 0 and not earlier.custody_lost)
            self._primary, self._packet, self._phase = earlier, raw, "collected"

    def deliver_current(self, current):
        self._owned()
        _require(self._phase == "repeat" and self._loan.fileno() < 0)
        self._phase = "spent"
        try:
            with relay._fixed_errors():
                _require(
                    type(current) is send.HeldSendChild
                    and current._process is not self._primary._process
                    and current._pid != self._primary._pid
                )

                def held():
                    send._remaining(self._deadline)
                    current._live()

                relay._write_one(self._sock, self._packet, held)
        finally:
            self.close()

    def deliver_on(self, sock, current):
        """Deliver the verified collected ODM1 packet onto a bound control socket."""
        self._owned()
        _require(self._phase == "collected" and self._loan.fileno() < 0)
        self._phase = "spent"
        try:
            with relay._fixed_errors():
                _require(
                    type(current) is send.HeldSendChild
                    and current._process is not self._primary._process
                    and current._pid != self._primary._pid
                    and type(sock) is socket.socket
                    and sock.fileno() >= 3
                )
                _decode(self._packet, self._scope)

                def held():
                    send._remaining(self._deadline)
                    current._live()

                relay._write_one(sock, self._packet, held)
        finally:
            self.close()

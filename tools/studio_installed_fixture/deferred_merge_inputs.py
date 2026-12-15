"""Concrete source observations for the v2 deferred session-merge trials."""

from contextlib import ExitStack
from dataclasses import dataclass
import os
import re
from threading import current_thread
from time import monotonic
from urllib.parse import quote
from weakref import WeakKeyDictionary, ref

from oc_box import web_studio_guest_live_history as history

from . import deferred_merge_grant as grant
from . import deferred_merge_store as store
from . import deferred_merge_witness as merge
from . import native_send_witness as send


_require = merge._require
_ROLES = ("primary", "primary_original_open_code")
_MAX_BODY = 256 * 1024
_FINISHED = WeakKeyDictionary()
_ACTIVE = WeakKeyDictionary()
_CURSOR = r"(?:[A-Za-z0-9._~-]|%[0-9A-F]{2}){1,1024}"
_HISTORY_READ = re.compile(
    r"/api/(?:experimental/session/ses[A-Za-z0-9_-]{1,124}/export"
    r"|session/ses[A-Za-z0-9_-]{1,124}/message\?limit=100"
    rf"&(?:order=asc|cursor={_CURSOR}))"
)


def _read_route(route, root, directory):
    if type(route) is not str or len(route) > 4096:
        return False
    fixed = (
        "/api/info",
        "/api/location",
        "/api/session/active",
        "/api/experimental/job",
        f"/api/session/{root}/inbox",
    )
    inventory = (
        "/api/session?directory=" + quote(directory, safe="") + "&order=asc&limit=100"
    )
    return (
        route == inventory
        or route in fixed
        or re.fullmatch(re.escape(inventory) + "&cursor=" + _CURSOR, route) is not None
        or _HISTORY_READ.fullmatch(route) is not None
    )


def _checked_payload(custody, identity, payload, root):
    _require(type(payload) is bytes and 0 < len(payload) <= _MAX_BODY)
    receipt = merge.installed.CheckedHistory(identity, payload)
    inventory, exports = custody._checked_workspace_history(receipt)
    _require(
        0 < len(inventory) == len(exports) <= 16
        and sum(item["id"] == root for item in inventory) == 1
        and all(
            type(exported) is dict
            and exported.keys() == {"info", "messages"}
            and type(exported["messages"]) is list
            and len(exported["messages"]) <= 40
            and exported["info"]["id"] == item["id"]
            for item, exported in zip(inventory, exports, strict=True)
        )
    )
    return inventory, exports


def _matching_catalog(checked, sql):
    """Corroborate exact inventory and all ordered message IDs in the store."""
    inventory, exports = checked
    _, sessions, messages = sql
    _require(
        tuple(sorted(row["id"] for row in inventory)) == sessions
        and messages.keys() <= set(sessions)
        and all(
            tuple((row["id"], row["type"]) for row in exported["messages"])
            == messages.get(item["id"], ())
            for item, exported in zip(inventory, exports, strict=True)
        )
    )


def _turns(witness, checked):
    inventory, exports = checked
    (row,) = (
        exported["messages"]
        for item, exported in zip(inventory, exports, strict=True)
        if item["id"] == witness._root
    )
    retained = witness._retained
    _require(
        type(retained) is send._Retained
        and tuple(send.sessions._revision(message) for message in row)
        == retained.revisions
        and len(row) >= 7
    )
    turns = []
    for role, plan, messages in zip(
        _ROLES, witness._plan, (row[-6:-3], row[-3:]), strict=True
    ):
        receipt, cancelled, _ = witness._receipts[role]
        _require(
            type(receipt) is send.NativeReceipt
            and receipt.role == role
            and plan.role == role
            and not cancelled.is_set()
            and type(receipt._turn) is send._Turn
            and send._completed(messages, (), witness._root, plan, reviewed=True)
            == receipt._turn
        )
        turns.append(receipt.report_fields()["native"])
    return store._workspace_digest(b"native-turns", turns)


def _native(admission, witness, *, deadline):
    """Use one fresh counted same-owner relay; permit GET and fixed reads only."""
    a = admission
    owner, identity, source, lease = (
        a._owner,
        a._identity,
        witness._source,
        witness._lease,
    )
    stock = witness._stock_binding(quiet=True)
    _require(stock is not None)

    def live():
        # Local checks only; the relay makes its own current-scope check on
        # both sides. No new owner authentication or relay fallback.
        return witness._live() and a._reads._grant_is_current(a._grant)

    with send.sessions._borrow_paired(
        source, lease, witness._root, deadline=deadline, live=live, use=None
    ) as (peer, current):
        _require(
            type(peer) is send.sessions._SessionPeer
            and peer.directory == a._selection.directory
            and a._selection.session == witness._root
        )
        until = min(deadline, peer.deadline)

        def get(method, route, *, deadline=until, max_body=8192):
            _require(
                method == "GET"
                and _read_route(route, witness._root, peer.directory)
                and type(max_body) is int
                and max_body > 0
                and monotonic() < deadline <= until
                and live()
            )
            return peer._get(route.encode("ascii"), min(max_body, _MAX_BODY))

        def quiet():
            info = history.startup.named_native_info(
                get("GET", "/api/info"), identity.version, identity.endpoint
            )
            _require(info["pid"] == identity.native_pid)
            history.native.history_source_quiet(get, deadline=until, exact=True)
            _require(get("GET", f"/api/session/{witness._root}/inbox") == {"data": []})
            location = send.sessions.web_history._manager_location(
                get("GET", "/api/location"), peer.directory
            )
            _require(
                location[0] == source._selected_project
                and str(location[1]) == location[2] == peer.directory
                and location[3] is None
            )
            return location

        before = quiet()
        payload = history.collect_checked_exports(get, peer.directory, until)
        checked = _checked_payload(owner.custody, identity, payload, witness._root)
        _require(quiet() == before and current(until))
    a._current()
    _require(witness._stock_binding(stock, quiet=True) is not None)
    return checked


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class DeferredObservations:
    """Source-bound witness fields, not a case verdict or browser dispatch."""

    document: grant.DocumentObservation
    scope: dict
    mirror_before_sha256: str
    mirror_after_sha256: str
    snapshots: dict
    primary_stopped_turns_sha256: str | None = None


class DeferredReceipt:
    """Opaque, process-local authority for one completed deferred witness."""

    __slots__ = ("__weakref__",)


_DEFERRED_FIELDS = frozenset(
    {
        "document",
        "scope",
        "mirror_before_sha256",
        "mirror_after_sha256",
        "snapshots",
        "primary_stopped_turns_sha256",
    }
)
_DOCUMENT_FIELDS = frozenset(
    {"read_capabilities", "operation_capabilities", "absent_routes"}
)
_SCOPE_FIELDS = frozenset(
    {"workspace_id", "container_id", "project_sha256", "home_sha256"}
)
_SNAPSHOT_NAMES = ("before", "after_stale", "after_forged")
_SNAPSHOT_FIELDS = frozenset(
    {"scope_sha256", "workspace_state_sha256", "host_mirror_sha256"}
)
_READ_CAPABILITIES = frozenset(value.value for value in grant.Capability)
_OPERATION_CAPABILITIES = frozenset(value.value for value in merge.operations.Operation)
_FORBIDDEN_OPERATIONS = frozenset({merge._MERGE.value, "session-merge"})
_NO_ROUTE_TEXT = tuple(route.decode("ascii") for route in grant._NO_ROUTE)


@dataclass(frozen=True, slots=True, repr=False)
class _Attestation:
    owner: tuple
    binding: tuple
    deadline: float
    issuer: object
    result: object
    observed: DeferredObservations


@dataclass(frozen=True, slots=True, repr=False)
class _CrossProcessAttestation:
    owner: tuple
    binding: tuple
    deadline: float
    held: object
    scope: object
    observed: DeferredObservations


def _validate_observations(observed, *, scope, sends):
    _require(
        type(observed) is DeferredObservations
        and type(observed.document) is grant.DocumentObservation
        and type(scope) is grant.relay.ReleaseScope
        and type(sends) is dict
        and sends.keys() == set(_ROLES)
    )
    read_caps = observed.document.read_capabilities
    op_caps = observed.document.operation_capabilities
    _require(
        type(read_caps) is tuple
        and list(read_caps) == sorted(set(read_caps))
        and set(read_caps) <= _READ_CAPABILITIES
        and grant.Capability.SESSIONS.value in read_caps
        and type(op_caps) is tuple
        and list(op_caps) == sorted(set(op_caps))
        and set(op_caps) <= _OPERATION_CAPABILITIES
        and _FORBIDDEN_OPERATIONS.isdisjoint(op_caps)
        and observed.document.absent_routes == grant._NO_ROUTE
    )
    binding = observed.scope
    _require(
        type(binding) is dict
        and binding.keys() == _SCOPE_FIELDS
        and type(binding["workspace_id"]) is str
        and re.fullmatch(r"[0-9a-f]{32}", binding["workspace_id"]) is not None
        and grant.relay._digest(binding["workspace_id"]) == scope.workspace_sha256
        and merge._is_digest(binding["container_id"])
        and grant.relay._digest(binding["container_id"]) == scope.container_sha256
        and merge._is_digest(binding["project_sha256"])
        and merge._is_digest(binding["home_sha256"])
        and merge._is_digest(observed.mirror_before_sha256)
        and observed.mirror_after_sha256 == observed.mirror_before_sha256
    )
    expected_scope = store._workspace_digest(b"scope", binding)
    snapshots = observed.snapshots
    _require(type(snapshots) is dict and snapshots.keys() == set(_SNAPSHOT_NAMES))
    first = snapshots["before"]
    for name in _SNAPSHOT_NAMES:
        row = snapshots[name]
        _require(
            type(row) is dict
            and row.keys() == _SNAPSHOT_FIELDS
            and all(map(merge._is_digest, row.values()))
            and row["scope_sha256"] == expected_scope
            and row["host_mirror_sha256"] == observed.mirror_before_sha256
            and row == first
        )
    expected_turns = store._workspace_digest(
        b"native-turns", [sends[role]["native"] for role in _ROLES]
    )
    _require(observed.primary_stopped_turns_sha256 == expected_turns)


def _wire_observations(observed):
    return {
        "document": {
            "read_capabilities": list(observed.document.read_capabilities),
            "operation_capabilities": list(observed.document.operation_capabilities),
            "absent_routes": list(_NO_ROUTE_TEXT),
        },
        "scope": dict(observed.scope),
        "mirror_before_sha256": observed.mirror_before_sha256,
        "mirror_after_sha256": observed.mirror_after_sha256,
        "snapshots": {key: dict(observed.snapshots[key]) for key in _SNAPSHOT_NAMES},
        "primary_stopped_turns_sha256": observed.primary_stopped_turns_sha256,
    }


def _export_receipt(receipt, *, scope, sends, deadline):
    """Consume one genuine local DeferredReceipt and seal its canonical fields."""
    _require(
        type(receipt) is DeferredReceipt and type(scope) is grant.relay.ReleaseScope
    )
    found = _FINISHED.get(receipt)
    if type(found) is not _Attestation:
        _FINISHED.pop(receipt, None)
        raise merge.DeferredMergeUnverified()
    owner_pid, workspace, container, root = found.binding
    if not (
        owner_pid == os.getpid()
        and grant.relay._digest(workspace) == scope.workspace_sha256
        and grant.relay._digest(container) == scope.container_sha256
        and grant.relay._digest(root) == scope.root_sha256
    ):
        _FINISHED.pop(receipt, None)
        raise merge.DeferredMergeUnverified()
    observed = consume(
        receipt,
        primary_owner_pid=owner_pid,
        workspace=workspace,
        container=container,
        root=root,
        deadline=deadline,
    )
    _validate_observations(observed, scope=scope, sends=sends)
    return _wire_observations(observed)


def _decode_deferred(raw, *, scope, sends):
    """Validate and reconstruct DeferredObservations from a sealed OSR3 payload."""
    _require(
        type(raw) is dict
        and raw.keys() == _DEFERRED_FIELDS
        and type(raw["document"]) is dict
        and raw["document"].keys() == _DOCUMENT_FIELDS
        and type(raw["scope"]) is dict
        and raw["scope"].keys() == _SCOPE_FIELDS
        and type(raw["snapshots"]) is dict
        and raw["snapshots"].keys() == set(_SNAPSHOT_NAMES)
    )
    doc = raw["document"]
    read_caps, op_caps, routes = (
        doc["read_capabilities"],
        doc["operation_capabilities"],
        doc["absent_routes"],
    )
    _require(
        type(read_caps) is list
        and type(op_caps) is list
        and type(routes) is list
        and all(type(item) is str for item in (*read_caps, *op_caps, *routes))
        and tuple(routes) == _NO_ROUTE_TEXT
    )
    observed = DeferredObservations(
        grant.DocumentObservation(tuple(read_caps), tuple(op_caps), grant._NO_ROUTE),
        dict(raw["scope"]),
        raw["mirror_before_sha256"],
        raw["mirror_after_sha256"],
        {
            key: dict(raw["snapshots"][key])
            for key in _SNAPSHOT_NAMES
            if type(raw["snapshots"][key]) is dict
        },
        raw["primary_stopped_turns_sha256"],
    )
    _validate_observations(observed, scope=scope, sends=sends)
    _require(_wire_observations(observed) == raw)
    return observed


def _enroll_cross_process(plan, observed, *, deadline):
    """Enroll one cross-process DeferredReceipt only from an authenticated parent reap."""
    from .foreground_controls import ParentForegroundControls

    _require(
        type(plan) is ParentForegroundControls
        and plan._role == "primary"
        and plan._deferred_enabled is True
        and plan._deferred_grant_delivered is True
        and plan._result_spent is True
        and not plan._deferred_enrolled
        and plan._result.fileno() < 0
        and plan._result_loan.fileno() < 0
        and type(plan.held) is grant.send.HeldSendChild
        and type(plan.held.exit_code) is int
        and plan.held.exit_code == 0
        and not plan.held.custody_lost
        and type(plan._scope) is grant.relay.ReleaseScope
        and type(observed) is DeferredObservations
        and monotonic() < deadline
    )
    plan._owned()
    plan.held._owned()
    workspace = observed.scope["workspace_id"]
    container = observed.scope["container_id"]
    _require(
        grant.relay._digest(workspace) == plan._scope.workspace_sha256
        and grant.relay._digest(container) == plan._scope.container_sha256
    )
    plan._deferred_enrolled = True
    receipt = DeferredReceipt()
    _FINISHED[receipt] = _CrossProcessAttestation(
        (os.getpid(), current_thread()),
        (plan.held._pid, workspace, container, plan._scope.root_sha256),
        deadline,
        plan.held,
        plan._scope,
        observed,
    )
    return receipt


def consume(receipt, *, primary_owner_pid, workspace, container, root, deadline):
    """Consume the exact primary witness's one issued readback."""
    _require(type(receipt) is DeferredReceipt)
    found = _FINISHED.pop(receipt, None)
    if type(found) is _Attestation:
        _require(
            found.owner == (os.getpid(), current_thread())
            and found.binding == (primary_owner_pid, workspace, container, root)
            and monotonic() < min(deadline, found.deadline)
            and found.issuer._joined
        )
        found.issuer._owned()
        _require(
            found.issuer._admission._stopped_result() is found.result
            and monotonic() < min(deadline, found.deadline)
        )
        return found.observed
    _require(
        type(found) is _CrossProcessAttestation
        and found.owner == (os.getpid(), current_thread())
        and found.binding
        == (primary_owner_pid, workspace, container, grant.relay._digest(root))
        and type(found.held) is grant.send.HeldSendChild
        and found.held._pid == primary_owner_pid
        and type(found.held.exit_code) is int
        and found.held.exit_code == 0
        and not found.held.custody_lost
        and type(found.scope) is grant.relay.ReleaseScope
        and found.scope.workspace_sha256 == grant.relay._digest(workspace)
        and found.scope.container_sha256 == grant.relay._digest(container)
        and found.scope.root_sha256 == grant.relay._digest(root)
        and monotonic() < min(deadline, found.deadline)
    )
    found.held._owned()
    return found.observed


class DeferredMergeInputs:
    """One installed primary wait callback followed by its own stopped read."""

    def __init__(self, stack, witness, mirror, *, deadline):
        _require(
            type(stack) is ExitStack
            and type(witness) is send.PreparedSendWitness
            and type(mirror) is store.MirrorWatch
            and not (witness._failed or witness._busy)
            and witness._repeat_release is None
            and tuple(witness._receipts) == _ROLES
            and witness not in _ACTIVE
        )
        self._witness = witness
        self._admission = admission = merge.AdmissionWitness(
            witness._run, deadline=deadline
        )
        _require(
            witness._source is admission._transport
            and witness._lease.identity is admission._identity
            and witness._lease.owner is admission._owner
            and witness._profile is admission._selection
            and witness._root == admission._observation._root
        )
        self._document = grant.OriginalDocument(admission)
        mirror.require_scope(admission._observation._path)
        self._store = store.WorkspaceStore(stack, witness._run, deadline)
        self._mirror = mirror
        self._before_mirror = mirror.sample(deadline)
        self._live = self._attempted = self._joined = False
        self._owner = os.getpid(), current_thread()
        _ACTIVE[witness] = ref(self)

    def _owned(self):
        _require(
            self._owner == (os.getpid(), current_thread())
            and (active := _ACTIVE.get(self._witness)) is not None
            and active() is self
        )

    def _readback(self, sql, checked, mirror):
        project, home, native = sql
        _matching_catalog(checked, native)
        a = self._admission
        return merge.WorkspaceReadback(
            a._identity.workspace_id,
            a._identity.container_id,
            self._witness._root,
            self._store.scope,
            project,
            home,
            store._digest(b"studio-deferred-checked-history-v1", (native[0], checked)),
            _turns(self._witness, checked),
            mirror,
        )

    def observe(self, prior):
        self._owned()
        _require(not self._attempted)
        self._attempted = True
        a = self._admission
        stale = grant.take_retired(prior, a)
        self._approved = self._document.sample()
        witness = self._witness
        expected = store._workspace_digest(
            b"native-turns",
            [witness._receipts[role][0].report_fields()["native"] for role in _ROLES],
        )

        def live(*, deadline):
            def document():
                observed = self._document.sample()
                _require(
                    observed.read_capabilities == self._approved.read_capabilities
                    and observed.operation_capabilities
                    == self._approved.operation_capabilities
                    and observed.absent_routes == self._approved.absent_routes
                )

            document()
            _require(self._mirror.sample(deadline) == self._before_mirror)
            before = self._store.sample(deadline, running=True)
            checked = _native(a, witness, deadline=deadline)
            after = self._store.sample(deadline, running=True)
            _require(before == after)
            document()
            return self._readback(after, checked, self._mirror.sample(deadline))

        a.observe(
            stale,
            readback=live,
            expected_scope=self._store.scope,
            expected_turns=expected,
            baseline_mirror=self._before_mirror,
        )
        self._live = True

    def join(self, observation):
        """Capture readable stopped state under the same, released lock."""
        a, witness = self._admission, self._witness
        self._owned()
        _require(self._live and not self._joined and observation is a._observation)
        self._joined = True
        result = a._stopped_result()
        witness._require_workspace_release(result)
        _require(
            type(result.history.source) is merge.installed.CheckedHistory
            and result.archive_receiver_retirement
            is merge.installed.ArchiveReceiverRetirement.VERIFIED
        )
        checked = _checked_payload(
            a._owner.custody, a._identity, result.history.source._payload, witness._root
        )
        final_mirror = final_turns = None

        def stopped(*, deadline):
            nonlocal final_mirror, final_turns
            with self._store.stopped_lock():
                sql = self._store.sample(deadline, running=False)
                final_mirror = self._mirror.finish(deadline)
                observed = self._readback(sql, checked, final_mirror)
                self._store.check(deadline, running=False)
                final_turns = observed.turns_sha256
                return observed

        snapshots = a.join_stopped(readback=stopped)
        _require(merge._is_digest(final_mirror) and merge._is_digest(final_turns))
        self._owned()
        _require(a._stopped_result() is result and monotonic() < observation._deadline)
        observed = DeferredObservations(
            self._approved,
            self._store.binding.copy(),
            self._before_mirror,
            final_mirror,
            {key: row.copy() for key, row in snapshots.items()},
            final_turns,
        )
        receipt = DeferredReceipt()
        _FINISHED[receipt] = _Attestation(
            self._owner,
            (
                self._owner[0],
                a._identity.workspace_id,
                a._identity.container_id,
                witness._root,
            ),
            observation._deadline,
            self,
            result,
            observed,
        )
        return receipt

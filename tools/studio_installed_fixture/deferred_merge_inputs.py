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


@dataclass(frozen=True, slots=True, repr=False)
class _Attestation:
    owner: tuple
    binding: tuple
    deadline: float
    issuer: object
    result: object
    observed: DeferredObservations


def consume(receipt, *, primary_owner_pid, workspace, container, root, deadline):
    """Consume the exact primary witness's one issued readback."""
    _require(type(receipt) is DeferredReceipt)
    found = _FINISHED.pop(receipt, None)
    _require(
        type(found) is _Attestation
        and found.owner == (os.getpid(), current_thread())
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

"""Host-only selection and reviewed archive effects on the original resident."""

import base64
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import math
import os
from threading import Event, Lock, current_thread
from time import monotonic
from weakref import WeakKeyDictionary

if __package__:
    from . import tui_sessions, web_guest_duplex_exec as duplex, web_history
    from . import web_manager_owner as owners
    from . import (
        web_studio_guest_binding as bindings,
        web_studio_guest_gateway as gateways,
    )
    from . import web_native_pair, web_studio_compat, web_studio_send, workspace_control
    from .web_manager_operations import Operation, Outcome
    from .web_studio_guest_owner import GuestOwnerIdentity
    from .web_studio_guest_resident_producer import HeldResidentOwner
else:
    import tui_sessions
    import web_guest_duplex_exec as duplex
    import web_history
    import web_manager_owner as owners
    import web_studio_compat
    import web_studio_guest_binding as bindings
    import web_studio_guest_gateway as gateways
    import web_native_pair
    import web_studio_send
    import workspace_control
    from web_manager_operations import Operation, Outcome
    from web_studio_guest_owner import GuestOwnerIdentity
    from web_studio_guest_resident_producer import HeldResidentOwner


_REVIEW_SECONDS = 45
_PROBE_SECONDS = 15
_SEND_OBSERVER_SECONDS = 90
_ROW_LIMIT = 16 * 1024
_ARCHIVE_OPS = (Operation.SESSION_ARCHIVE, Operation.SESSION_UNARCHIVE)
_ARCHIVE_WARNING = (
    "Native OpenCode does not provide a conditional archive update here. "
    "Another native client can still change this session between the last check "
    "and the request. An unverified response will not be retried."
)
_ARCHIVE_GATES = WeakKeyDictionary()
_ARCHIVE_LOCK = Lock()


@dataclass
class _ArchiveGate:
    busy: bool = False
    uncertain: bool = False


class _TargetError(ValueError):
    def __init__(self):
        super().__init__("The selected resident session could not be verified.")


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class ResidentSessionTarget:
    """Exact local review data, not a document grant or an archive approval."""

    identity: GuestOwnerIdentity
    directory: str
    project_id: str
    session_id: str
    archived: bool
    child: bool


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class ResidentArchiveReview:
    target: ResidentSessionTarget
    operation: Operation
    revision: str

    @property
    def warning(self):
        return _ARCHIVE_WARNING


@dataclass(frozen=True, slots=True, repr=False)
class _Snapshot:
    project: tuple
    revision: bytes
    stable: bytes
    updated: int | float
    archived: bool
    child: bool
    catalog_revision: bytes


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _CatalogChoice:
    identity: GuestOwnerIdentity
    session_id: str
    project: tuple
    archived: bool
    revision: bytes


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _PairedCatalog:
    identity: GuestOwnerIdentity
    directory: str
    project: tuple
    entries: tuple

    def contains_page(self, index):
        return type(index) is int and 0 <= index * web_history.MANAGER_LIMIT < max(
            1, len(self.entries)
        )

    def page(self, index):
        if not self.contains_page(index):
            raise _TargetError()
        start = index * web_history.MANAGER_LIMIT
        rows = self.entries[start : start + web_history.MANAGER_LIMIT]
        return (
            {
                "page": index,
                "total": len(self.entries),
                "sessions": [row for row, _ in rows],
            },
            tuple(choice for _, choice in rows),
        )


def _paired_type():
    if __package__:
        from .web_manager_native_pair import OriginalPairTransport
    else:
        from web_manager_native_pair import OriginalPairTransport
    return OriginalPairTransport


def _is_paired_binding(binding):
    return type(binding) is bindings._ResidentLease or (
        binding is not None and owners._is_attached(getattr(binding, "owner", None))
    )


def _source_binding(source):
    if type(source) is gateways._ManagedGateway:
        return source.binding
    if type(source) is _paired_type():
        coord = source._coordinator
        if owners._is_attached(source._owner):
            scope = source._attached_scope
            if (
                scope is not None
                and scope.owner is source._owner
                and scope.identity is source._owner.identity
                and web_studio_compat.is_supported_studio_version(
                    scope.identity.version
                )
                and coord is not None
                and coord._listening is source._listening
                and coord._listening._scope is scope.identity
                and coord._listening.prelisten is source._pair
                and coord._started
                and coord._owns()
                and coord._live()
            ):
                return scope
            return None
        lease = source._resident_lease
        if (
            type(lease) is bindings._ResidentLease
            and lease.gateway is source
            and lease.owner is source._owner
            and lease.identity is source._resident_ready
            and lease.identity is lease.owner.identity
            and web_studio_compat.is_supported_studio_version(lease.identity.version)
            and coord is not None
            and coord._listening is source._listening
            and coord._listening._scope is lease.identity
            and coord._listening.prelisten is source._pair
            and coord._started
            and coord._owns()
            and coord._live()
        ):
            return lease
    return None


def _foreground(source):
    if type(source) is gateways._ManagedGateway:
        return current_thread() is source._foreground
    return (
        type(source) is _paired_type()
        and current_thread() is source._allocation._foreground
    )


def _failed(source):
    if type(source) is gateways._ManagedGateway:
        return source._failed.is_set()
    return not source.mint_retired


def _held(gateway, binding):
    owner = gateway._owner
    lease = gateway._resident_lease
    return (
        os.environ.get("OC_BOX_CONTAINER") != "1"
        and current_thread() is gateway._foreground
        and type(owner) is HeldResidentOwner
        and type(lease) is bindings._ResidentLease
        and type(binding) is bindings._ManagedBinding
        and binding is gateway.binding
        and binding.accepts_registry(gateway._workers)
        and lease is binding._resident
        and lease.gateway is gateway
        and lease.owner is binding.owner is owner
        and lease.identity
        is binding.identity
        is gateway._resident_ready
        is owner.identity
        and web_studio_compat.is_supported_studio_version(binding.identity.version)
        and owner._control_withheld()
    )


def _revision(row):
    return hashlib.sha256(
        json.dumps(row, sort_keys=True, ensure_ascii=True, allow_nan=False).encode(
            "ascii"
        )
    ).digest()


def _archive_ack(recv):
    """Only one bounded, empty HTTP/1.1 response, on the readback socket."""
    head = bytearray()
    while not head.endswith(b"\r\n\r\n"):
        room = web_native_pair._MAX_HEAD + 4 - len(head)
        if room <= 0 or not (chunk := recv(min(4096, room))):
            raise _TargetError()
        head.extend(chunk)
    status, headers, _ = web_native_pair._reply(head, max_body=0)
    if (
        status != 204
        or not head.startswith(b"HTTP/1.1 ")
        or headers.keys() & web_studio_send._FORBIDDEN_HEADERS
        or any(len(values) != 1 for values in headers.values())
        or len(headers) > 64
        or headers.get("connection", ["keep-alive"]) != ["keep-alive"]
        or headers.get("content-length", []) not in ([], ["0"])
        or headers.get("content-encoding", []) not in ([], ["identity"])
    ):
        raise _TargetError()


class _SessionPeer:
    """Consume only the original same-socket authenticated handoff."""

    def __init__(
        self,
        tunnel,
        identity,
        directory,
        session_id,
        password,
        live,
        deadline,
        *,
        observe_reviewed_send=False,
    ):
        if (
            tunnel._native_identity is not identity
            or not tunnel._native_borrow_available
            or not web_history._id(session_id)
        ):
            raise _TargetError()
        tunnel.open()  # Spend the sealed handoff; no second socket.
        auth = base64.b64encode(("opencode:" + password).encode("ascii"))
        self._hidden = (password, auth.decode("ascii"))
        self._authorization = (
            b" HTTP/1.1\r\nHost: "
            + identity.endpoint.removeprefix("http://").encode("ascii")
            + b"\r\nAuthorization: Basic "
            + auth
            + b"\r\n"
        )
        self._headers = (
            self._authorization
            + b"Accept: application/json\r\nAccept-Encoding: identity\r\n"
            + b"Connection: keep-alive\r\n"
        )
        self._route = b"/api/session/" + session_id.encode("ascii")
        self._session_id = session_id
        self.directory = directory
        self.deadline, self._live, self._tunnel = deadline, live, tunnel
        self.patch_attempted = False
        self._events_started = False
        self._observer_reads = (
            frozenset(
                b"GET " + path + self._headers + b"\r\n"
                for path in (
                    b"/api/info",
                    b"/api/location",
                    b"/api/session/active",
                    self._route,
                    self._route + b"/inbox",
                    self._route + b"/message?limit=40&order=asc",
                )
            )
            if observe_reviewed_send
            else None
        )

    def _require(self):
        if monotonic() >= self.deadline or not self._live() or self._tunnel.ended:
            raise _TargetError()

    def _step(self):
        self._require()
        self._tunnel.advance(
            milliseconds=min(25, max(0, int((self.deadline - monotonic()) * 1000)))
        )

    def _exchange(self, wire, *, limit=4096, patch=False, before_send=None, raw=False):
        tunnel = self._tunnel
        self._require()
        if getattr(tunnel, "ready", True) is False:
            tunnel.open()
            while not tunnel.ready:
                self._step()
        if self._events_started or (
            self._observer_reads is not None
            and (patch or wire not in self._observer_reads)
        ):
            raise _TargetError()
        if patch:
            if self.patch_attempted:
                raise _TargetError()
            before_send()
            self._require()
            self.patch_attempted = True  # May have crossed even if the reply is lost.
        if not tunnel.send(wire):
            raise _TargetError()
        pending = None

        def recv(size):
            nonlocal pending
            while pending is None:
                self._require()
                frame = tunnel.receive()
                if frame is not None:
                    pending = memoryview(frame)
                else:
                    self._step()
            chunk = bytes(pending[:size])
            pending = pending[len(chunk) :]
            if not pending:
                pending = None
                tunnel.consumed()
            return chunk

        if patch:
            _archive_ack(recv)
            payload = None
        else:
            payload = web_studio_send._read_reply(
                recv, closing=False, limit=limit, raw=raw
            )
        if pending is not None:
            raise _TargetError()
        while tunnel._queued_data is not None or tunnel._rx_credit is not None:
            self._step()
        tunnel.advance(milliseconds=0)
        self._require()
        if tunnel.receive() is not None or tunnel._header is not None or tunnel._input:
            raise _TargetError()
        return payload

    def _get(self, path, limit=4096, *, raw=False):
        return self._exchange(
            b"GET " + path + self._headers + b"\r\n", limit=limit, raw=raw
        )

    def _start_send_events(self):
        """Open the fixed live Send feed as this connection's last request."""
        self._require()
        if self.patch_attempted or self._events_started:
            raise _TargetError()
        self._events_started = True
        request = (
            b"GET /api/event?types=session.inbox.enqueued&types=session.execution.succeeded"
            + self._authorization
            + b"Accept: text/event-stream\r\nAccept-Encoding: identity\r\n"
            + b"Connection: close\r\n\r\n"
        )
        if not self._tunnel.send(request):
            raise _TargetError()

    def snapshot(self):
        def location():
            return web_history._manager_location(
                self._get(b"/api/location"), self.directory
            )

        project = location()
        envelope = self._get(self._route, _ROW_LIMIT)
        if type(envelope) is not dict or set(envelope) != {"data"}:
            raise _TargetError()
        raw = envelope["data"]
        # Validate against native metadata, not a recent display projection.
        web_history._scoped_row(
            raw, self.directory, expected=self._session_id, hidden=self._hidden
        )
        row = tui_sessions.normalize_session(raw)
        if (
            row["projectID"] != project[0]
            or raw.get("subpath") != project[3]
            or any(secret in project[0] for secret in self._hidden)
            or location() != project
        ):
            raise _TargetError()
        # Native may advance updated during the PATCH. All other metadata except
        # the reviewed archive timestamp must still match in verified readback.
        stable = {
            **raw,
            "time": {
                key: value
                for key, value in raw["time"].items()
                if key not in {"archived", "updated"}
            },
        }
        return _Snapshot(
            project,
            _revision(raw),
            _revision(stable),
            row["time"]["updated"],
            "archived" in row["time"],
            "parentID" in row,
            _revision(row),
        )

    def require_quiet(self):
        # As in SessionCatalog, read two complete store-wide pairs. A queued
        # input on the exact target is a separate refusal, not an idle proof.
        for _ in range(2):
            if self._get(b"/api/session/active") != {"data": {}} or self._get(
                b"/api/experimental/job"
            ) != {"data": []}:
                raise _TargetError()
        if self._get(self._route + b"/inbox") != {"data": []}:
            raise _TargetError()

    def set_archived(self, archived, *, before_send):
        if type(archived) is not bool:
            raise _TargetError()
        body = b'{"archived":true}' if archived else b'{"archived":false}'
        wire = (
            b"PATCH "
            + self._route
            + self._headers
            + b"Content-Type: application/json\r\nContent-Length: "
            + str(len(body)).encode("ascii")
            + b"\r\n\r\n"
            + body
        )
        self._exchange(wire, patch=True, before_send=before_send)


@contextmanager
def _borrow(gateway, binding, session_id, *, deadline, live, use=None):
    if _is_paired_binding(binding):
        with _borrow_paired(
            gateway, binding, session_id, deadline=deadline, live=live, use=use
        ) as borrowed:
            yield borrowed
        return
    deadline = min(deadline, monotonic() + _PROBE_SECONDS)
    owner = binding.owner
    identity = binding.identity
    directory = web_history._directory(owner.custody._scope.workdir)

    def running():
        return live() and gateway.binding is binding and monotonic() < deadline

    def current(until):
        return (
            running()
            and _held(gateway, binding)
            and binding.current(deadline=until) is binding.native.binding
            and running()
        )

    if not current(deadline):
        raise _TargetError()
    process = duplex._DuplexProcess()
    with gateway._relays_lock:
        if not running():
            raise _TargetError()
        gateway._relays.add(process)  # Count before any possible spawn.
    retired = False
    try:
        tunnel = process.start(
            binding, deadline=deadline, current=current, running=running
        )
        peer = _SessionPeer(
            tunnel,
            identity,
            directory,
            session_id,
            owner.ready.password,
            running,
            deadline,
        )
        yield peer, current
    finally:
        try:
            retired = process.retire() is True
        finally:
            if retired:
                with gateway._relays_lock:
                    gateway._relays.remove(process)
            else:
                gateway._failed.set()
                gateway._fence()  # Preserve the exact ambiguous borrow for drain.
        if not retired:
            raise _TargetError()
    if not current(deadline):
        raise _TargetError()


@contextmanager
def _borrow_paired(
    source, lease, session_id, *, deadline, live, use, observe_reviewed_send=False
):
    """Borrow the same paired owner without minting or refreshing any login."""
    if __package__:
        from .web_manager_native_pair import _Counted
    else:
        from web_manager_native_pair import _Counted

    if (
        _source_binding(source) is not lease
        or type(observe_reviewed_send) is not bool
        or (
            observe_reviewed_send
            and (
                type(source) is not _paired_type()
                or use is not None
                or source._workspace_only is not True
                or source._selected is None
                or session_id != source._selected.session
                or not source.reviewed_send_ready()
            )
        )
    ):
        raise _TargetError()
    coord, owner = source._coordinator, lease.owner
    deadline = min(
        deadline,
        monotonic()
        + (_SEND_OBSERVER_SECONDS if observe_reviewed_send else _PROBE_SECONDS),
    )
    counted = _Counted()

    def running():
        return (
            monotonic() < deadline
            and not counted.cancelled.is_set()
            and _source_binding(source) is lease
            and live()
            and (
                _foreground(source)
                and (
                    owner._in_original_scope()
                    if owners._is_attached(owner)
                    else owner._control_withheld()
                )
                if use is None
                else coord._worker_current(source._pair.manager, use)
            )
        )

    def current(until):
        return running() and coord._scope_current(deadline=until) and running()

    if not current(deadline):
        raise _TargetError()
    activity = None
    slot = "_send_observer" if observe_reviewed_send else "_mint_count"
    if use is None:
        if not source.mint_retired:
            raise _TargetError()
        setattr(source, slot, counted)
    else:
        activity = coord._workers.admit(use, wake=counted.wake)
        if activity is None:
            raise _TargetError()
    retired = False
    try:
        tunnel = counted.process.start(
            lease, deadline=deadline, current=current, running=running
        )
        if owners._is_attached(owner):
            duplex._observe_native(tunnel, lease, running, deadline)
            if not current(deadline):
                raise _TargetError()
        directory = web_history._directory(
            owner.workdir
            if owners._is_attached(owner)
            else owner.custody._scope.workdir
        )
        yield (
            _SessionPeer(
                tunnel,
                lease.identity,
                directory,
                session_id,
                owner.ready.password,
                running,
                deadline,
                observe_reviewed_send=observe_reviewed_send,
            ),
            current,
        )
    finally:
        try:
            retired = counted.process.retire() is True
        finally:
            if activity is not None:
                retired = coord._workers.complete(use, activity, confirmed=retired)
            elif retired:
                retired = getattr(source, slot) is counted
                if retired:
                    setattr(source, slot, None)
            if not retired:
                coord.fence()
        if not retired:
            raise _TargetError()
    if not current(deadline):
        raise _TargetError()


def paired_catalog(
    owner, identity, coordinator, use, *, deadline, live, retained=None, legacy=False
):
    """Capture a complete exact-workspace inventory, or recheck its live scope.

    The non-page legacy composition deliberately requests its original recent
    shape; this is never a fallback for an incomplete browser catalog.
    """
    source = (
        owner._reviewed_gateway
        if owners._is_attached(owner)
        else owner._producer._reviewed_gateway
    )
    lease = _source_binding(source)
    if (
        not _is_paired_binding(lease)
        or lease.owner is not owner
        or lease.identity is not identity
        or source._coordinator is not coordinator
        or (legacy and retained is not None)
    ):
        raise _TargetError()
    with _borrow_paired(
        source, lease, "ses_catalog", deadline=deadline, live=live, use=use
    ) as (peer, _):

        def choice(project, raw):
            row = tui_sessions.normalize_session(raw)
            return _CatalogChoice(
                identity,
                row["id"],
                project,
                "archived" in row["time"],
                _revision(row),
            )

        def fetch(path, limit):
            return peer._get(path.encode("ascii"), limit, raw=True)

        evidence = (
            fetch,
            identity.endpoint,
            peer.directory,
            identity.version,
            identity.native_pid,
        )
        if legacy:
            result = web_history._manager_recent(*evidence, hidden=peer._hidden)
        elif retained is None:
            project, entries = web_history._manager_inventory(
                *evidence,
                hidden=peer._hidden,
                retain=choice,
                bounded=owners._is_attached(owner),
            )
            result = _PairedCatalog(identity, peer.directory, project, entries)
        elif (
            type(retained) is _PairedCatalog
            and retained.identity is identity
            and retained.directory == peer.directory
            and web_history._manager_evidence(*evidence) == retained.project
        ):
            result = retained
        else:
            raise _TargetError()
    return result


def _probe(gateway, binding, session_id, *, deadline, live):
    with _borrow(gateway, binding, session_id, deadline=deadline, live=live) as (
        peer,
        _,
    ):
        return peer.directory, peer.snapshot()


class _RetainedTarget:
    """No mutation methods; current() returns the same choice or permanently refuses."""

    def __init__(
        self, gateway, binding, target, snapshot, expires, selected=lambda: True
    ):
        self._gateway, self._binding = gateway, binding
        self._target, self._snapshot, self._expires = target, snapshot, expires
        self._closed = Event()
        self._selected = selected

    def close(self):
        self._closed.set()

    def _live(self):
        return (
            not self._closed.is_set()
            and monotonic() < self._expires
            and _source_binding(self._gateway) is self._binding
            and self._selected()
        )

    def current(self, *, deadline):
        """Foreground-only; no selection replacement or retry after observed drift."""
        if not _foreground(self._gateway):
            return None
        verified = False
        try:
            if _time(deadline) and self._live():
                directory, snapshot = _probe(
                    self._gateway,
                    self._binding,
                    self._target.session_id,
                    deadline=min(deadline, self._expires),
                    live=self._live,
                )
                verified = (
                    directory == self._target.directory
                    and snapshot == self._snapshot
                    and self._live()
                    and monotonic() < deadline
                )
                if verified:
                    return self._target
        except Exception:
            pass  # Never expose native, engine, path or transport errors.
        finally:
            if not verified:
                self.close()
        return None


def _time(deadline):
    return type(deadline) in (int, float) and monotonic() < deadline < math.inf


def review_target(
    gateway, session_id, *, confirm_local, deadline, choice=None, selected=lambda: True
):
    """Retain one explicit host choice after exact local review and native recheck.

    The producer displays this exact workspace, project, ID and archive state and
    returns the same target only after a new local decision. This does not approve
    an archive action. Later manager wiring must independently bind its original
    document/selection and retire this observer when that selection is lost.
    No recent-list row, iframe observation, read grant or arbitrary request
    callback can substitute for this foreground and original resident borrow.
    """
    if (
        not _foreground(gateway)
        or type(session_id) is not str
        or not web_history._id(session_id)
        or not callable(confirm_local)
        or not _time(deadline)
    ):
        return None
    binding = _source_binding(gateway)
    expires = min(deadline, monotonic() + _REVIEW_SECONDS)
    retained = None
    approved = False
    try:
        if (
            binding is None
            or (
                _is_paired_binding(binding)
                and (
                    type(choice) is not _CatalogChoice
                    or choice.identity is not binding.identity
                    or choice.session_id != session_id
                )
            )
            or (not _is_paired_binding(binding) and not _held(gateway, binding))
        ):
            return None
        directory, snapshot = _probe(
            gateway,
            binding,
            session_id,
            deadline=expires,
            live=lambda: _source_binding(gateway) is binding and selected(),
        )
        if choice is not None and (
            snapshot.project != choice.project
            or snapshot.catalog_revision != choice.revision
            or snapshot.archived is not choice.archived
        ):
            return None
        target = ResidentSessionTarget(
            binding.identity,
            directory,
            snapshot.project[0],
            session_id,
            snapshot.archived,
            snapshot.child,
        )
        retained = _RetainedTarget(
            gateway, binding, target, snapshot, expires, selected
        )
        if (
            retained._live()
            and confirm_local(
                target, deadline=expires, cancelled=lambda: not retained._live()
            )
            is target
            and retained.current(deadline=expires) is target
        ):
            approved = True
            return retained
    except Exception:
        return None
    finally:
        if retained is not None and not approved:
            retained.close()
    return None


def review_archive(retained, operation, *, confirm_local, deadline):
    """Review one target revision and dispatch one native archive state change.

    The independent original foreground must display this exact review (including
    its race warning) and return it only on a fresh explicit action confirmation.
    Target selection, read authority and a browser status receipt cannot approve
    this operation. No DELETE or request forwarding is provided here.
    """
    if (
        type(retained) is not _RetainedTarget
        or type(operation) is not Operation
        or operation not in _ARCHIVE_OPS
        or not callable(confirm_local)
        or not _time(deadline)
    ):
        return Outcome.REFUSED
    gateway, binding = retained._gateway, retained._binding
    if not _foreground(gateway):
        return Outcome.REFUSED
    target, expected = retained._target, retained._snapshot
    archived = operation is Operation.SESSION_ARCHIVE
    if archived is target.archived or not retained._live():
        return Outcome.REFUSED
    with _ARCHIVE_LOCK:
        gate = _ARCHIVE_GATES.setdefault(gateway, _ArchiveGate())
        if gate.busy or gate.uncertain:
            return Outcome.REFUSED
        gate.busy = True
    outcome, peer = Outcome.REFUSED, None
    try:
        expires = min(deadline, retained._expires)
        if retained.current(deadline=expires) is not target:
            return outcome
        review = ResidentArchiveReview(target, operation, expected.revision.hex())
        if (
            confirm_local(
                review,
                deadline=expires,
                cancelled=lambda: not retained._live() or monotonic() >= expires,
            )
            is not review
        ):
            return outcome

        path = binding.owner.owner.path
        baseline = binding.owner.stop_token
        with _borrow(
            gateway, binding, target.session_id, deadline=expires, live=retained._live
        ) as (peer, current):
            if peer.directory != target.directory or peer.snapshot() != expected:
                return outcome

            def recheck():
                if (
                    not workspace_control.unchanged(path, baseline)
                    or not current(peer.deadline)
                    or not workspace_control.unchanged(path, baseline)
                ):
                    raise _TargetError()

            with workspace_control.admission(
                path, timeout=min(2.0, max(0.0, peer.deadline - monotonic()))
            ):
                recheck()
                peer.require_quiet()
                if peer.snapshot() != expected:
                    return outcome
                peer.set_archived(archived, before_send=recheck)
                observed = peer.snapshot()
                if (
                    observed.project != expected.project
                    or observed.stable != expected.stable
                    or observed.updated < expected.updated
                    or observed.archived is not archived
                ):
                    raise _TargetError()
                recheck()
        if not workspace_control.unchanged(path, baseline):
            raise _TargetError()
        outcome = Outcome.COMPLETED
    except Exception:
        if (peer is not None and peer.patch_attempted) or _failed(gateway):
            outcome = Outcome.UNCERTAIN
    finally:
        retained.close()
        with _ARCHIVE_LOCK:
            gate.busy = False
            if outcome is not Outcome.COMPLETED and (
                (peer is not None and peer.patch_attempted) or _failed(gateway)
            ):
                gate.uncertain = True
    return outcome

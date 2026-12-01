"""Internal original-document selection and one-use resident terminal handoff.

No registered routes. The original accepted worker owns all browser and
native transport I/O; the controlling foreground supplies the separate
terminal decision. Retiring the read tunnel is not controller evidence.
"""

import base64
from contextlib import contextmanager
from dataclasses import dataclass
import hmac
import json
import math
import secrets
import select
from threading import Condition, Event, Lock, current_thread
from time import monotonic

if __package__:
    from . import workspace_control
    from . import web_guest_duplex_exec as duplex, web_guest_worker_drain as workers
    from . import web_manager_access as access
    from . import (
        web_manager_document_reads as reads,
        web_manager_possession as possession,
    )
    from . import (
        web_manager_resident_terminal as terminal,
        web_manager_terminal_browser as wire,
        web_manager_terminal_stream as streams,
        web_manager_stock_session as sessions,
    )
    from . import (
        web_named_native_profile as native,
        web_studio_guest_binding as bindings,
    )
    from .web_studio_guest import GuestGrant
    from .web_studio_send import _read_reply
else:
    import workspace_control
    import web_guest_duplex_exec as duplex
    import web_guest_worker_drain as workers
    import web_manager_access as access
    import web_manager_document_reads as reads
    import web_manager_possession as possession
    import web_manager_resident_terminal as terminal
    import web_manager_terminal_browser as wire
    import web_manager_terminal_stream as streams
    import web_manager_stock_session as sessions
    import web_named_native_profile as native
    import web_studio_guest_binding as bindings
    from web_studio_guest import GuestGrant
    from web_studio_send import _read_reply


_DOMAIN = b"oc-box/studio-manager/terminal-selection/v1\0"
_CHALLENGE_DOMAIN = b"oc-box/studio-manager/terminal-challenge/v1\0"
_CHALLENGE_SECONDS = 8
_PROBE_SECONDS = 3
_SESSION_LIMIT = 8192
_TERMINALS_LIMIT = 64 * 1024
_MAX_TERMINALS = 64
_PTY_ROUTE = b"/api/experimental/persistent-pty/"
_BROWSER_EVENTS = (
    select.POLLIN | select.POLLERR | select.POLLRDHUP | select.POLLHUP | select.POLLNVAL
)


def _upgrade_idle(stream):
    """Keep the original browser stream empty until the upgrade is sent."""
    try:
        poller = select.poll()
        poller.register(stream, _BROWSER_EVENTS)
        return not poller.poll(0)
    except (OSError, ValueError):
        return False


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _Pending:
    nonce: bytes
    expires_at: float


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class SelectionObservation:
    """Private point-in-time selection, not terminal authority or readiness."""

    document: possession.DocumentPossession
    worker: workers.AcceptedWorker
    upgrade: wire.Upgrade
    terminal: terminal.NativeTerminal | terminal._EmptyTerminal


class _CountedRead:
    def __init__(self):
        self.ended = Event()
        self.process = duplex._DuplexProcess()

    def wake(self):
        # The activity must retain the exact process on retirement uncertainty.
        self.ended.set()


class _NativePeer:
    """Bounded exchanges on the already authenticated original TCP peer."""

    def __init__(self, peer, lease, current, deadline):
        identity = lease.identity
        if peer._native_identity is not identity or not current(deadline):
            raise terminal.ResidentTerminalError()
        self.peer = peer
        self.current = current
        self.deadline = None
        self.pending = None
        port = native.named_native_port(identity.endpoint)
        auth = base64.b64encode(
            ("opencode:" + lease.owner.ready.password).encode("ascii")
        )
        self.headers = (
            f" HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n".encode("ascii")
            + b"Authorization: Basic "
            + auth
            + b"\r\nAccept: application/json\r\nAccept-Encoding: identity"
            + b"\r\nConnection: keep-alive\r\n"
        )
        peer.open()  # Spend the one existing hardened handoff, never reopen.

    def _step(self):
        left = self.deadline - monotonic()
        if left <= 0 or self.peer.ended or not self.current(self.deadline):
            raise terminal.ResidentTerminalError()
        self.peer.advance(milliseconds=min(25, int(left * 1000)))

    def _recv(self, size):
        if not self.current(self.deadline):
            raise terminal.ResidentTerminalError()
        while self.pending is None:
            frame = self.peer.receive()
            if frame is not None:
                self.pending = memoryview(frame)
                break
            self._step()
        result = bytes(self.pending[:size])
        self.pending = self.pending[len(result) :]
        if not self.pending:
            self.pending = None
            self.peer.consumed()
        return result

    def idle(self, deadline, *, milliseconds=0):
        if not self.current(deadline):
            raise terminal.ResidentTerminalError()
        self.peer.advance(milliseconds=milliseconds)
        if (
            self.peer.ended
            or self.peer._input
            or self.peer._header is not None
            or self.peer.receive() is not None
            or not self.current(deadline)
        ):
            raise terminal.ResidentTerminalError()

    def get(self, route, limit):
        return self._request(b"GET " + route + self.headers + b"\r\n", limit)

    def create_first(self, route, directory, dispatch):
        body = json.dumps(
            {
                "args": [],
                "cwd": directory,
                "title": "Terminal",
                "env": {},
                "size": {"cols": 80, "rows": 24},
            },
            separators=(",", ":"),
        ).encode("ascii")
        request = (
            b"POST "
            + route
            + self.headers
            + b"Content-Type: application/json\r\nContent-Length: "
            + str(len(body)).encode("ascii")
            + b"\r\n\r\n"
            + body
        )
        return self._request(request, _TERMINALS_LIMIT, dispatch=dispatch)

    def _request(self, request, limit, *, dispatch=None):
        self.idle(self.deadline)
        if not self.current(self.deadline):
            raise terminal.ResidentTerminalError()
        if dispatch is not None:
            dispatch()
        if not self.peer.send(request):
            raise terminal.ResidentTerminalError()
        body = _read_reply(self._recv, closing=False, limit=limit, raw=True)
        if self.pending is not None:
            raise terminal.ResidentTerminalError()
        while self.peer._queued_data is not None or self.peer._rx_credit is not None:
            self._step()
        self.idle(self.deadline)
        value = native.named_native_json(body)
        if type(value) is not dict or value.keys() != {"data"}:
            raise terminal.ResidentTerminalError()
        return value["data"]


def _session_root(reader, profile, project):
    detail = reader.get(profile.detail, _SESSION_LIMIT)
    if (
        type(detail) is not dict
        or "subpath" in detail
        or sessions._session_row(detail, profile, project=project) != project
    ):
        raise terminal.ResidentTerminalError()


def _terminal_route(profile):
    return (
        b"/api/experimental/session/" + profile.session.encode("ascii") + b"/terminal"
    )


def _selected(reader, lease, profile, project, deadline, *, allow_empty=False):
    reader.deadline = deadline
    _session_root(reader, profile, project)
    route = _terminal_route(profile)
    table = reader.get(route, _TERMINALS_LIMIT)
    if type(table) is not list or len(table) > _MAX_TERMINALS:
        raise terminal.ResidentTerminalError()
    indexed = {}
    for row in table:
        if (
            type(row) is not dict
            or type(ident := row.get("id")) is not str
            or terminal._PTY.fullmatch(ident) is None
            or ident in indexed
        ):
            raise terminal.ResidentTerminalError()
        indexed[ident] = row
    current = reader.get(route + b"/read", _TERMINALS_LIMIT)
    if allow_empty and not table and current is None:
        return terminal._EmptyTerminal(
            lease.identity, profile.session, profile.directory, project
        )
    pty = current.get("ptyID") if type(current) is dict else None
    if type(pty) is not str:
        raise terminal.ResidentTerminalError()
    pid = terminal.session_terminal._resident_pty(
        indexed.get(pty), pty, profile.session, profile.directory
    )
    return terminal.NativeTerminal(
        lease.identity, profile.session, pty, profile.directory, pty_pid=pid
    )


class TerminalSelection:
    """One bounded terminal proposal tied to the original approved document.

    These are internal producer entrypoints, not registered routes. A future
    challenge reply must be sent only on the exact challenge worker, no
    credential or session authority in the reply. The original document's
    terminal proof is HMAC-SHA256(read subkey, domain || nonce || ASCII session);
    the terminal worker accepts no session from the WebSocket request.
    """

    def __init__(self, scope, transport, document_reads, grant):
        if __package__:
            from .web_manager_native_pair import OriginalPairTransport
        else:
            from web_manager_native_pair import OriginalPairTransport

        if (
            type(scope) is not access.ResidentTerminalScope
            or current_thread() is not scope.coordinator._foreground
            or type(transport) is not OriginalPairTransport
            or type(lease := transport._resident_lease) is not bindings._ResidentLease
            or lease.gateway is not transport
            or lease.owner is not scope.owner
            or transport._owner is not scope.owner
            or lease.identity is not transport._resident_ready
            or lease.identity is not scope.identity
            or transport._coordinator is not scope.coordinator
            or transport._listening is not scope._listening
            or transport._pair is not scope._listening.prelisten
            or type(profile := transport._selected) is not sessions.SelectedSession
            or profile.directory != scope.owner.custody._scope.workdir
            or not sessions.valid_session(profile.session)
            or type(project := transport._selected_project) is not str
            or sessions._PROJECT.fullmatch(project) is None
            or type(document_reads) is not reads._DocumentReads
            or transport._state is None
            or transport._state._reads is not document_reads
            or transport._state._selected_session is not profile
            or document_reads._coordinator is not scope.coordinator
            or document_reads._owner is not scope.owner
            or type(grant) is not reads.ReadGrant
            or type(grant.scope) is not reads.ReadScope
            or access.Capability.SESSIONS not in grant.capabilities
            or grant.scope.service is not scope.identity
            or grant.scope.manager_origin != scope.manager_origin
            or grant.scope.native_origin != scope.native_origin
        ):
            raise terminal.ResidentTerminalError()
        self._scope, self._transport, self._lease = scope, transport, lease
        self._state = transport._state
        self._profile, self._project = profile, project
        self._reads, self._grant = document_reads, grant
        with document_reads._lock:
            launch = document_reads._launch
            if type(launch) is not possession._ReadLaunch or not self._document_locked(
                launch
            ):
                raise terminal.ResidentTerminalError()
            self._launch = launch
        self._lock = Lock()
        self._pending = None
        self._spent = False

    def _document_locked(self, launch):
        state = self._reads
        return (
            state._live()
            and state._grant is self._grant
            and state._launch is launch
            and type(launch.document) is possession.DocumentPossession
            and type(launch.before_mount) is possession.BeforeMountAssociation
            and type(launch.document.response) is possession.ResponseWitness
            and type(launch.document.pairing) is possession._CheckedPairing
            and launch.before_mount.response is launch.document.response
            and launch.before_mount.pairing is launch.document.pairing
            and launch.document.response.listening is self._scope._listening
            and self._transport._paired_for(launch.document.response)
            is launch.document.pairing
            and possession._value(state._key)
        )

    def _document_current(self):
        with self._reads._lock:
            return self._reads._approval_reported and self._document_locked(
                self._launch
            )

    def _owner_current(self, deadline):
        scope, transport, lease = self._scope, self._transport, self._lease
        return (
            monotonic() < deadline
            and scope._pair_current()
            and transport._coordinator is scope.coordinator
            and transport._listening is scope._listening
            and transport._resident_ready is scope.identity
            and transport._state is self._state
            and self._state._selected_session is self._profile
            and transport._selected is self._profile
            and transport._selected_project == self._project
            and lease.current(deadline) is scope.identity
            and scope._pair_current()
            and monotonic() < deadline
        )

    def _worker_current(self, use):
        return self._scope.coordinator._worker_current(
            self._scope._listening.prelisten.manager, use
        )

    def _current(self, use, deadline):
        return (
            self._worker_current(use)
            and self._document_current()
            and self._owner_current(deadline)
            and self._worker_current(use)
            and monotonic() < deadline
        )

    def challenge(self, use, *, deadline):
        """Allocate one nonce on the original manager role; no terminal effect."""
        if (
            type(use) is not workers.AcceptedWorker
            or type(deadline) not in (int, float)
            or not math.isfinite(deadline)
            or not self._current(use, deadline)
        ):
            raise terminal.ResidentTerminalError()
        with self._lock:
            if self._spent or self._pending is not None or monotonic() >= deadline:
                raise terminal.ResidentTerminalError()
            nonce = secrets.token_bytes(32)
            self._pending = _Pending(
                nonce,
                min(self._grant.expires_at, monotonic() + _CHALLENGE_SECONDS),
            )
            return nonce

    @contextmanager
    def _exchange(self, use, upgrade, *, deadline, counted=None, allow_create=False):
        """Spend the proof and open one original worker's counted tunnel."""
        if (
            type(use) is not workers.AcceptedWorker
            or type(upgrade) is not wire.Upgrade
            or upgrade.origin != self._scope.manager_origin
            or type(deadline) not in (int, float)
            or not math.isfinite(deadline)
            or not self._current(use, deadline)
        ):
            raise terminal.ResidentTerminalError()
        with self._lock:
            pending = self._pending
            if pending is None or not hmac.compare_digest(
                upgrade.challenge, pending.nonce
            ):
                raise terminal.ResidentTerminalError()
            self._pending = None
            self._spent = True
        end = min(deadline, pending.expires_at, monotonic() + _PROBE_SECONDS)
        with self._reads._lock:
            if (
                not self._reads._approval_reported
                or not self._document_locked(self._launch)
                or monotonic() >= end
                or not hmac.compare_digest(
                    upgrade.proof,
                    hmac.digest(
                        self._reads._key,
                        _DOMAIN + pending.nonce + self._profile.session.encode("ascii"),
                        "sha256",
                    ),
                )
            ):
                raise terminal.ResidentTerminalError()

        registry = self._scope.coordinator._workers
        poller = select.poll()
        poller.register(use.stream, _BROWSER_EVENTS)
        reader_work = _CountedRead()
        activity = (
            registry.admit(use, wake=reader_work.wake)
            if counted is None
            else counted.admit(wake=reader_work.wake)
        )
        if activity is None:
            raise terminal.ResidentTerminalError()

        def current(limit):
            return (
                monotonic() < limit
                and not reader_work.ended.is_set()
                and self._worker_current(use)
                and self._document_current()
                # Until the actual 101, even one more request byte is a loss
                # of the clean handoff, as is half-close from the browser.
                and not poller.poll(0)
            )

        confirmed = False
        try:
            peer = reader_work.process.start(
                self._lease,
                deadline=end,
                current=lambda limit: current(limit) and self._owner_current(limit),
                running=lambda: current(end),
            )
            reader = _NativePeer(peer, self._lease, current, end)

            def selected(limit):
                limit = min(limit, monotonic() + _PROBE_SECONDS)
                if not current(limit) or not self._owner_current(limit):
                    raise terminal.ResidentTerminalError()
                result = _selected(
                    reader,
                    self._lease,
                    self._profile,
                    self._project,
                    limit,
                    allow_empty=allow_create and counted is not None,
                )
                if not self._owner_current(limit) or not current(limit):
                    raise terminal.ResidentTerminalError()
                return result

            def create(reviewed, limit):
                owner = self._scope.owner
                path, baseline = owner._producer._path, owner.stop_token
                limit = min(limit, monotonic() + _PROBE_SECONDS)
                profile, project = self._profile, self._project
                route = _terminal_route(profile)

                def check():
                    if (
                        not current(limit)
                        or not workspace_control.unchanged(path, baseline)
                        or not self._owner_current(limit)
                        or not workspace_control.unchanged(path, baseline)
                        or not current(limit)
                    ):
                        raise terminal.ResidentTerminalError()

                def dispatch():
                    check()
                    if counted.dispatched:
                        raise terminal.ResidentTerminalError()
                    # A lost or ambiguous response does not release the claim.
                    counted.dispatched = True

                try:
                    with workspace_control.admission(
                        path, timeout=max(0, limit - monotonic())
                    ):
                        # Do not hold admission during the TTY review. Stock
                        # create has no compare-and-create condition. The
                        # participating Send lanes share this admission gate.
                        for _ in range(2):
                            check()
                            reader.deadline = limit
                            if (
                                reader.get(b"/api/session/active", _SESSION_LIMIT) != {}
                                or reader.get(b"/api/experimental/job", _SESSION_LIMIT)
                                != []
                                or reader.get(
                                    profile.detail + b"/inbox", _SESSION_LIMIT
                                )
                                != []
                                or not terminal._same_selection(
                                    reviewed, selected(limit)
                                )
                            ):
                                raise terminal.ResidentTerminalError()
                        reader.deadline = limit
                        created = reader.create_first(
                            route, profile.directory, dispatch
                        )
                        pty = created.get("id") if type(created) is dict else None
                        if type(pty) is not str or terminal._PTY.fullmatch(pty) is None:
                            raise terminal.ResidentTerminalError()
                        validate = terminal.session_terminal._resident_pty
                        pid = validate(created, pty, profile.session, profile.directory)
                        info = reader.get(
                            _PTY_ROUTE + pty.encode("ascii"), _TERMINALS_LIMIT
                        )
                        table = reader.get(route, _TERMINALS_LIMIT)
                        latest = reader.get(route + b"/read", _TERMINALS_LIMIT)
                        _session_root(reader, profile, project)
                        terminal.session_terminal._verify_first_pty(
                            info,
                            table,
                            latest,
                            pty,
                            pid,
                            profile.session,
                            profile.directory,
                        )
                        check()
                    return terminal.NativeTerminal(
                        self._lease.identity,
                        profile.session,
                        pty,
                        profile.directory,
                        pid,
                    )
                except (OSError, ValueError, RecursionError):
                    raise terminal.ResidentTerminalError() from None

            first = SelectionObservation(
                self._launch.document, use, upgrade, selected(end)
            )
            yield first, selected, reader.idle, create
        finally:
            try:
                confirmed = reader_work.process.retire() is True
            finally:
                if counted is None:
                    confirmed = registry.complete(use, activity, confirmed=confirmed)
                else:
                    counted.uncertain = not confirmed
            if not confirmed:
                raise terminal.ResidentTerminalError()

    def observe(self, use, upgrade, *, deadline):
        """One read-only observation; the broker instead holds the counted read."""
        with self._exchange(use, upgrade, deadline=deadline) as (first, _, _, _):
            pass
        if not self._current(use, deadline):
            raise terminal.ResidentTerminalError()
        return first


@dataclass(slots=True, eq=False, repr=False)
class _ReviewRead:
    deadline: float
    result: terminal.NativeTerminal | terminal._EmptyTerminal | None = None


class _ReviewExchange:
    def __init__(self, observation, review_until, counted):
        self.original = observation
        self.review_until = review_until
        self.counted = counted
        self.changed = Condition()
        self.read = self.prepared = None
        self.minted = self.bound = None
        self.claimed = self.finished = self.closed = False

    def read_selection(self, deadline):
        with self.changed:
            if self.read is not None or self.finished or self.closed:
                raise terminal.ResidentTerminalError()
            request = self.read = _ReviewRead(
                min(deadline, self.review_until, monotonic() + _PROBE_SECONDS)
            )
            while not self.closed and request.result is None:
                left = request.deadline - monotonic()
                if left <= 0:
                    break
                self.changed.wait(left)
            self.read = None
            if self.closed or request.result is None or monotonic() >= request.deadline:
                raise terminal.ResidentTerminalError()
            return request.result

    def serve_reads(self, selected, idle):
        while True:
            idle(self.review_until)
            with self.changed:
                if self.finished:
                    return self.prepared
                request = self.read
            if request is None or request.result is not None:
                idle(self.review_until, milliseconds=25)
                continue
            result = selected(request.deadline)
            if not terminal._same_selection(self.original.terminal, result):
                raise terminal.ResidentTerminalError()
            with self.changed:
                request.result = self.original.terminal
                self.changed.notify_all()

    def close(self):
        with self.changed:
            self.closed = True
            self.changed.notify_all()

    def _wait(self, ready):
        while not self.closed and not ready():
            remaining = self.review_until - monotonic()
            if remaining <= 0:
                break
            self.changed.wait(remaining)
        return not self.closed and monotonic() < self.review_until and ready()

    def await_bind(self, minted):
        """Publish the exact mint after the metadata exec retired."""
        with self.changed:
            if self.closed or self.minted is not None:
                return False
            self.minted = minted
            self.changed.notify_all()
            return self._wait(lambda: self.bound is not None) and self.bound is True

    def await_mint(self):
        with self.changed:
            if self._wait(lambda: self.minted is not None):
                return self.minted
        return None

    def complete_bind(self, accepted):
        with self.changed:
            self.bound = accepted
            self.changed.notify_all()


class TerminalBroker:
    """One exact upgrade, one foreground review, one worker-local serve.

    An acceptor must give ``serve`` the parsed head from this exact worker,
    with no trailing bytes in its own buffers. ``service`` is a foreground
    wait-loop callback and returns no shutdown directive. Retain the broker's
    ``prepared`` receipt for the original owner's separate stop accounting.
    """

    def __init__(self, selection, *, bind_first=None):
        if (
            type(selection) is not TerminalSelection
            or current_thread() is not selection._scope.coordinator._foreground
            or (bind_first is not None and not callable(bind_first))
        ):
            raise terminal.ResidentTerminalError()
        self._selection = selection
        self._bind_first = bind_first
        self._lock = Lock()
        self._pending_review = self._prepared = None

    @property
    def prepared(self):
        return self._prepared

    def challenge(self, use, *, deadline, proof):
        selection = self._selection
        with selection._reads._lock:
            if (
                type(proof) is not bytes
                or len(proof) != 32
                or not selection._document_locked(selection._launch)
                or not hmac.compare_digest(
                    proof,
                    hmac.digest(selection._reads._key, _CHALLENGE_DOMAIN, "sha256"),
                )
            ):
                raise terminal.ResidentTerminalError()
        return selection.challenge(use, deadline=deadline)

    def serve(self, use, upgrade, *, deadline):
        """Wait on this original worker, then serve only the approved stream."""
        selection = self._selection
        counted = streams._CountedTerminal(selection._scope.coordinator._workers, use)
        exchange = None
        try:
            with selection._exchange(
                use,
                upgrade,
                deadline=deadline,
                counted=counted,
                allow_create=self._bind_first is not None,
            ) as (
                first,
                select_pty,
                idle,
                create,
            ):
                review_until = min(
                    selection._grant.expires_at, monotonic() + terminal._REVIEW_SECONDS
                )
                exchange = _ReviewExchange(first, review_until, counted)
                with self._lock:
                    self._pending_review = exchange
                try:
                    prepared = exchange.serve_reads(select_pty, idle)
                except BaseException:
                    # Wake the host prompt before retiring a failed read.
                    exchange.close()
                    raise
                if prepared is None:
                    return None
                creating = type(first.terminal) is terminal._EmptyTerminal
                if creating:
                    rechecked = prepared._create_first(create, deadline=review_until)
                else:
                    rechecked = select_pty(review_until)
                    if not terminal._same_terminal(first.terminal, rechecked):
                        raise terminal.ResidentTerminalError()
            if creating and (
                not _upgrade_idle(use.stream) or not exchange.await_bind(rechecked)
            ):
                raise terminal.ResidentTerminalError()
            if monotonic() >= review_until or not _upgrade_idle(use.stream):
                raise terminal.ResidentTerminalError()
            return prepared.serve(rechecked=rechecked)
        finally:
            # If no attach attained its independently reaped local exec,
            # any dispatched creation remains an unconfirmed native effect.
            try:
                counted.finish()
            finally:
                if exchange is not None:
                    exchange.close()
                    with self._lock:
                        self._pending_review = None

    def service(self, tty):
        """Review one proposal on the original controlling foreground."""
        if __package__:
            from .web_manager_foreground import _Terminal
        else:
            from web_manager_foreground import _Terminal

        selection = self._selection
        scope = selection._scope
        if (
            type(tty) is not _Terminal
            or current_thread() is not scope.coordinator._foreground
        ):
            raise terminal.ResidentTerminalError()
        with self._lock:
            exchange = self._pending_review
        if exchange is None:
            return
        with exchange.changed:
            if exchange.closed or exchange.claimed:
                return
            exchange.claimed = True

        first = exchange.original
        creating = type(first.terminal) is terminal._EmptyTerminal

        def observe(document, use, upgrade, *, deadline):
            on_foreground = current_thread() is scope.coordinator._foreground
            with exchange.changed:
                if exchange.closed or (
                    not exchange.finished and monotonic() >= exchange.review_until
                ):
                    return None
            if (
                document is first.document
                and use is first.worker
                and upgrade is first.upgrade
                and not use.cancelled
                and selection._document_current()
                and (
                    scope.coordinator._workers.retains(use.stream)
                    if on_foreground
                    else selection._worker_current(use)
                )
                and monotonic() < deadline
            ):
                return document
            return None

        def current(owner, *, deadline):
            if owner is scope.owner and selection._owner_current(deadline):
                return scope.identity
            return None

        def selected(owner, session, *, deadline):
            if (
                owner is scope.owner
                and session == first.terminal.session_id
                and current_thread() is scope.coordinator._foreground
            ):
                return exchange.read_selection(deadline)
            return None

        def confirm(review, *, deadline, cancelled):
            deadline = min(deadline, exchange.review_until)
            if review.terminal is not first.terminal or cancelled():
                return None
            if creating:
                action = (
                    "Create this root session's first native persistent terminal and "
                    "allow this original Studio document to control it once.\n"
                )
                phrase = "CREATE AND CONNECT TERMINAL"
            else:
                action = (
                    f"Existing terminal: {first.terminal.pty_id}\n"
                    "Allow this original Studio document to control this terminal once.\n"
                )
                phrase = "CONNECT TERMINAL"
            tty.discard_typeahead()
            tty.write(
                f"\nStudio terminal review for workspace {scope.workspace_id}\n"
                f"Project: {review.project!a}\n"
                f"Root session: {first.terminal.session_id}\n"
                + action
                + f"Type {phrase} and press Enter to approve: ",
                deadline=deadline,
            )
            answer = tty.line(deadline=deadline, cancelled=cancelled)
            tty.check()
            if (
                answer
                in (f"{phrase}\n".encode("ascii"), f"{phrase}\r\n".encode("ascii"))
                and not cancelled()
            ):
                return review
            return None

        prepared = None
        try:
            tty.check()
            # Server-side identity for this one possession-checked exchange.
            browser = GuestGrant(selection._grant.expires_at)
            prepared = terminal._review_terminal(
                scope,
                terminal.ResidentTerminalWitness(scope.owner, current, selected),
                first.document,
                first.worker,
                first.upgrade,
                browser,
                first.terminal.session_id,
                observe_exchange=observe,
                confirm_local=confirm,
                single_lifetime=True,
                first=first.terminal if creating else None,
                counted=exchange.counted,
            )
            self._prepared = prepared
        except (OSError, ValueError, EOFError):
            pass
        finally:
            with exchange.changed:
                exchange.prepared = prepared
                exchange.finished = True
                exchange.changed.notify_all()

        if creating and prepared is not None:
            accepted = False
            try:
                minted = exchange.await_mint()
                deadline = exchange.review_until

                def bound_scope():
                    return (
                        observe(
                            first.document,
                            first.worker,
                            first.upgrade,
                            deadline=deadline,
                        )
                        is first.document
                        and selection._owner_current(deadline)
                        and _upgrade_idle(first.worker.stream)
                    )

                if (
                    type(minted) is terminal.NativeTerminal
                    and minted is prepared._created
                    and bound_scope()
                ):
                    tty.check()
                    accepted = (
                        self._bind_first(minted, deadline=deadline) is minted
                        and bound_scope()
                    )
            except (OSError, ValueError, EOFError):
                pass
            finally:
                exchange.complete_bind(accepted)

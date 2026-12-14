"""Unserved paired acceptor lifetime; no HTTP, native relay or owner producer."""

from contextvars import Context
from dataclasses import dataclass, field
import errno
import socket
import ssl
from threading import Event, Thread, current_thread, local
from time import monotonic

if __package__:
    from . import web_guest_worker_drain as workers, web_manager_reservations as ports
else:
    import web_guest_worker_drain as workers
    import web_manager_reservations as ports


_ACCEPT_SLICE = 0.1
_OBSERVE_INTERVAL = 1.0
_OBSERVE_SECONDS = 15.0
_Review = workers.DrainReview


class AcceptorError(ValueError):
    def __init__(self):
        super().__init__("The original browser acceptor pair could not be verified.")


@dataclass(frozen=True, slots=True)
class DrainReceipt:
    native_acceptor: _Review
    manager_acceptor: _Review
    sockets: ports.CloseReview | None
    workers: _Review

    @property
    def verdict(self):
        reviews = (self.native_acceptor, self.manager_acceptor, self.workers)
        if (
            self.sockets is None
            or not self.sockets.confirmed
            or _Review.UNCONFIRMED in reviews
        ):
            return _Review.UNCONFIRMED
        return _Review.WAITING if _Review.WAITING in reviews else _Review.VERIFIED


@dataclass(slots=True, repr=False)
class _Accepted:
    stream: socket.socket
    peer: tuple
    stamp: tuple | None = None


@dataclass(slots=True, repr=False)
class _Acceptor:
    site: ports._ReservedSite
    handle: object
    thread: Thread | None = None
    started: bool = False
    finished: Event = field(default_factory=Event)
    failed: Event = field(default_factory=Event)
    pending: _Accepted | None = None


class PairedAcceptors:
    """Keep this exact coordinator until all its lifetime checks are confirmed.

    ``observe(listening, *, deadline)`` runs on the foreground, acceptors and
    workers. It must be trusted, bounded, safe across threads and freshly
    return the original activation scope (not an equivalent snapshot). This
    coordinator cannot turn a foreground-only lease check into such a probe.
    No real owner observer or serving entrypoint is wired.

    Each explicit handler gets ``(site, AcceptedWorker)`` only after registry
    admission. The stream is borrowed, not transferable; a handler must use
    bounded, cancellation-aware I/O and must not spawn untracked work, close,
    duplicate or retain the stream. None, refusal and return end that role's
    exchange, never dispatch to the other role.
    """

    def __init__(
        self, allocation, listening, *, observe, native, manager, capacity=64, tls=None
    ):
        if (
            type(allocation) is not ports.DualReservations
            or type(listening) is not ports._ListeningPair
            or not callable(observe)
            or any(
                handler is not None and not callable(handler)
                for handler in (native, manager)
            )
        ):
            raise AcceptorError()
        if tls is not None:
            if (
                type(tls) is not dict
                or set(tls.keys()) != {ports.Role.NATIVE, ports.Role.MANAGER}
                or tls[ports.Role.NATIVE] is tls[ports.Role.MANAGER]
                or not all(isinstance(ctx, ssl.SSLContext) for ctx in tls.values())
                or listening.prelisten.native.scheme != "https"
                or listening.prelisten.manager.scheme != "https"
            ):
                raise AcceptorError()
        elif (
            listening.prelisten.native.scheme != "http"
            or listening.prelisten.manager.scheme != "http"
        ):
            raise AcceptorError()
        self._allocation, self._listening = allocation, listening
        self._observe = observe
        self._tls = dict(tls) if tls is not None else None
        self._foreground = current_thread()
        self._native = _Acceptor(listening.prelisten.native, native)
        self._manager = _Acceptor(listening.prelisten.manager, manager)
        self._workers = workers.AcceptedWorkers(capacity=capacity)
        self._claim = object()
        self._fenced = Event()
        self._start_done = Event()
        self._active = local()
        self._attempted = self._started = False

    def _owns(self):
        return self._allocation._owns_acceptors(self._listening, self._claim)

    def _live(self):
        return (
            not self._fenced.is_set()
            and not self._workers.failed
            and self._allocation.listening_current(self._listening) is self._listening
            and not self._fenced.is_set()
        )

    def _scope_current(self, *, deadline=None):
        bound = monotonic() + _OBSERVE_SECONDS
        deadline = bound if deadline is None else min(bound, deadline)
        return (
            self._live()
            and monotonic() < deadline
            and self._observe(self._listening, deadline=deadline)
            is self._listening._scope
            and monotonic() < deadline
            and self._live()
            and monotonic() < deadline
        )

    def _site_current(self, row):
        pair = self._listening.prelisten
        if row is self._native:
            return row.site is pair.native and row.site.role is ports.Role.NATIVE
        return (
            row is self._manager
            and row.site is pair.manager
            and row.site.role is ports.Role.MANAGER
        )

    def _worker_current(self, site, use):
        """Check the exact current-thread role registration, not a stream alone."""
        active = getattr(self._active, "registration", None)
        if active is None:
            return False
        row, pending, registered = active
        try:
            return (
                use is registered
                and site is row.site
                and self._site_current(row)
                and self._workers.current(use)
                and self._peer_current(site, pending)
                and self._live()
            )
        except (OSError, ValueError):
            return False

    def start(self):
        """One foreground start; failure never retries or hands off a listener."""
        if current_thread() is not self._foreground or self._attempted:
            return False
        self._attempted = True
        try:
            if (
                not self._allocation._claim_acceptors(self._listening, self._claim)
                or not self._scope_current()
            ):
                return False
            for row in (self._native, self._manager):
                row.thread = Thread(
                    target=Context().run,
                    args=(self._serve, row),
                    daemon=True,
                    name=f"oc-box-browser-{row.site.role.value}-acceptor",
                )
                row.thread.start()
                row.started = True
            self._started = not self._fenced.is_set()
            return self._started
        except BaseException as error:
            self._started = False
            if not isinstance(error, Exception):
                raise
            return False
        finally:
            try:
                if not self._started:
                    self.fence()
            finally:
                self._start_done.set()

    def fence(self):
        """Revoke both roles and wake workers; no join or drain verdict."""
        self._fenced.set()
        try:
            if self._owns():
                self._allocation.fence()
        finally:
            self._workers.fence()

    def _serve(self, row):
        clean = False
        try:
            self._start_done.wait()
            if not self._started:
                clean = True
                return
            checked_until = 0.0
            while not self._fenced.is_set():
                if not self._site_current(row):
                    return
                if monotonic() >= checked_until:
                    if not self._scope_current():
                        clean = True
                        return
                    checked_until = monotonic() + _OBSERVE_INTERVAL
                try:
                    stream, peer = self._allocation._accept_for(
                        self._listening, self._claim, row.site
                    )
                except BlockingIOError:
                    self._fenced.wait(_ACCEPT_SLICE)
                    continue
                except ports.ActivationError:
                    clean = self._fenced.is_set()
                    return
                # The acceptor charges its sole pending stream until definite
                # rejection or transfer. Neither step reads application bytes.
                pending = row.pending = _Accepted(stream, peer)
                self._dispatch(row, pending)
            clean = True
        except Exception:
            pass
        finally:
            if not clean or row.pending is not None:
                row.failed.set()
            try:
                self.fence()
            finally:
                row.finished.set()

    @staticmethod
    def _peer_current(site, pending):
        stream = pending.stream
        return (
            workers._same(stream, pending.stamp)
            and stream.getsockname() == site.address
            and stream.getpeername() == pending.peer
            and type(pending.peer) is tuple
            and len(pending.peer) == 2
            and pending.peer[0] == "127.0.0.1"
            and 1 <= pending.peer[1] <= 65535
            and not stream.get_inheritable()
        )

    def _dispatch(self, row, pending):
        stream = pending.stream
        try:
            pending.stamp = workers._stamp(stream)
            try:
                peer_ok = self._peer_current(row.site, pending)
            except OSError as error:
                if error.errno == errno.ENOTCONN:
                    return
                raise
            if not self._site_current(row) or not peer_ok:
                raise AcceptorError()
            if row.handle is None:
                return
            if not self._scope_current():
                self.fence()
                return
            try:
                peer_ok = self._peer_current(row.site, pending)
            except OSError as error:
                if error.errno == errno.ENOTCONN:
                    return
                raise
            if not self._site_current(row) or not peer_ok:
                raise AcceptorError()
            if self._tls is not None:
                try:
                    # Wrap before worker registration with no handshake I/O on
                    # the acceptor thread; detachment transfers exact FD ownership.
                    stream = self._tls[row.site.role].wrap_socket(
                        stream,
                        server_side=True,
                        do_handshake_on_connect=False,
                        suppress_ragged_eofs=False,
                    )
                    pending.stream = stream
                except OSError as error:
                    if error.errno in (errno.ENOTCONN, errno.ECONNRESET, errno.EPIPE):
                        # CPython SSLSocket._create() calls sock.detach() before
                        # checking peer state and closes the OS FD on error.
                        if stream.fileno() < 0:
                            row.pending = None
                        return
                    raise
                if not workers._same(stream, pending.stamp):
                    raise AcceptorError()
            try:
                tracked = self._workers.dispatch(
                    stream, lambda use: Context().run(self._run, row, pending, use)
                )
            except BaseException:
                if self._workers.retains(stream):
                    row.pending = None  # Registry owns even an ambiguous start.
                raise
            if tracked:
                row.pending = None
        finally:
            if row.pending is pending:
                if not workers._same(stream, pending.stamp, disown=True):
                    raise AcceptorError()
                stream.close()
                if stream.fileno() >= 0:
                    raise AcceptorError()
                row.pending = None

    def _run(self, row, pending, use):
        try:
            if not self._scope_current():
                self.fence()
                return
            if not self._workers.current(use):
                return
            try:
                peer_ok = self._peer_current(row.site, pending)
            except OSError as error:
                if error.errno == errno.ENOTCONN:
                    return
                raise
            if (
                not self._site_current(row)
                or use.stream is not pending.stream
                or not peer_ok
            ):
                raise AcceptorError()
        except BaseException:
            row.failed.set()
            self.fence()
            raise
        if not self._fenced.is_set():
            if self._tls is not None:
                if type(use.stream) is not ssl.SSLSocket:
                    row.failed.set()
                    self.fence()
                    raise AcceptorError()
                try:
                    use.stream.settimeout(5.0)
                    use.stream.do_handshake()
                    if use.stream.selected_alpn_protocol() not in (None, "http/1.1"):
                        return
                except (ssl.SSLError, OSError):
                    # A browser aborting a handshake on a self-signed cert
                    # warning is per-connection, never an owner/server failure.
                    return
                if self._fenced.is_set() or not self._workers.current(use):
                    return
            self._active.registration = (row, pending, use)
            try:
                row.handle(row.site, use)
            finally:
                del self._active.registration

    @staticmethod
    def _join(row, deadline):
        if row.thread is None:
            return _Review.VERIFIED
        if row.thread.ident is not None:
            try:
                row.thread.join(max(0.0, deadline - monotonic()))
            except RuntimeError:
                return _Review.UNCONFIRMED
        if not row.started or row.failed.is_set():
            return _Review.UNCONFIRMED
        if row.thread.is_alive():
            return _Review.WAITING
        if row.finished.is_set() and row.pending is None:
            return _Review.VERIFIED
        return _Review.UNCONFIRMED

    def drain_review(self, *, timeout=5.0):
        """One budget, with separate acceptor, listener and worker evidence."""
        if (
            current_thread() is not self._foreground
            or not self._owns()
            or not self._start_done.is_set()
            or type(timeout) not in (int, float)
            or not 0 <= timeout <= 30
        ):
            return DrainReceipt(
                _Review.UNCONFIRMED, _Review.UNCONFIRMED, None, _Review.UNCONFIRMED
            )
        deadline = monotonic() + timeout
        self.fence()
        sockets = self._allocation.close()
        native = self._join(self._native, deadline)
        manager = self._join(self._manager, deadline)
        tracked = self._workers.close_review(timeout=max(0.0, deadline - monotonic()))
        return DrainReceipt(native, manager, sockets, tracked)

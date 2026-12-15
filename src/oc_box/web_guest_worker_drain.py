"""Unserved accounting for accepted browser workers and their exact helpers."""

from dataclasses import dataclass, field
from enum import Enum
import errno
import os
import socket
import ssl
import stat
from threading import Event, Lock, Thread, current_thread
from time import monotonic


class WorkerDrainError(ValueError):
    def __init__(self):
        super().__init__("The browser worker lifetime could not be verified.")


class DrainReview(Enum):
    VERIFIED = "verified"
    WAITING = "waiting"
    UNCONFIRMED = "unconfirmed"


def _stamp(stream):
    fd = stream.fileno()
    info = os.fstat(fd)
    if not stat.S_ISSOCK(info.st_mode):
        raise WorkerDrainError()
    return fd, info.st_dev, info.st_ino


def _same(stream, stamp, *, disown=False):
    """Optionally disown a confirmed mismatch for an already-owned wrapper."""
    fd = stream.fileno()
    try:
        info = os.fstat(fd)
    except OSError as error:
        if not disown or fd < 0 or error.errno != errno.EBADF:
            return False
        # An OS-closed descriptor can be reused before the wrapper is freed.
    else:
        if stat.S_ISSOCK(info.st_mode) and (fd, info.st_dev, info.st_ino) == stamp:
            return stream.fileno() == fd
    if disown and stream.fileno() == fd:
        # Once registered, this wrapper must not keep finalizer ownership of
        # a known foreign or OS-closed fd. Detach without closing that number.
        stream.detach()
    return False


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class AcceptedWorker:
    """Exact borrowed stream; only its registry may close it."""

    stream: socket.socket
    _cancelled: Event = field(default_factory=Event, init=False)

    @property
    def cancelled(self):
        return self._cancelled.is_set()


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class WorkerActivity:
    """One registered relay or helper, not evidence that it started or ended."""


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _TerminalActivity(WorkerActivity):
    call: object


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _NativeTerminalExit:
    """Verified native exit zero on this exact, locally reaped minted attempt."""

    attempt: object


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _PendingTerminal:
    """Local worker closure can expose this record, never resolve it."""

    call: object
    attempt: object
    native_exit: _NativeTerminalExit | None = None


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _Notification:
    wake: object


@dataclass(slots=True, repr=False)
class _Activity:
    notice: _Notification
    uncertain: bool = False


@dataclass(slots=True, repr=False)
class _Worker:
    stamp: tuple
    thread: Thread
    start_done: Event = field(default_factory=Event)
    activities: dict[WorkerActivity, _Activity] = field(default_factory=dict)
    retirement: object = None
    ended: bool = False
    closed: bool = False


class AcceptedWorkers:
    """One private worker lifetime; no listener, HTTP, native I/O or child owner.

    Registration transfers the socket, even if thread startup raises. A
    False return does not. Fence the listener and join the actual acceptor
    separately; this registry has no view of either.
    The adapter must pass the original, uniquely owned socket from its
    verified listener. This is not listener/owner or peer-origin proof.
    """

    def __init__(self, *, capacity=64, activities_per_worker=8):
        if (
            type(capacity) is not int
            or not 1 <= capacity <= 128
            or type(activities_per_worker) is not int
            or not 1 <= activities_per_worker <= 32
        ):
            raise WorkerDrainError()
        self._capacity = capacity
        self._activity_limit = activities_per_worker
        self._lock = Lock()
        self._workers: dict[AcceptedWorker, _Worker] = {}
        self._notifications: set[_Notification] = set()
        self._closed = False
        self._failed = False
        self._terminal_activity = None
        self._pending_terminal = None

    def dispatch(self, stream, run):
        """Register the original connected stream and worker, then start once.

        The callback runs as ``run(AcceptedWorker)``. Do not close, detach,
        duplicate, transfer, or retain the borrowed stream beyond the worker.
        """
        if type(stream) not in (socket.socket, ssl.SSLSocket) or not callable(run):
            return False
        try:
            stamp = _stamp(stream)
            if (
                stream.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE)
                != socket.SOCK_STREAM
                or stream.get_inheritable()
                or not _same(stream, stamp)
            ):
                return False
            stream.getpeername()
        except (OSError, ValueError):
            return False
        use = AcceptedWorker(stream)
        thread = Thread(
            target=self._run, args=(use, run), name="oc-box-browser-worker", daemon=True
        )
        with self._lock:
            self._reap()
            if (
                self._closed
                or len(self._workers) >= self._capacity
                or not _same(stream, stamp)
                # A duplicated descriptor is not a different worker socket.
                or any(row.stamp[1:] == stamp[1:] for row in self._workers.values())
            ):
                return False
            row = self._workers[use] = _Worker(stamp, thread)
        pending = []
        try:
            thread.start()
        except BaseException as error:
            # Thread.start may have crossed the OS boundary. Never dispatch
            # it or let a later exit launder ambiguous start.
            with self._lock:
                self._failed = True
                self._fence(pending)
            if not isinstance(error, Exception):
                raise
            raise WorkerDrainError() from None
        finally:
            row.start_done.set()
            self._notify(pending)
        return True

    def _run(self, use, run):
        failed = False
        try:
            # No dispatch until the registering thread gets a definite start
            # result. Close can fence while start itself is still in flight.
            with self._lock:
                row = self._workers[use]
            row.start_done.wait()
            if self.current(use):
                run(use)
        except Exception:
            pass  # A request failure is not itself a cleanup failure.
        except BaseException:
            failed = True
        finally:
            pending = []
            try:
                with self._lock:
                    row = self._workers[use]
                    try:
                        if _same(use.stream, row.stamp, disown=True):
                            use.stream.close()
                            row.closed = use.stream.fileno() < 0
                    except (OSError, ValueError):
                        pass
                    row.ended = True
                    closed = not failed and row.closed and not row.activities
                    retirement = row.retirement
                    if not closed:
                        self._failed = True
                        self._fence(pending)
                if retirement is not None:
                    confirmed = False
                    try:
                        confirmed = retirement(closed) is True
                    except Exception:
                        pass
                    finally:
                        with self._lock:
                            if confirmed:
                                row.retirement = None
                            else:
                                self._failed = True
                                self._fence(pending)
            finally:
                self._notify(pending)

    def _live(self, use):
        if self._closed or type(use) is not AcceptedWorker or use.cancelled:
            return None
        row = self._workers.get(use)
        if row is not None and not row.ended and row.thread is current_thread():
            return row
        return None

    def retains(self, stream):
        """Check exact registry ownership after an exceptional dispatch."""
        with self._lock:
            return any(use.stream is stream for use in self._workers)

    @property
    def failed(self):
        with self._lock:
            return self._failed

    def current(self, use):
        """Validate the worker's exact stream and fence before dispatch or I/O."""
        pending = []
        try:
            with self._lock:
                row = self._live(use)
                if row is not None:
                    if _same(use.stream, row.stamp, disown=True):
                        return True
                    self._failed = True
                    self._fence(pending)
                return False
        finally:
            self._notify(pending)

    def on_retirement(self, use, finish):
        """Register one trusted finish hook before this exchange can admit work.

        The same worker invokes ``finish(confirmed)`` once, only after it can
        no longer dispatch and after checking exact closure and activity
        retirement. The hook cannot reopen work; return exact True only once
        the borrowed admission is also accounted for. Drain joins the hook.
        """
        if not callable(finish):
            return False
        pending = []
        try:
            with self._lock:
                row = self._live(use)
                if row is None or row.retirement is not None:
                    return False
                if not _same(use.stream, row.stamp, disown=True):
                    self._failed = True
                    self._fence(pending)
                    return False
                row.retirement = finish
                return True
        finally:
            self._notify(pending)

    def admit(self, use, *, wake):
        """Reserve one exact activity before it may launch or do native work.

        ``wake`` is a nonblocking, idempotent, non-retaining trusted callback.
        It must honor cancellation before and during startup, even if called
        after the work has retired. Check the fence again before launch.
        """
        return self._admit(use, WorkerActivity(), wake=wake)

    def _admit_terminal(self, use, *, call, wake):
        """One private reservation on the dedicated single-lifetime stream."""
        if call is None:
            raise WorkerDrainError()
        return self._admit(use, _TerminalActivity(call), wake=wake)

    def _admit(self, use, activity, *, wake):
        if not callable(wake):
            raise WorkerDrainError()
        pending = []
        try:
            with self._lock:
                row = self._live(use)
                if row is None:
                    return None
                if not _same(use.stream, row.stamp, disown=True):
                    self._failed = True
                    self._fence(pending)
                    return None
                if len(row.activities) >= self._activity_limit:
                    return None
                if type(activity) is _TerminalActivity:
                    if (
                        self._terminal_activity is not None
                        or row.activities
                        or row.retirement is not None
                    ):
                        return None
                    self._terminal_activity = activity
                row.activities[activity] = _Activity(_Notification(wake))
                return activity
        finally:
            self._notify(pending)

    def complete(self, use, activity, *, confirmed):
        """Accept only explicit exact-activity retirement from its worker.

        True is independent evidence supplied by the trusted transport: no
        launch occurred, or the exact native work ended and retired cleanly.
        False/unknown is sticky. A local forced reap is not positive proof.
        Call only after the entire activity ended, not from its wake callback.
        """
        if type(use) is not AcceptedWorker or type(activity) is not WorkerActivity:
            return False
        return self._complete(use, activity, confirmed=confirmed)

    def _finish_terminal(self, use, activity, *, attempted, attempt, native_exit=None):
        """Retain a locally reaped terminal as a whole-owner stop obligation.

        ``attempt`` is the resident's exact native attempt correlation and is
        supplied only after the terminal's local I/O and direct exec ended.
        A native exit receipt must be bound to that very attempt.
        No attach attempt can return a successful activity completion here.
        """
        if (
            type(use) is not AcceptedWorker
            or type(activity) is not _TerminalActivity
            or activity is not self._terminal_activity
        ):
            return False
        if native_exit is not None and (
            type(native_exit) is not _NativeTerminalExit
            or attempt is None
            or native_exit.attempt is not attempt
        ):
            return self._complete(use, activity, confirmed=False)
        if attempt is None:
            return self._complete(use, activity, confirmed=attempted is False)
        pending = []
        try:
            with self._lock:
                row = self._workers.get(use)
                if (
                    attempted is True
                    and not self._failed
                    and self._pending_terminal is None
                    and row is not None
                    and not row.ended
                    and row.thread is current_thread()
                    and len(row.activities) == 1
                    and activity in row.activities
                    and not row.activities[activity].uncertain
                    and row.retirement is None
                    and _same(use.stream, row.stamp, disown=True)
                ):
                    self._pending_terminal = _PendingTerminal(
                        activity.call, attempt, native_exit
                    )
                    del row.activities[activity]
                    self._cancel(use, row, pending)
                    if self._failed:
                        self._fence(pending)
                    return False
        finally:
            self._notify(pending)
        return self._complete(use, activity, confirmed=False)

    def _complete(self, use, activity, *, confirmed):
        pending = []
        try:
            with self._lock:
                row = self._workers.get(use)
                if (
                    row is None
                    or row.ended
                    or row.thread is not current_thread()
                    or activity not in row.activities
                ):
                    return False
                entry = row.activities[activity]
                same = _same(use.stream, row.stamp, disown=True)
                if same and entry.uncertain:
                    return False
                if same and confirmed is True:
                    del row.activities[activity]
                    return True
                entry.uncertain = True
                self._failed = True
                self._fence(pending)
                return False
        finally:
            self._notify(pending)

    def _cancel(self, use, row, pending):
        # Caller holds the lock. The worker remains responsible for close.
        same = row.closed or _same(use.stream, row.stamp, disown=True)
        if not same:
            self._failed = True
        if use.cancelled:
            return
        use._cancelled.set()
        if same and not row.closed:
            try:
                socket.socket.shutdown(use.stream, socket.SHUT_RDWR)
            except OSError as error:
                if error.errno != errno.ENOTCONN:
                    self._failed = True
                _same(use.stream, row.stamp, disown=True)
        for entry in row.activities.values():
            notice = entry.notice
            self._notifications.add(notice)
            pending.append(notice)

    def interrupt(self, use):
        """Wake only this exact exchange; not a retirement receipt."""
        if type(use) is not AcceptedWorker:
            return
        pending = []
        try:
            with self._lock:
                row = self._workers.get(use)
                if row is not None and not row.ended:
                    self._cancel(use, row, pending)
                    if self._failed:
                        self._fence(pending)
        finally:
            self._notify(pending)

    def _fence(self, pending):
        self._closed = True
        for use, row in self._workers.items():
            self._cancel(use, row, pending)

    def _notify(self, pending):
        # The trusted hooks may only latch or wake exact registered work.
        # Never call arbitrary cleanup, joins or transport waits here.
        interruption = None
        while pending:
            notice = pending.pop()
            failed = True
            try:
                notice.wake()
                failed = False
            except BaseException as error:
                if not isinstance(error, Exception) and interruption is None:
                    interruption = error
            finally:
                with self._lock:
                    self._notifications.remove(notice)
                    self._failed |= failed
        if interruption is not None:
            raise interruption

    def fence(self):
        """Stop admission and deliver wake signals, not a shutdown verdict."""
        pending = []
        try:
            with self._lock:
                self._fence(pending)
        finally:
            self._notify(pending)

    def _reap(self):
        # Only discard exact records after the target returned and the real
        # thread terminated; len(children)==0 is never a substitute for this.
        if self._failed:
            return
        for use, row in tuple(self._workers.items()):
            if (
                row.ended
                and row.closed
                and not row.activities
                and not row.thread.is_alive()
            ):
                row.thread.join(0)
                del self._workers[use]

    def close(self, *, timeout=5.0):
        """Fence and bounded-join; a timeout can recheck only this same drain."""
        return self.close_review(timeout=timeout) is DrainReview.VERIFIED

    def drained(self):
        """Observe an already verified empty, permanently fenced registry."""
        with self._lock:
            return self._locally_drained() and self._pending_terminal is None

    def _locally_drained(self):
        # Caller holds the lock. Only the dedicated terminal can leave any
        # native obligation outside _workers; all other activities must end.
        return (
            self._closed
            and not self._failed
            and not self._workers
            and not self._notifications
        )

    def _terminal_after_local_drain(self, *, call, attempt, native_exit=None):
        """Observe the exact terminal only after permanent fence and joins."""
        with self._lock:
            pending = self._pending_terminal
            if (
                pending is not None
                and pending.call is call
                and pending.attempt is attempt
                and pending.native_exit is native_exit
                and self._locally_drained()
            ):
                return pending
        return None

    def close_review(self, *, timeout=5.0):
        """Distinguish a known in-flight join from lost lifetime evidence."""
        if type(timeout) not in (int, float) or not 0 <= timeout <= 30:
            raise WorkerDrainError()
        deadline = monotonic() + timeout
        self.fence()
        with self._lock:
            workers = tuple(self._workers.values())
        for row in workers:
            worker = row.thread
            if worker is current_thread():
                return DrainReview.UNCONFIRMED
            if not row.start_done.wait(max(0.0, deadline - monotonic())):
                with self._lock:
                    return (
                        DrainReview.UNCONFIRMED if self._failed else DrainReview.WAITING
                    )
            if worker.ident is not None:
                try:
                    worker.join(max(0.0, deadline - monotonic()))
                except RuntimeError:  # A start exception can leave a partial thread.
                    with self._lock:
                        self._failed = True
                    return DrainReview.UNCONFIRMED
        with self._lock:
            self._reap()
            if self._failed:
                return DrainReview.UNCONFIRMED
            if self._notifications or any(
                row.thread.is_alive() for row in self._workers.values()
            ):
                return DrainReview.WAITING
            if self._workers or self._pending_terminal is not None:
                return DrainReview.UNCONFIRMED
            return DrainReview.VERIFIED

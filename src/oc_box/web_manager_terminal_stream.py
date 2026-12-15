"""Unserved binary stream for one already admitted Studio terminal."""

from dataclasses import dataclass, field
from enum import IntEnum
import math
import select
import socket
import ssl
import struct
from threading import Event, Lock, local
from time import monotonic

if __package__:
    from . import tui_backend, web_guest_worker_drain as workers
    from . import web_manager_access as manager, web_manager_terminal as terminal
    from . import web_manager_terminal_browser as browser_wire
    from . import web_manager_terminal_commands as commands
    from . import web_manager_terminal_frames as frames
    from .web_manager_terminal_view import MAX_VIEWPORT_JSON_BYTES, valid_viewport_size
else:
    import tui_backend
    import web_guest_worker_drain as workers
    import web_manager_access as manager
    import web_manager_terminal as terminal
    import web_manager_terminal_browser as browser_wire
    import web_manager_terminal_commands as commands
    import web_manager_terminal_frames as frames
    from web_manager_terminal_view import MAX_VIEWPORT_JSON_BYTES, valid_viewport_size


_HEADER = struct.Struct("!4sBI")  # version, kind, body length
_VERSION = b"OMS\x01"
_COUNTERS = struct.Struct("!QQ")
_SIZE_ACK = struct.Struct("!QQHH")
_RETIRE = struct.Struct("!QB")  # command (0 for spontaneous retirement), local cleanup
_REASONS = frozenset(tui_backend.TERMINAL_REFUSALS) | {
    "detached",
    "expired",
    "authorization-lost",
    "client-exited",
    "client-unavailable",
    "client-launch",
    "client-contract",
}
_RECORD_SECONDS = 0.5
_CHECK_SECONDS = 0.05
_POLL_SECONDS = 0.025
_GONE = select.POLLERR | select.POLLHUP | select.POLLNVAL | select.POLLRDHUP
_ACTIVE = local()


class Record(IntEnum):
    LOCAL_CLIENT = 1
    VIEWPORT = 2
    INPUT_ACK = 3
    RESIZE_ACK = 4
    RETIRED = 5


class TerminalStreamError(ValueError):
    def __init__(self):
        super().__init__("Terminal stream refused.")


class _CountedTerminal:
    """Keep the original broker worker counted from selection through attach."""

    def __init__(self, workers, use):
        self.workers, self.use = workers, use
        self.claim = Lock()
        self.activity = None
        self.dispatched = self.uncertain = False

    def admit(self, *, wake):
        self.activity = self.workers._admit_terminal(
            self.use, call=self.claim, wake=wake
        )
        return self.activity

    def finish(self, *, attempted=False, attempt=None, native_exit=None):
        if self.activity is None:
            return False
        activity, self.activity = self.activity, None
        return self.workers._finish_terminal(
            self.use,
            activity,
            attempted=attempted or self.dispatched or self.uncertain,
            attempt=attempt,
            native_exit=native_exit,
        )


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class TerminalStreamAdmission:
    """Trusted, host-only observation, never synthesized from a wire record."""

    workers: workers.AcceptedWorkers
    use: workers.AcceptedWorker
    document: object
    access: manager.ManagerAccess
    approval: frames.TerminalApproval
    browser: object
    origin: str
    upgrade: browser_wire.Upgrade | None = None
    single_lifetime: bool = False
    _claim: Lock = field(default_factory=Lock, kw_only=True)


@dataclass(frozen=True, slots=True)
class StreamResult:
    status: terminal.TerminalStatus  # Local client cleanup, not joined worker drain.
    retirement_sent: bool  # Complete local status handoff, not peer consumption.
    activity_confirmed: bool  # No attach attempt, or independent activity evidence.


def _counter(value, minimum=0):
    return type(value) is int and minimum <= value <= frames._MAX_COUNTER


def _parts(kind, fields=b"", payload=b""):
    # Keep the encoded snapshot in its original allocation. Only this record
    # is live during the write; there is no stream output queue.
    return _HEADER.pack(_VERSION, kind, len(fields) + len(payload)), fields, payload


def _publication(record):
    if (
        type(record) is frames.ViewportFrame
        and _counter(record.sequence, 1)
        and _counter(record.revision)
        and type(record.snapshot) is bytes
        and 0 < len(record.snapshot) <= MAX_VIEWPORT_JSON_BYTES
    ):
        return _parts(
            Record.VIEWPORT,
            _COUNTERS.pack(record.sequence, record.revision),
            record.snapshot,
        )
    if (
        type(record) is frames.InputAck
        and _counter(record.command, 1)
        and _counter(record.revision)
    ):
        return _parts(Record.INPUT_ACK, _COUNTERS.pack(record.command, record.revision))
    if (
        type(record) is frames.ResizeAck
        and _counter(record.command, 1)
        and _counter(record.revision, 1)
        and valid_viewport_size(record.columns, record.rows)
    ):
        return _parts(
            Record.RESIZE_ACK,
            _SIZE_ACK.pack(
                record.command, record.revision, record.columns, record.rows
            ),
        )
    raise TerminalStreamError()


def _retirement(status, command):
    if (
        type(status) is not terminal.TerminalStatus
        or status.state != "retired"
        or type(status.reason) is not str
        or status.reason not in _REASONS
        or type(status.local_cleanup_confirmed) is not bool
        or not _counter(command)
    ):
        raise TerminalStreamError()
    return _parts(
        Record.RETIRED,
        _RETIRE.pack(command, status.local_cleanup_confirmed),
        status.reason.encode("ascii"),
    )


class _Pump:
    def __init__(self, admission, observe, attach):
        self.admission = admission
        self.use = admission.use
        self.stream = self.use.stream  # Borrowed; only AcceptedWorkers closes it.
        self.observe = observe
        self.attach = attach
        self.grant = admission.approval.grant
        self.target = admission.approval.target
        self.end = min(self.grant.expires_at, monotonic() + terminal.MAX_LIFETIME)
        self.cancelled = Event()
        self.issued = None
        self.attempted = False
        self.broken = False

    def _peer(self, end):
        return (
            monotonic() < end
            and not self.cancelled.is_set()
            and self.admission.workers.current(self.use)
            and monotonic() < end
        )

    def scope(self, end, lease):
        end = min(end, monotonic() + _CHECK_SECONDS)
        try:
            return (
                self._peer(end)
                and self.observe(self.admission, lease=lease, deadline=end)
                is self.admission
                and self._peer(end)
            )
        except Exception:
            return False

    def authorized(self, end, lease):
        try:
            return (
                self.scope(end, lease)
                and self.admission.access.require(
                    self.grant,
                    browser=self.admission.browser,
                    origin=self.admission.origin,
                    capability=manager.Capability.TERMINAL_CONTROL,
                )
                is self.grant.scope
                and self.scope(end, lease)
            )
        except manager.ManagerAccessError:
            return False

    def open(self, workspace, session, *, existing_only):
        if existing_only is not True or not self.authorized(self.end, None):
            raise TerminalStreamError()
        self.attempted = True  # A raised attach may already have acquired a lease.
        self.issued = self.attach(workspace, session, existing_only=True)
        return self.issued

    def _flags(self, event, milliseconds):
        if not self.admission.workers.current(self.use):
            raise TerminalStreamError()
        buffered = (
            bool(event & select.POLLIN)
            and isinstance(self.stream, ssl.SSLSocket)
            and self.stream.pending() > 0
        )
        poller = select.poll()
        fd = self.stream.fileno()
        poller.register(fd, event | _GONE)
        result = dict(poller.poll(0 if buffered else milliseconds)).get(fd, 0)
        if result & _GONE or not self.admission.workers.current(self.use):
            raise TerminalStreamError()
        return (result | select.POLLIN) if buffered else result

    def _ready(self, event, end, authorize):
        while (left := end - monotonic()) > 0:
            if not authorize():
                raise TerminalStreamError()
            wait = math.ceil(min(_POLL_SECONDS, left) * 1000)
            if self._flags(event, wait) & event:
                # The observation belongs after the wait and just before I/O.
                if monotonic() >= end or not authorize() or monotonic() >= end:
                    raise TerminalStreamError()
                return True
        return False

    def _write(self, record, end, authorize):
        if self.admission.upgrade is not None:
            record = browser_wire.binary_record(record)
        self._write_wire(record, end, authorize)

    def _write_wire(self, record, end, authorize, *, upgrading=False):
        for part in record:
            pending = memoryview(part)
            wait_event = select.POLLOUT
            while pending:
                if not self._ready(wait_event, end, authorize):
                    raise TerminalStreamError()
                if (
                    upgrading
                    and wait_event == select.POLLOUT
                    and self._flags(select.POLLIN, 0) & select.POLLIN
                ):
                    raise TerminalStreamError()
                wait_event = select.POLLOUT
                try:
                    count = self.stream.send(pending)
                except (BlockingIOError, ssl.SSLWantWriteError):
                    continue
                except ssl.SSLWantReadError:
                    wait_event = select.POLLIN
                    continue
                if count <= 0:
                    raise TerminalStreamError()
                pending = pending[count:]
        if monotonic() >= end or not authorize() or monotonic() >= end:
            raise TerminalStreamError()

    def publish(self, record, *, deadline, authorize):
        try:
            self._write(_publication(record), min(self.end, deadline), authorize)
            return True
        except (OSError, ValueError):
            self.broken = True
            return False

    def _read_exact(self, size, end):
        data = bytearray(size)
        pending = memoryview(data)
        wait_event = select.POLLIN
        while pending:
            if not self._ready(
                wait_event, end, lambda: self.authorized(end, self.issued)
            ):
                raise TerminalStreamError()
            wait_event = select.POLLIN
            try:
                count = self.stream.recv_into(pending)
            except (BlockingIOError, ssl.SSLWantReadError):
                continue
            except ssl.SSLWantWriteError:
                wait_event = select.POLLOUT
                continue
            if count <= 0:
                raise TerminalStreamError()
            pending = pending[count:]
        return bytes(data)

    def command(self):
        end = min(self.end, monotonic() + _RECORD_SECONDS)
        if self.admission.upgrade is not None:
            record = browser_wire.read_command(lambda size: self._read_exact(size, end))
        else:
            header = self._read_exact(commands.COMMAND_HEADER_BYTES, end)
            size = commands.command_size(header) - len(header)
            record = header + self._read_exact(size, end)
        if self.admission.single_lifetime:
            body_start = commands.COMMAND_HEADER_BYTES
            operation, _, _, _ = commands._header(record[:body_start])
            # Ctrl-] is also a detach request to the native terminal client.
            if operation is commands.Operation.DETACH or (
                operation is commands.Operation.INPUT
                and record.find(b"\x1d", body_start) >= 0
            ):
                raise TerminalStreamError()
        # Refuse an already-buffered second record before this one does any
        # work. This cannot attest when the peer saw a previous ack.
        if self._flags(select.POLLIN, 0) & select.POLLIN or not self.authorized(
            end, self.issued
        ):
            raise TerminalStreamError()
        return record

    def upgrade(self):
        if self.admission.upgrade is not None:
            end = min(self.end, monotonic() + _RECORD_SECONDS)
            if self._flags(select.POLLIN, 0) & select.POLLIN:
                raise TerminalStreamError()
            self._write_wire(
                (self.admission.upgrade.reply,),
                end,
                lambda: self.authorized(end, None),
                upgrading=True,
            )

    def loop(self, attempt, dispatch, binding):
        if attempt.status.state != "local-client":
            return 0
        end = min(self.end, monotonic() + _RECORD_SECONDS)
        self._write(
            _parts(Record.LOCAL_CLIENT), end, lambda: self.authorized(end, self.issued)
        )
        while True:
            attempt.poll()
            if attempt.status.state != "local-client":
                return 0
            if not self.authorized(self.end, self.issued):
                raise TerminalStreamError()
            wait = math.ceil(max(0, min(_POLL_SECONDS, self.end - monotonic())) * 1000)
            if not self._flags(select.POLLIN, wait) & select.POLLIN:
                continue
            result = dispatch.dispatch(self.command(), binding=binding)
            if type(result) is commands.DetachReceipt:
                return result.command
            if result is not True:
                raise TerminalStreamError()


def pump_terminal_stream(
    admission,
    *,
    observe,
    attach,
    observe_released=None,
    observe_local_reap=None,
    _counted=None,
    _minted=False,
):
    """Run on the original registered worker after independent admission.

    The supervisor supplies a clean dedicated stream at this boundary (no
    consumed prefix), the exact already-approved grant and document, and
    bounded, trusted, non-reentrant callbacks. ``observe`` returns the original admission
    only while the original document, stream, target and owner are current;
    when passed a lease it must also verify that very TerminalHandle against
    the original owner. ``attach`` binds only that owner, existing-only.
    ``observe_released`` returns that exact issued handle only on independent
    evidence its original activity/lease retired, not a local-only reap.
    A missing proof leaves the original AcceptedWorkers drain unconfirmed.

    An explicitly selected single-lifetime admission has no live release
    witness or detach command. The resident may supply ``observe_local_reap``
    to bind a proven local reap to its exact native attempt. The original
    minted helper can also produce a typed native shell exit receipt. Neither
    moves the owner out of separate whole-owner stop accounting.

    By default records have no browser envelope. The supervisor may supply
    a parsed fixed WebSocket upgrade *only after* consuming its proof on the
    original registered manager stream with no trailing request bytes.
    This code does not mint admission from framing, Origin or a cookie. It
    consumes one attempt, never closes the borrowed browser fd itself, and
    cannot preempt a callback that violates its deadline contract.
    """
    if (
        type(admission) is not TerminalStreamAdmission
        or type(admission.workers) is not workers.AcceptedWorkers
        or type(admission.use) is not workers.AcceptedWorker
        or admission.document is None
        or type(admission.access) is not manager.ManagerAccess
        or type(admission.approval) is not frames.TerminalApproval
        or type(admission.approval.grant) is not manager.ManagerGrant
        or type(admission.approval.grant.expires_at) not in (int, float)
        or not monotonic() < admission.approval.grant.expires_at < math.inf
        or type(admission.approval.target) is not frames.TerminalTarget
        or (
            admission.upgrade is not None
            and (
                type(admission.upgrade) is not browser_wire.Upgrade
                or admission.upgrade.origin != admission.origin
            )
        )
        or type(admission.single_lifetime) is not bool
        or (
            observe_released is not None
            if admission.single_lifetime
            else not callable(observe_released)
        )
        or (
            observe_local_reap is not None
            and (
                not admission.single_lifetime
                or type(admission.approval.target.scope)
                is not manager.ResidentTerminalScope
                or not callable(observe_local_reap)
            )
        )
        or (
            _counted is not None
            and (
                type(_counted) is not _CountedTerminal
                or observe_local_reap is None
                or _counted.workers is not admission.workers
                or _counted.use is not admission.use
                or _counted.claim is not admission._claim
                or _counted.activity is None
                or _counted.uncertain
            )
        )
        or type(_minted) is not bool
        or (_minted and (_counted is None or not _counted.dispatched))
        or not all(callable(fn) for fn in (observe, attach))
        or getattr(_ACTIVE, "pumping", False)
        or not admission.workers.current(admission.use)
        or not admission._claim.acquire(blocking=False)
    ):
        raise TerminalStreamError()
    _ACTIVE.pumping = True
    try:
        return _run_admitted(
            admission,
            observe,
            attach,
            observe_released,
            observe_local_reap,
            _counted,
            _minted,
        )
    finally:
        # Spend the exchange, not just the approval object. The registry still
        # owns exact closure, but this socket cannot run another epoch.
        try:
            admission.workers.interrupt(admission.use)
        finally:
            del _ACTIVE.pumping


def _run_admitted(
    admission, observe, attach, observe_released, observe_local_reap, counted, minted
):
    pump = _Pump(admission, observe, attach)
    if not pump.authorized(pump.end, None):
        raise TerminalStreamError()
    try:
        pump.stream.setblocking(False)
    except OSError:
        raise TerminalStreamError() from None
    attempt = frames.ManagerTerminalFrames(
        pump.target,
        access=admission.access,
        grant=pump.grant,
        browser=admission.browser,
        origin=admission.origin,
        approval=admission.approval,
        observe_target=lambda: pump.target,
        attach=pump.open,
        publish=pump.publish,
        _minted=minted,
    )
    binding = commands.TerminalCommandBinding(
        admission.use, admission.document, attempt
    )
    dispatch = commands.ManagerTerminalCommands(
        binding,
        observe_binding=lambda: binding if pump.scope(pump.end, pump.issued) else None,
    )
    if counted is not None:
        activity = counted.activity
    elif observe_local_reap is None:
        activity = admission.workers.admit(admission.use, wake=pump.cancelled.set)
    else:
        activity = admission.workers._admit_terminal(
            admission.use, call=admission._claim, wake=pump.cancelled.set
        )
    if activity is None:
        attempt.close()
        raise TerminalStreamError()

    sent = False
    confirmed = False
    try:
        pump.upgrade()
        with attempt:
            try:
                if not pump.authorized(pump.end, pump.issued):
                    raise TerminalStreamError()
                command = pump.loop(attempt, dispatch, binding)
            except (OSError, ValueError):
                pump.broken = True
                attempt.revoke()
                command = 0
        status = attempt.status
        if (
            not pump.broken
            and status.reason not in ("authorization-lost", "expired")
            and attempt.failure != "terminal-delivery-unverified"
        ):
            end = min(pump.end, monotonic() + _RECORD_SECONDS)
            try:
                pump._write(
                    _retirement(status, command),
                    end,
                    lambda: pump.authorized(end, None),
                )
                sent = True
            except (OSError, ValueError):
                pass  # No replay or second receipt after a partial handoff.
    finally:
        # Also retire when the handshake failed before entering the frame worker.
        try:
            attempt.close()
        finally:
            confirmed = _account_end(
                pump,
                attempt,
                activity,
                observe_released,
                observe_local_reap,
                counted,
                minted,
            )
    return StreamResult(status, sent, confirmed)


def _account_end(
    pump, attempt, activity, observe_released, observe_local_reap, counted, minted
):
    admission = pump.admission
    cleaned = (
        pump.attempted
        and type(pump.issued) is tui_backend.TerminalHandle
        and attempt.status.local_cleanup_confirmed is True
    )
    if observe_local_reap is not None:
        native_attempt = native_exit = None
        pty = attempt._worker._pty
        # A local cleanup status is also possible before Popen. Require a
        # reaped direct exec as well as closed local PTY and handle.
        if (
            cleaned
            and type(pty.returncode) is int
            and pty.process is None
            and pty.fd is None
        ):
            try:
                native_attempt, native_exit = observe_local_reap(
                    admission,
                    lease=pump.issued,
                    native_exit_verified=(
                        minted
                        and attempt.status.reason == "client-exited"
                        and pty.native_exit_verified is True
                    ),
                )
            except Exception:
                pass
        if counted is not None:
            return counted.finish(
                attempted=pump.attempted,
                attempt=native_attempt,
                native_exit=native_exit,
            )
        return admission.workers._finish_terminal(
            admission.use,
            activity,
            attempted=pump.attempted,
            attempt=native_attempt,
            native_exit=native_exit,
        )
    observed = not pump.attempted
    is_attached = type(admission.approval.target.scope) is manager.AttachedTerminalScope
    if (cleaned or is_attached) and observe_released is not None:
        end = monotonic() + _RECORD_SECONDS
        try:
            observed = (
                observe_released(admission, lease=pump.issued, deadline=end)
                is pump.issued
                and monotonic() < end
            )
        except Exception:
            pass
    return admission.workers.complete(
        admission.use, activity, confirmed=(observed or is_attached)
    )

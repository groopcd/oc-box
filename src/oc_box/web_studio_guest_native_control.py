"""Unserved resident retirement admission on one pair of private pipe ends."""

from dataclasses import dataclass
from enum import Enum
import os
import select
import signal
from time import monotonic

if __package__:
    from . import web_studio_guest_native_retirement as retirement
    from . import web_studio_guest_native_startup as startup
else:
    import web_studio_guest_native_retirement as retirement
    import web_studio_guest_native_startup as startup


_RETIRE = b"OGN\x01R"
_CANCEL = b"OGN\x01C"
_REAPED = b"OGN\x01Z"
_SEAL_SIZE = 16
_FRAME_SIZE = len(_RETIRE) + _SEAL_SIZE
_CLAIM = "_oc_box_guest_native_control_claim"


class Verdict(Enum):
    REFUSED = "refused"
    CALLER_LOST = "caller-lost"
    CANCELLED = "cancelled"
    SCOPE_LOST = "scope-lost"
    TIMED_OUT = "timed-out"
    UNCONFIRMED = "unconfirmed"
    LOCAL_CLEAN_REAP = "local-clean-reap"


class Delivery(Enum):
    NOT_ATTEMPTED = "not-attempted"
    UNCONFIRMED = "unconfirmed"
    WRITTEN_WITHOUT_ACK = "written-without-ack"


@dataclass(frozen=True, slots=True)
class ControlResult:
    verdict: Verdict
    native: retirement.Retirement | None = None
    delivery: Delivery = Delivery.NOT_ATTEMPTED


class ControlError(ValueError):
    def __init__(self):
        super().__init__("The resident guest control channel could not be verified.")


class _Denied(Exception):
    def __init__(self, verdict):
        self.verdict = verdict


class ResidentNativeControl:
    """One explicit control attempt on the already ready original startup.

    The resident direct parent retains this controller, the startup/child,
    its stderr memfd, and the original control/receipt pipes. None are closed
    here, even on failure. Both pipe peers must remain open; EOF is never a
    request. The private 16-byte, single-use seal correlates the request and
    receipt but is not authority. `current(identity, deadline)` must be a
    bounded, independent retirement witness returning the original opaque
    scope. A ready identity or post-drain observation alone cannot supply it.
    """

    def __init__(self, held, control, receipt, *, seal, scope, current):
        if (
            type(held) is not startup.GuestNativeStartup
            or not held._on_owner_thread()
            or held._result is not startup.Startup.READY
            or type(held.identity) is not startup.NativeIdentity
            or held._handoff_attempted
            or type(seal) is not bytes
            or len(seal) != _SEAL_SIZE
            or type(scope) in (type(None), bool, int, float, str, bytes)
            or not callable(current)
            or signal.getsignal(signal.SIGPIPE) != signal.SIG_IGN
        ):
            raise ControlError()
        claim = object()
        if held.__dict__.setdefault(_CLAIM, claim) is not claim:
            raise ControlError()
        self._held, self._identity = held, held.identity
        self._control, self._receipt = control, receipt
        self._seal, self._scope, self._current = seal, scope, current
        self._result = self._monitor = self._denial = None
        try:
            self._rx = retirement._pipe(control, writable=False)
            self._tx = retirement._pipe(receipt, writable=True)
            if len({self._rx[1:], self._tx[1:], held._tx[1:], held._rx[1:]}) != 4:
                raise ControlError()
            for fd in (self._rx[0], self._tx[0]):
                os.set_blocking(fd, False)
            self._poller = select.poll()
            self._poller.register(self._rx[0], select.POLLIN)
            self._poller.register(self._tx[0], 0)  # Detect a lost receipt peer.
        except (OSError, ValueError):
            raise ControlError() from None

    def _checked_pipes(self):
        if (
            self._held.identity is not self._identity
            or startup._private_stderr(self._held._errors) != self._held._error_pin
            or retirement._pipe(self._control, writable=False) != self._rx
            or retirement._pipe(self._receipt, writable=True) != self._tx
            or any(os.get_blocking(fd) for fd in (self._rx[0], self._tx[0]))
            or signal.getsignal(signal.SIGPIPE) != signal.SIG_IGN
        ):
            raise _Denied(Verdict.UNCONFIRMED)

    def _events(self, deadline, *, wait=False):
        retirement._remaining(deadline)
        self._checked_pipes()
        events = (
            retirement._poll(self._poller, deadline)
            if wait
            else dict(self._poller.poll(0))
        )
        self._checked_pipes()
        retirement._remaining(deadline)
        rx, tx = events.get(self._rx[0], 0), events.get(self._tx[0], 0)
        if (rx | tx) & select.POLLNVAL:
            raise _Denied(Verdict.UNCONFIRMED)
        if (rx | tx) & (select.POLLHUP | select.POLLERR):
            raise _Denied(Verdict.CALLER_LOST)
        return bool(rx & select.POLLIN)

    def _request(self, deadline):
        data = bytearray()
        while len(data) < _FRAME_SIZE:
            if not self._events(deadline, wait=True):
                continue
            try:
                chunk = os.read(self._rx[0], _FRAME_SIZE + 1 - len(data))
            except BlockingIOError:
                continue
            if not chunk:
                raise _Denied(Verdict.CALLER_LOST)
            data.extend(chunk)
        retirement._remaining(deadline)
        if data == _CANCEL + self._seal:
            raise _Denied(Verdict.CANCELLED)
        if data != _RETIRE + self._seal:
            raise _Denied(Verdict.REFUSED)

    def _authorize(self, deadline):
        if self._events(deadline):
            raise _Denied(Verdict.REFUSED)  # No second or surplus record.
        seen = self._current(self._identity, deadline)
        retirement._remaining(deadline)
        if seen is not self._scope:
            raise _Denied(Verdict.SCOPE_LOST)
        if self._events(deadline):
            raise _Denied(Verdict.REFUSED)
        return self._scope

    def _during_retirement(self, deadline):
        try:
            return self._authorize(deadline)
        except _Denied as error:
            # A late invalid record cannot make an attempted retirement a
            # pre-admission refusal: native stdin may already have closed.
            self._denial = (
                Verdict.UNCONFIRMED
                if error.verdict is Verdict.REFUSED
                else error.verdict
            )
            return None
        except TimeoutError:
            self._denial = Verdict.TIMED_OUT
            return None

    def _run(self, deadline):
        self._request(deadline)
        self._authorize(deadline)
        self._monitor = self._held.handoff_retirement(
            deadline=deadline, scope=self._scope, current=self._during_retirement
        )
        if self._monitor is None:
            return ControlResult(Verdict.UNCONFIRMED)
        observed = self._monitor.retire(deadline=deadline)
        if observed is not retirement.Retirement.CLEAN_REAP:
            verdict = (
                Verdict.TIMED_OUT
                if observed is retirement.Retirement.TIMED_OUT
                else Verdict.UNCONFIRMED
            )
            return ControlResult(self._denial or verdict, observed)

        # Preserve positive local evidence even if nothing is delivered.
        self._result = ControlResult(
            Verdict.LOCAL_CLEAN_REAP, observed, Delivery.UNCONFIRMED
        )
        try:
            self._authorize(deadline)
            frame = _REAPED + self._seal  # Smaller than POSIX minimum PIPE_BUF.
            if os.write(self._tx[0], frame) == len(frame) and not self._events(
                deadline
            ):
                return ControlResult(
                    Verdict.LOCAL_CLEAN_REAP, observed, Delivery.WRITTEN_WITHOUT_ACK
                )
        except (KeyboardInterrupt, Exception):
            pass
        return self._result

    def run(self, *, deadline):
        """One bounded attempt; no signals, request replay, or implicit cleanup."""
        if not self._held._on_owner_thread():
            return ControlResult(Verdict.REFUSED)
        if self._result is not None:
            return self._result
        self._result = ControlResult(Verdict.UNCONFIRMED)
        now = monotonic()
        if (
            type(deadline) not in (int, float)
            or not now < deadline <= now + retirement._MAX_SECONDS
        ):
            self._result = ControlResult(Verdict.REFUSED)
        else:
            try:
                self._result = self._run(deadline)
            except _Denied as error:
                self._result = ControlResult(error.verdict)
            except TimeoutError:
                self._result = ControlResult(Verdict.TIMED_OUT)
            except (KeyboardInterrupt, Exception):
                pass
        return self._result

"""Unserved EOF monitor for the guest native child's original direct parent."""

from enum import Enum
import io
import os
import select
import signal
import stat
import subprocess
from threading import current_thread
from time import monotonic


_MAX_SECONDS = 10
_POLL_MS = 25
_WAIT = os.WEXITED | os.WNOHANG
_CLAIM = "_oc_box_guest_native_retirement_claim"


class Retirement(Enum):
    REFUSED = "refused"
    SCOPE_LOST = "scope-lost"
    TIMED_OUT = "timed-out"
    UNCONFIRMED = "unconfirmed"
    NONZERO = "nonzero"
    CLEAN_REAP = "clean-reap"


class _Unconfirmed(ValueError):
    def __init__(self):
        super().__init__("The original guest native child could not be verified.")


class _ScopeLost(ValueError):
    pass


def _file_id(fd):
    info = os.fstat(fd)
    if os.get_inheritable(fd):
        raise _Unconfirmed()
    return info.st_dev, info.st_ino


def _pipe(stream, *, writable):
    if (
        type(stream) is not io.FileIO
        or stream.closed
        or stream.writable() is not writable
        or stream.readable() is writable
    ):
        raise _Unconfirmed()
    fd = stream.fileno()
    if not stat.S_ISFIFO(os.fstat(fd).st_mode):
        raise _Unconfirmed()
    return fd, *_file_id(fd)


def _remaining(deadline):
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise TimeoutError
    return remaining


def _poll(poller, deadline):
    return dict(poller.poll(min(_POLL_MS, max(1, int(_remaining(deadline) * 1000)))))


def _wait_pidfd(pidfd, stamp, pid, *, peek):
    """Verify the original direct child; never substitute a numeric-PID wait."""
    if signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL or _file_id(pidfd) != stamp:
        raise _Unconfirmed()
    # An anon-inode stamp alone is not unique on every kernel. A WNOWAIT
    # zombie still has its original PID.
    with open(f"/proc/self/fdinfo/{pidfd}", "rb") as stream:
        raw = stream.read(4097)
    pids = [line.split()[1:] for line in raw.splitlines() if line.startswith(b"Pid:")]
    if len(raw) > 4096 or pids != [[str(pid).encode("ascii")]]:
        raise _Unconfirmed()
    found = os.waitid(os.P_PIDFD, pidfd, _WAIT | (os.WNOWAIT if peek else 0))
    if found is not None:
        if found.si_pid != pid:
            raise _Unconfirmed()
        if found.si_code == os.CLD_EXITED and 0 <= found.si_status <= 255:
            return found.si_status
        if (
            found.si_code in (os.CLD_KILLED, os.CLD_DUMPED)
            and 0 < found.si_status < signal.NSIG
        ):
            return -found.si_status
        raise _Unconfirmed()
    return None


class GuestNativeRetirement:
    """Hold the exact native Popen and pins in a resident direct-parent worker.

    The trusted guest supervisor must own this original unreaped child and its
    unbuffered pipes exclusively, with readiness already consumed and its
    authenticated native PID checked. It must keep the holder and any separate
    private stderr backing alive, including on refusal or cancellation. Do not
    adopt a child from `opencode_v2_io.server` or give this to a different
    process to wait. There is deliberately no context exit or implicit cleanup.

    `current(until)` is a bounded private witness for the same explicit
    retirement authorization/caller, not the child's liveness. It returns the
    original opaque scope object; a lost outer control stream is not a request
    and must not be interpreted as permission to close native stdin. The
    witness must enforce its own deadline; this monitor cannot preempt it.
    """

    def __init__(self, child, *, native_pid, scope, current):
        if (
            type(child) is not subprocess.Popen
            or type(native_pid) is not int
            or native_pid <= 0
            or child.pid != native_pid
            or child.returncode is not None
            or child.stderr is not None
            or type(scope) in (type(None), bool, int, float, str, bytes)
            or not callable(current)
            or signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL
            or not hasattr(os, "pidfd_open")
            or not hasattr(os, "P_PIDFD")
        ):
            raise _Unconfirmed()
        # A failed or canceled handoff cannot be wrapped in a new holder for
        # another attempt. The resident supervisor must retain this same one.
        claim = object()
        if child.__dict__.setdefault(_CLAIM, claim) is not claim:
            raise _Unconfirmed()
        self._process, self._thread = os.getpid(), current_thread()
        self._child, self._pid = child, native_pid
        self._stdin, self._stdout = child.stdin, child.stdout
        self._scope, self._current = scope, current
        self._result = self._exit_code = None
        self._input_closed = False
        pidfd = None
        pinned = False
        try:
            tx = _pipe(self._stdin, writable=True)
            rx = _pipe(self._stdout, writable=False)
            if tx[1:] == rx[1:]:
                raise _Unconfirmed()
            self._tx, self._rx = tx, rx
            pidfd = os.pidfd_open(native_pid)
            self._pidfd, self._stamp = pidfd, _file_id(pidfd)
            if self._wait_event(peek=True) is not None:
                raise _Unconfirmed()
            pinned = True
        except OSError:
            raise _Unconfirmed() from None
        finally:
            if not pinned and pidfd is not None:
                os.close(pidfd)

    @property
    def pidfd(self):
        """Original held descriptor; disposal belongs to the resident supervisor."""
        return self._pidfd

    @property
    def input_closed(self):
        """Our stdin close was verified; not proof that native observed EOF."""
        return self._input_closed

    @property
    def exit_code(self):
        """Exact consumed kernel status, or None, never a cached Popen result."""
        return self._exit_code

    def _pipes_current(self):
        if (
            self._child.stdin is not self._stdin
            or self._child.stdout is not self._stdout
            or _pipe(self._stdout, writable=False) != self._rx
        ):
            raise _Unconfirmed()
        if self._input_closed:
            if not self._stdin.closed:
                raise _Unconfirmed()
        elif _pipe(self._stdin, writable=True) != self._tx:
            raise _Unconfirmed()

    def _wait_event(self, *, peek):
        if self._child.pid != self._pid or self._child.returncode is not None:
            raise _Unconfirmed()
        return _wait_pidfd(self._pidfd, self._stamp, self._pid, peek=peek)

    def _authorized(self, deadline):
        _remaining(deadline)
        try:
            observed = self._current(deadline)
        except Exception:
            raise _Unconfirmed() from None
        _remaining(deadline)
        if observed is not self._scope:
            raise _ScopeLost()
        self._pipes_current()
        _remaining(deadline)

    def _retire(self, deadline):
        self._authorized(deadline)
        output = select.poll()
        output.register(self._rx[0], select.POLLIN)
        if output.poll(0) or self._wait_event(peek=True) is not None:
            return Retirement.REFUSED  # Already closed, surplus, or no live child.
        self._authorized(deadline)
        self._stdin.close()  # FileIO: no buffered input to flush.
        self._input_closed = self._stdin.closed
        if not self._input_closed:
            return Retirement.UNCONFIRMED

        while True:
            self._authorized(deadline)
            events = _poll(output, deadline).get(self._rx[0], 0)
            # On the original pipe, HUP without any pending data is strict
            # EOF. Never read or log unexpected native stdout.
            if events:
                if events != select.POLLHUP:
                    return Retirement.UNCONFIRMED
                break

        process = select.poll()
        process.register(self._pidfd, select.POLLIN)
        while True:
            self._authorized(deadline)
            status = self._wait_event(peek=True)
            if status is not None:
                self._authorized(deadline)
                if self._wait_event(peek=False) != status:
                    return Retirement.UNCONFIRMED
                self._exit_code = self._child.returncode = status
                # Loss during reap cannot promote even a real zero status.
                self._authorized(deadline)
                return Retirement.CLEAN_REAP if status == 0 else Retirement.NONZERO
            _poll(process, deadline)

    def retire(self, *, deadline):
        """One EOF attempt and bounded wait; clean reap does not prove causation."""
        if os.getpid() != self._process or current_thread() is not self._thread:
            return Retirement.REFUSED
        if self._result is not None:
            return self._result
        self._result = Retirement.UNCONFIRMED
        now = monotonic()
        if (
            type(deadline) not in (int, float)
            or not now < deadline <= now + _MAX_SECONDS
        ):
            self._result = Retirement.REFUSED
        else:
            try:
                self._result = self._retire(deadline)
            except _ScopeLost:
                self._result = Retirement.SCOPE_LOST
            except TimeoutError:
                self._result = Retirement.TIMED_OUT
            except (KeyboardInterrupt, Exception):
                pass
        return self._result

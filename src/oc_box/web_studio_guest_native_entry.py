"""Private entry for a native child already retained by its direct parent."""

from enum import Enum
import json
import os
import select
import signal
import subprocess
from threading import current_thread

if __package__:
    from . import web_studio_guest_native_control as control
    from . import web_studio_guest_native_retirement as retirement
    from . import web_studio_guest_native_startup as startup
else:
    import web_studio_guest_native_control as control
    import web_studio_guest_native_retirement as retirement
    import web_studio_guest_native_startup as startup


READY_PROTOCOL = "oc-box.studio-guest-resident/1"
_CLAIM = "_oc_box_guest_native_entry_claim"
_ATOMIC_LIMIT = 512  # POSIX minimum PIPE_BUF, not a configurable stream limit.


class Readiness(Enum):
    RETAIN_ORIGINAL = "retain-original"
    WRITTEN_WITHOUT_ACK = "written-without-ack"


class ResidentGuestEntry:
    """Keep held native and outer handles across bounded readiness and control.

    The supervisor already retains the original direct Popen and its private
    stderr backing outside any auto-cleanup context. It supplies unbuffered,
    close-on-exec outer pipe ends and separate bounded startup and retirement
    witnesses. They cannot come from the seal or a ready/receipt frame.

    Construct and retain this object before observing readiness. No method
    spawns or signals. Failure or caller loss adds no cleanup; only the
    admitted monitor can close native stdin or reap the child. Returning
    a result is not permission for the supervising process to exit.
    """

    def __init__(
        self,
        child,
        outer_input,
        outer_output,
        *,
        binary,
        stderr_fd,
        password,
        seal,
        startup_scope,
        current_startup,
        retirement_scope,
        current_retirement,
    ):
        self._child, self._binary, self._errors = child, binary, stderr_fd
        self._input, self._output = outer_input, outer_output
        self._password, self._seal = password, seal
        self._startup_scope, self._current_startup = startup_scope, current_startup
        self._retirement_scope, self._current_retirement = (
            retirement_scope,
            current_retirement,
        )
        self._pid, self._thread = os.getpid(), current_thread()
        self._startup = self._controller = self._readiness = None

    def _on_owner_thread(self):
        return os.getpid() == self._pid and current_thread() is self._thread

    def _pin_outer_pipes(self):
        self._rx = retirement._pipe(self._input, writable=False)
        self._tx = retirement._pipe(self._output, writable=True)
        if (
            len(
                {
                    self._rx[1:],
                    self._tx[1:],
                    self._startup._tx[1:],
                    self._startup._rx[1:],
                }
            )
            != 4
            or signal.getsignal(signal.SIGPIPE) != signal.SIG_IGN
        ):
            raise control.ControlError()
        for fd in (self._rx[0], self._tx[0]):
            os.set_blocking(fd, False)
        self._pipes = select.poll()
        self._pipes.register(self._rx[0], select.POLLIN)
        self._pipes.register(self._tx[0], 0)  # Loss of the host receipt reader.

    def _outer_live(self, deadline, *, quiet):
        retirement._remaining(deadline)
        if (
            not self._on_owner_thread()
            or retirement._pipe(self._input, writable=False) != self._rx
            or retirement._pipe(self._output, writable=True) != self._tx
            or any(os.get_blocking(fd) for fd in (self._rx[0], self._tx[0]))
            or signal.getsignal(signal.SIGPIPE) != signal.SIG_IGN
        ):
            return False
        events = dict(self._pipes.poll(0))
        retirement._remaining(deadline)
        rx, tx = events.get(self._rx[0], 0), events.get(self._tx[0], 0)
        return tx == 0 and (rx == 0 or (not quiet and rx == select.POLLIN))

    def _startup_current(self, deadline):
        if self._outer_live(deadline, quiet=True):
            seen = self._current_startup(deadline)
            if seen is self._startup_scope and self._outer_live(deadline, quiet=True):
                return seen
        return None

    def ready(self, *, deadline):
        """Publish one bounded private readiness line, never a delivery claim."""
        if not self._on_owner_thread():
            return Readiness.RETAIN_ORIGINAL
        if self._readiness is not None:
            return self._readiness
        self._readiness = Readiness.RETAIN_ORIGINAL
        password, self._password = self._password, None
        try:
            if (
                not startup._deadline_valid(deadline)
                or type(self._child) is not subprocess.Popen
                or type(self._seal) is not bytes
                or len(self._seal) != control._SEAL_SIZE
                or self._startup_scope is self._retirement_scope
                or not callable(self._current_startup)
            ):
                return self._readiness
            claim = object()
            if self._child.__dict__.setdefault(_CLAIM, claim) is not claim:
                return self._readiness
            self._startup = startup.GuestNativeStartup(
                self._child,
                binary=self._binary,
                stderr_fd=self._errors,
                password=password,
                scope=self._startup_scope,
                current=self._startup_current,
            )
            self._pin_outer_pipes()
            if self._startup.wait_ready(deadline=deadline) is not startup.Startup.READY:
                return self._readiness
            self._controller = control.ResidentNativeControl(
                self._startup,
                self._input,
                self._output,
                seal=self._seal,
                scope=self._retirement_scope,
                current=self._current_retirement,
            )
            identity = self._startup.identity
            frame = (
                json.dumps(
                    {
                        "protocol": READY_PROTOCOL,
                        "seal": self._seal.hex(),
                        "endpoint": {"url": identity.url, "password": password},
                        "native": {
                            "version": identity.version,
                            "pid": identity.pid,
                            "urls": [identity.url],
                        },
                    },
                    separators=(",", ":"),
                )
                + "\n"
            ).encode("ascii")
            output = select.poll()
            output.register(self._startup._rx[0], select.POLLIN)
            self._startup._quiet(output, deadline)
            if (
                len(frame) <= _ATOMIC_LIMIT
                and os.write(self._tx[0], frame) == len(frame)
                and self._outer_live(deadline, quiet=False)
            ):
                self._readiness = Readiness.WRITTEN_WITHOUT_ACK
        except (KeyboardInterrupt, Exception):
            pass
        return self._readiness

    def retire(self, *, deadline):
        """Run the same one-shot controller only on an explicit later call."""
        if (
            not self._on_owner_thread()
            or self._readiness is not Readiness.WRITTEN_WITHOUT_ACK
        ):
            return control.ControlResult(control.Verdict.REFUSED)
        return self._controller.run(deadline=deadline)

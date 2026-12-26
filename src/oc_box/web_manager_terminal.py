"""Host-only controller client for one approved, existing native session PTY.

The caller supplies the exact *server-selected* target, explicit host approval,
and a current-authority check bound to the original browser, selection, and
owner generation. Use ``DashboardBackend.terminal`` as the trusted attach
callable; it must support the ``existing_only=True`` keyword and return its
matching handle, not arbitrary commands or an owner-discovery/restart path.

One supervised worker owns open, check, I/O and detach. It must check during
idle/backpressure as well as traffic and detach in a finally block. Other
threads may fence it with revoke(); they do not manipulate its process or fd.
No listener, authorization broker, browser queue, or native readiness proof
is provided here. This is a takeover client, not a passive output view.
"""

from contextlib import nullcontext
from dataclasses import dataclass
import os
import re
import select
import signal
from subprocess import TimeoutExpired
from threading import Event
from time import monotonic

if __package__:
    from . import session_terminal, tui_backend, tui_terminal
else:
    import session_terminal
    import tui_backend
    import tui_terminal


IDLE_SECONDS = 30 * 60  # Without a keystroke or paste; output does not count.
MAX_READ = 16 * 1024
MAX_INPUT = tui_terminal.MAX_INPUT
MAX_WRITE = MAX_INPUT + 16  # The largest input, as a bracketed paste.
_WRITE_SECONDS = 8  # For a program that reads a large write in pieces.
MAX_COLUMNS = tui_terminal.MAX_COLUMNS
MAX_ROWS = tui_terminal.MAX_ROWS
_REAP_WAIT = 0.2


class ManagerTerminalError(ValueError):
    """Fixed misuse diagnostics; no wrapper forwards native exception text."""


@dataclass(frozen=True, slots=True)
class TerminalStatus:
    state: str
    reason: str | None = None
    local_cleanup_confirmed: bool | None = None


def _valid_size(columns, rows):
    return (
        type(columns) is int
        and type(rows) is int
        and 1 <= columns <= MAX_COLUMNS
        and 1 <= rows <= MAX_ROWS
    )


class _BoundedPTY(tui_terminal.LocalPTY):
    """Reuse LocalPTY with bounded retirement and no manager input queue."""

    def __init__(self, *, minted=False):
        super().__init__()
        self.cleanup_confirmed = True
        self.native_exit_verified = False
        self._minted = minted
        self._wait_attempted = False
        self.drain = None  # Takes waiting output; lets one write span several.

    def send(self, content):
        if (
            self.fd is None
            or type(content) is not bytes
            or not 0 < len(content) <= MAX_WRITE
        ):
            return False
        pending = memoryview(content)
        end = monotonic() + _WRITE_SECONDS
        while True:
            try:
                pending = pending[os.write(self.fd, pending) :]
            except BlockingIOError:
                pass
            except OSError:
                self._fail("Native terminal input closed.")
                return False
            if not pending:
                return True
            # A partial write may already have reached the client: finish it
            # here or report it, never queue its suffix or let anyone replay it.
            if self.drain is None or monotonic() >= end:
                return False
            # Keep taking output, or the program and this write wait on each other.
            self.drain()
            if self.fd is None:
                return False
            poller = select.poll()
            poller.register(self.fd, select.POLLIN | select.POLLOUT)
            poller.poll(10)

    def disconnect(self, *, _state="disconnected"):
        # This adapter owns the lease callback separately, even on PTY failure.
        process, self.process = self.process, None
        fd, self.fd = self.fd, None
        self._pending.clear()
        self.state = _state
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                self.cleanup_confirmed = False
        if self._minted:
            if process is not None:
                self._reap_minted(process, had_fd=fd is not None, state=_state)
            return
        if process is not None:
            if _state == "exited":
                try:
                    self.returncode = process.wait(timeout=0.05)
                except TimeoutExpired:
                    pass
                except OSError:
                    self.cleanup_confirmed = False
            for sig in (signal.SIGTERM, signal.SIGKILL):
                # Do not signal a group by a leader PID we have already
                # reaped; it may have been reused. This proves only reaping
                # the direct client, never that all descendants are gone.
                if process.returncode is not None:
                    break
                try:
                    os.killpg(process.pid, sig)
                except ProcessLookupError:
                    pass
                except OSError:
                    self.cleanup_confirmed = False
                try:
                    self.returncode = process.wait(timeout=_REAP_WAIT)
                except TimeoutExpired:
                    continue
                except OSError:
                    self.cleanup_confirmed = False
            self.returncode = process.returncode
            if process.returncode is None:
                self.cleanup_confirmed = False
        if _state == "exited" and self.returncode != 0:
            self.state = "failed"

    def _reap_minted(self, process, *, had_fd, state):
        # A minted client is allowed one bounded passive reap after fd
        # closure. Keep uncertainty sticky; never signal or wait a second time.
        if not self._wait_attempted:
            self._wait_attempted = True
            try:
                code = process.wait(timeout=_REAP_WAIT)
            except (TimeoutExpired, OSError):
                pass
            else:
                if type(code) is int and process.returncode == code:
                    self.returncode = code
                    self.native_exit_verified = (
                        self.cleanup_confirmed
                        and had_fd
                        and state == "exited"
                        and code == session_terminal.RESIDENT_MINTED_EXITED_ZERO
                    )
                    if (
                        state == "exited"
                        and code != 0
                        and not self.native_exit_verified
                    ):
                        self.state = "failed"
                    return
        self.process = process
        self.cleanup_confirmed = False
        self.state = "failed"


class ManagerTerminal:
    """Single-use local client and lease for the already-authorized controller.

    It lasts until detach, client exit, revoke(), the first failed authority
    check, or IDLE_SECONDS without input from the user. No other timer ends it.

    ``current()`` must return literal True only while the original authority is
    valid. Supply a fast check, not one that renews grants or reopens scopes.
    Callbacks must not re-enter the worker API except to call revoke().
    No check can recall bytes already delivered or undo in-flight native
    effects. ``local-client`` means local spawn only. Retirement confirmation
    covers the local fd, direct client reaping and the lease close callback
    returning, not owner-side observation, controller release or native exit.
    """

    def __init__(
        self,
        workspace,
        session,
        *,
        approved,
        current,
        attach,
        _minted=False,
    ):
        if (
            type(workspace) is not str
            or len(workspace) != 32
            or not re.fullmatch(r"[a-f0-9]{32}", workspace)
            or type(session) is not str
            or len(session) > 203
            or not re.fullmatch(r"ses[A-Za-z0-9_-]{1,200}", session)
        ):
            raise ManagerTerminalError("invalid-target")
        if approved is not True:
            raise ManagerTerminalError("host-approval-required")
        if not callable(current) or not callable(attach):
            raise ManagerTerminalError("invalid-admission")
        self._workspace = workspace
        self._session = session
        self._current = current
        self._attach = attach
        self._revoked = Event()
        self._pty = _BoundedPTY(minted=_minted)
        self._filter = tui_terminal.ControlFilter()
        self._release = None
        self._status = TerminalStatus("new")
        self._idle_end = monotonic() + IDLE_SECONDS

    @property
    def status(self):
        return self._status

    def revoke(self):
        """Fence new use; the worker's next check retires its local client."""
        self._revoked.set()

    def _retire(self, reason, *, uncertain=False):
        if self._status.state != "retired":
            # Fence before cleanup, including any reentrant callback.
            self._status = TerminalStatus("retired", reason, False)
            release, self._release = self._release, None
            self._current = self._attach = self._filter = None
            try:
                self._pty.disconnect()
            except Exception:
                uncertain = True
            except BaseException:
                uncertain = True
                raise
            finally:
                try:
                    if release is not None:
                        release()
                except Exception:
                    uncertain = True
                except BaseException:
                    uncertain = True
                    raise
                finally:
                    self._status = TerminalStatus(
                        "retired", reason, not uncertain and self._pty.cleanup_confirmed
                    )
        return self._status

    def detach(self):
        """Close the local client only, never send a shell command."""
        return self._retire(
            "authorization-lost" if self._revoked.is_set() else "detached"
        )

    def _authorized(self):
        if self._status.state == "retired":
            return False
        if not self._revoked.is_set():
            try:
                current = self._current() is True
            except Exception:
                current = False
            except BaseException:
                self._retire("authorization-lost")
                raise
            if current and not self._revoked.is_set():
                return True
        self._retire("authorization-lost")
        return False

    def check(self):
        """Poll authority even if the worker has no terminal traffic."""
        self._authorized()
        return self._status

    def open(self, *, columns=80, rows=24):
        """Spend this approval on one exact attached dashboard client."""
        if self._status.state != "new":
            return self.check()
        if not _valid_size(columns, rows):
            raise ManagerTerminalError("invalid-size")
        if not self._authorized():
            return self._status
        # The callable owns any resources it acquired if it raises before
        # returning a handle. It can fail after attempting a lease close;
        # there is no cleanup receipt in that case.
        self._status = TerminalStatus("opening")
        try:
            handle = self._attach(self._workspace, self._session, existing_only=True)
        except tui_backend.TerminalAttachmentError as error:
            reason = error.reason
            if type(reason) is not str or reason not in tui_backend.TERMINAL_REFUSALS:
                reason = "workspace-validation"
            return self._retire(reason, uncertain=True)
        except Exception:
            return self._retire("workspace-validation", uncertain=True)
        except BaseException:
            self._retire("workspace-validation", uncertain=True)
            raise
        if type(handle) is not tui_backend.TerminalHandle or not callable(handle.close):
            return self._retire("client-contract", uncertain=True)
        self._release = handle.close
        if not self._authorized():
            return self._status
        if handle.existing_only is not True or handle.session_id != self._session:
            return self._retire("client-contract")
        try:
            # A resident-only launch guard covers the actual client spawn, not
            # merely building a command. Ordinary dashboard handles lack it.
            with nullcontext() if handle.spawn_guard is None else handle.spawn_guard():
                if not self._authorized():
                    return self._status
                extra = {"_pass_fds": handle._pass_fds} if handle._pass_fds else {}
                self._pty.connect(
                    handle.command,
                    handle.environment,
                    columns=columns,
                    rows=rows,
                    **extra,
                )
        except tui_terminal.TerminalError:
            return self._retire("client-launch")
        except Exception:
            return self._retire("client-launch", uncertain=True)
        except BaseException:
            self._retire("client-launch", uncertain=True)
            raise
        if self._authorized():
            self._status = TerminalStatus("local-client")
            self._idle_end = monotonic() + IDLE_SECONDS
        return self._status

    def _active(self):
        return self._authorized() and self._status.state == "local-client"

    def _io(self, operation, *args):
        try:
            result = operation(*args)
        except Exception:
            self._retire("client-unavailable", uncertain=True)
            return None
        except BaseException:
            self._retire("client-unavailable", uncertain=True)
            raise
        if not self._authorized():
            return None
        if self._pty.state != "connected":
            reason = (
                "client-exited" if self._pty.state == "exited" else "client-unavailable"
            )
            self._retire(reason)
        return result

    def read(self, limit=MAX_READ):
        """Read at most limit PTY bytes for the host projection.

        Decoding may expand the raw byte count (UTF-8 replacement and up to
        one previously split sequence). The browser must receive bounded typed
        snapshots from ManagerTerminalView, never this transient filtered VT.
        """
        if not self._active():
            return ""
        if type(limit) is not int or not 1 <= limit <= MAX_READ:
            raise ManagerTerminalError("invalid-read-limit")

        def filtered_read():
            return self._filter.feed(self._pty.read(limit))

        return self._io(filtered_read) or ""

    def drain_with(self, drain):
        """How to keep output moving while a large write is taken in pieces."""
        self._pty.drain = drain

    def send(self, content):
        """Hand bounded approved bytes verbatim to the local PTY without a queue.

        A true result is not native consumption. A false result may leave an
        already-written prefix; never automatically replay it.
        """
        if not (
            self._active() and type(content) is bytes and 0 < len(content) <= MAX_WRITE
        ):
            return False
        self._idle_end = monotonic() + IDLE_SECONDS  # The user typed or pasted.
        return (
            self._io(self._pty.send, content) is True
            and self._status.state == "local-client"
        )

    def expire_idle(self):
        """Retire after IDLE_SECONDS without input. Call between operations."""
        if self._status.state != "local-client" or monotonic() < self._idle_end:
            return False
        self._retire("idle")
        return True

    def output_fileno(self):
        """A descriptor to wait on; reading still goes through read()."""
        fd = self._pty.fd
        return fd if type(fd) is int and self._status.state == "local-client" else None

    def output_ready(self):
        fd = self.output_fileno()
        if fd is None:
            return False
        poller = select.poll()
        poller.register(fd, select.POLLIN)
        return bool(poller.poll(0))

    def resize(self, columns, rows):
        """Resize the local client; the return value is not a native ack."""
        if not self._active() or not _valid_size(columns, rows):
            return False
        self._io(self._pty.resize, columns, rows)
        return self._status.state == "local-client"

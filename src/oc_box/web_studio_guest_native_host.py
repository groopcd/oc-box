"""Unserved host custody of one original resident worker exec."""

from dataclasses import dataclass
from enum import Enum
import os
import select
import signal
import subprocess
from threading import current_thread
from time import monotonic

if __package__:
    from . import web_studio_guest_durable_fence as fence
    from . import web_studio_guest_native_control as wire
    from . import web_studio_guest_native_entry as entry
    from . import web_studio_guest_native_retirement as retirement
    from . import web_studio_guest_native_startup as startup
    from . import web_studio_guest_resident_authority as authority
    from .web_named_native_profile import named_native_json, named_native_port
    from .web_studio_guest_owner import GuestOwnerIdentity
else:
    import web_studio_guest_durable_fence as fence
    import web_studio_guest_native_control as wire
    import web_studio_guest_native_entry as entry
    import web_studio_guest_native_retirement as retirement
    import web_studio_guest_native_startup as startup
    import web_studio_guest_resident_authority as authority
    from web_named_native_profile import named_native_json, named_native_port
    from web_studio_guest_owner import GuestOwnerIdentity


_CLAIM = "_oc_box_guest_resident_host_claim"


class CustodyError(ValueError):
    def __init__(self):
        super().__init__("The original resident guest exec could not be verified.")


def _require(ok):
    if not ok:
        raise CustodyError()


class Result(Enum):
    RETAIN_ORIGINAL = "retain-original"
    RECEIPT_RECORDED = "receipt-recorded"


@dataclass(frozen=True, slots=True, repr=False)
class Ready:
    identity: GuestOwnerIdentity
    password: str


class ResidentExecCustody:
    """Exclusive reader/waiter for a pre-held direct exec, not a launcher.

    The supervisor pins the original exec under its already armed run before
    any readiness read. It must retain this handle and not poll, read, close,
    or reap the exec elsewhere. The bounded `current(until)` witnesses the
    exact original owning scope, even after expected exec exit; it cannot
    come from pipe bytes or a legacy liveness method that polls the child.
    No failure path sends EOF, signals, replaces the exec or cleans it up.
    """

    _ready_protocol = entry.READY_PROTOCOL
    _preserve_ready_interrupt = False

    def __init__(
        self, child, *, original_pid, seal, run, scope, current, authority_wire=False
    ):
        _require(
            type(run) is fence._HeldRun  # No durable producer, no custody read.
            and type(child) is subprocess.Popen
            and type(original_pid) is int
            and original_pid > 0
            and child.pid == original_pid
            and child.returncode is None
            and child.stderr is None
            and type(seal) is bytes
            and len(seal) == wire._SEAL_SIZE
            and type(scope) not in (type(None), bool, int, float, str, bytes)
            and callable(current)
            and type(authority_wire) is bool
            and signal.getsignal(signal.SIGPIPE) == signal.SIG_IGN
            and hasattr(os, "pidfd_open")
            and hasattr(os, "P_PIDFD")
        )
        claim = object()
        _require(child.__dict__.setdefault(_CLAIM, claim) is claim)
        self._child, self._pid = child, original_pid
        self._input, self._output = child.stdin, child.stdout
        self._seal, self._run, self._scope, self._current = seal, run, scope, current
        self._process, self._thread = os.getpid(), current_thread()
        self._ready = self._result = self._exit_code = None
        self._read_attempted = False
        self._authority_wire, self._sequence = authority_wire, 0
        pidfd = None
        pinned = False
        try:
            self._tx = retirement._pipe(self._input, writable=True)
            self._rx = retirement._pipe(self._output, writable=False)
            _require(self._tx[1:] != self._rx[1:])
            pidfd = self._pidfd = os.pidfd_open(original_pid)
            self._stamp = retirement._file_id(pidfd)
            _require(self._wait(peek=True) is None)
            for fd in (self._tx[0], self._rx[0]):
                os.set_blocking(fd, False)
            self._readable = select.poll()
            self._readable.register(self._rx[0], select.POLLIN)
            pinned = True
        except (OSError, ValueError):
            raise CustodyError() from None
        finally:
            if not pinned and pidfd is not None:
                os.close(pidfd)

    @property
    def pidfd(self):
        """Kept for the original supervisor even after a retained outcome."""
        return self._pidfd

    @property
    def exit_code(self):
        """Our exact consumed kernel status, not proof of durable publication."""
        return self._exit_code

    def _on_owner_thread(self):
        return os.getpid() == self._process and current_thread() is self._thread

    def _wait(self, *, peek):
        _require(self._child.pid == self._pid and self._child.returncode is None)
        return retirement._wait_pidfd(self._pidfd, self._stamp, self._pid, peek=peek)

    def _check_outer(self, deadline):
        retirement._remaining(deadline)
        fence_until = min(deadline, monotonic() + fence._MAX_SECONDS)
        _require(self._on_owner_thread() and self._current(fence_until) is self._scope)
        self._check_handles(deadline)

    def _check_handles(self, deadline):
        _require(
            self._child.pid == self._pid
            and self._child.returncode == self._exit_code
            and self._child.stdin is self._input
            and self._child.stdout is self._output
            and retirement._pipe(self._input, writable=True) == self._tx
            and retirement._pipe(self._output, writable=False) == self._rx
            and not any(os.get_blocking(fd) for fd in (self._tx[0], self._rx[0]))
            and signal.getsignal(signal.SIGPIPE) == signal.SIG_IGN
        )
        retirement._remaining(deadline)

    def _observe_borrow(self, ready, deadline):
        """No I/O ownership transfer and no wait-status consumption."""
        self._check_handles(deadline)
        _require(
            os.getpid() == self._process
            and ready is self._ready
            and self._result is None
            and retirement._file_id(self._pidfd) == self._stamp
            and self._wait(peek=True) is None
        )
        # A fresh poll set is local to this observer, not the owner's reader.
        events = select.poll()
        events.register(self._rx[0], select.POLLIN)
        _require(not events.poll(0))
        retirement._remaining(deadline)

    def _check(self, deadline, ticket):
        self._check_outer(deadline)
        identity = None if self._ready is None else self._ready.identity
        fence_until = min(deadline, monotonic() + fence._MAX_SECONDS)
        self._run.check_exec_custody(
            deadline=fence_until, identity=identity, ticket=ticket
        )

    def _check_read(self, deadline, ticket):
        self._check(deadline, ticket)

    def _read(self, size, deadline, *, ticket=None, check_read=None):
        if check_read is None:
            check_read = self._check_read
        while True:
            if not self._authority_wire:
                check_read(deadline, ticket)
                if ticket is None:
                    _require(self._wait(peek=True) is None)
            events = retirement._poll(self._readable, deadline).get(self._rx[0], 0)
            if events:
                _require(not events & ~(select.POLLIN | select.POLLHUP))
                check_read(deadline, ticket)
                if self._authority_wire and ticket is None:
                    _require(self._wait(peek=True) is None)
                try:
                    return os.read(self._rx[0], size)
                except BlockingIOError:
                    pass

    def _authorize_request(
        self, prefix, deadline, *, ticket, authorize, check_query_read=None
    ):
        size = authority.RECORD_SIZE
        raw = bytearray(prefix)
        while len(raw) < size:
            part = self._read(
                size + 1 - len(raw),
                deadline,
                ticket=ticket,
                check_read=check_query_read,
            )
            _require(part)
            raw.extend(part)
        sequence = self._sequence + 1
        phase = authority.STARTUP if ticket is None else authority.RETIRING
        _require(raw == authority.record(authority.QUERY, phase, self._seal, sequence))
        if ticket is not None:
            _require(authorize(self._ready.identity, deadline) is ticket)
        self._grant(sequence, phase, ticket, deadline)

    def _grant(self, sequence, phase, ticket, deadline):
        # A query is never evidence. Recheck the independent original scope,
        # lock/phase/baseline and owned exec immediately before every grant.
        self._check(deadline, ticket)
        self._write_grant(sequence, phase, deadline)

    def _write_grant(self, sequence, phase, deadline):
        _require(self._wait(peek=True) is None and not self._readable.poll(0))
        grant = authority.record(authority.GRANT, phase, self._seal, sequence)
        retirement._remaining(deadline)
        _require(os.write(self._tx[0], grant) == len(grant))
        self._sequence = sequence

    def _authority_prefix(
        self, deadline, *, ticket=None, authorize=None, check_query_read=None
    ):
        initial = self._sequence
        while True:
            prefix = self._read(1, deadline, ticket=ticket, check_read=check_query_read)
            if prefix != authority.QUERY[:1]:
                if check_query_read is not None:
                    self._check_read(deadline, ticket)
                required = 2 if ticket is None else 1
                _require(self._sequence - initial >= required)
                return prefix
            self._authorize_request(
                prefix,
                deadline,
                ticket=ticket,
                authorize=authorize,
                check_query_read=check_query_read,
            )

    def _ready_frame(self, raw):
        value = named_native_json(raw[:-1])
        _require(
            type(value) is dict
            and value.keys() == {"protocol", "seal", "endpoint", "native"}
            and value["protocol"] == self._ready_protocol
            and value["seal"] == self._seal.hex()
        )
        endpoint, native = value["endpoint"], value["native"]
        _require(type(endpoint) is dict and endpoint.keys() == {"url", "password"})
        url, password = endpoint["url"], endpoint["password"]
        _require(
            url == f"http://127.0.0.1:{named_native_port(url)}"
            and type(password) is str
            and startup._PASSWORD.fullmatch(password) is not None
            and type(native) is dict
            and native.keys() == {"version", "pid", "urls"}
            and startup.is_studio_version(native["version"])
            and native["urls"] == [url]
            and type(native["pid"]) is int
            and 0 < native["pid"] <= 2**31 - 1
        )
        original = self._run._target
        identity = GuestOwnerIdentity(
            original.workspace_id,
            original.generation,
            original.container_id,
            original.started_at,
            url,
            native["pid"],
            native["version"],
        )
        return Ready(identity, password)

    def ready(self, *, deadline):
        """Read one private resident readiness record; never poll the Popen."""
        if (
            not self._on_owner_thread()
            or self._read_attempted
            or self._result is not None
        ):
            return None
        self._read_attempted = True
        try:
            # An old liveness proof cannot adopt this new resident protocol.
            _require(startup._deadline_valid(deadline) and self._run._identity is None)
            raw = bytearray()
            if self._authority_wire:
                self._check(deadline, None)
                _require(self._wait(peek=True) is None and not self._readable.poll(0))
                boot = authority.BOOT + self._seal
                _require(os.write(self._tx[0], boot) == len(boot))
                raw.extend(self._authority_prefix(deadline))
                _require(raw == b"{")
            while b"\n" not in raw:
                _require(len(raw) < entry._ATOMIC_LIMIT)
                data = self._read(entry._ATOMIC_LIMIT + 1 - len(raw), deadline)
                _require(data)
                raw.extend(data)
            _require(
                len(raw) <= entry._ATOMIC_LIMIT
                and raw.endswith(b"\n")
                and raw.count(b"\n") == 1
            )
            observed = self._ready_frame(raw)
            self._check(deadline, None)
            _require(self._wait(peek=True) is None and not self._readable.poll(0))
            retirement._remaining(deadline)
            self._ready = observed
        except KeyboardInterrupt:
            if self._preserve_ready_interrupt:
                raise
            return None
        except Exception:
            return None
        return self._ready

    def retire(self, ticket, *, deadline, authorize):
        """One independently authorized request and exact original receipt/reap."""
        if not self._on_owner_thread():
            return Result.RETAIN_ORIGINAL
        if self._result is not None:
            return self._result
        self._result = Result.RETAIN_ORIGINAL
        try:
            _require(
                self._ready is not None
                and ticket is not None
                and callable(authorize)
                and type(deadline) in (int, float)
                and 0 < deadline - monotonic() <= retirement._MAX_SECONDS
            )
            # The original pending durable ticket is necessary, not permission
            # to retire. The caller verifies settlement/history and holder drain.
            self._check(deadline, ticket)
            _require(authorize(self._ready.identity, deadline) is ticket)
            self._check(deadline, ticket)
            _require(self._wait(peek=True) is None and not self._readable.poll(0))
            retirement._remaining(deadline)
            request = wire._RETIRE + self._seal
            _require(os.write(self._tx[0], request) == len(request))  # No retry.

            expected = wire._REAPED + self._seal
            if self._authority_wire:
                prefix = self._authority_prefix(
                    deadline, ticket=ticket, authorize=authorize
                )
                _require(prefix == expected[:1])
                expected = expected[1:]
            while expected:
                chunk = self._read(len(expected), deadline, ticket=ticket)
                _require(chunk and expected.startswith(chunk))
                expected = expected[len(chunk) :]
            _require(self._read(1, deadline, ticket=ticket) == b"")
            exited = select.poll()
            exited.register(self._pidfd, select.POLLIN)
            while True:
                self._check(deadline, ticket)
                code = self._wait(peek=True)
                if code is not None:
                    _require(code == 0)
                    break
                retirement._poll(exited, deadline)
            self._check(deadline, ticket)
            _require(self._wait(peek=False) == 0)
            self._child.returncode = self._exit_code = 0

            def verify_receipt(until):
                # The durable writer checks its phase again around this
                # witness. Do not query legacy liveness after an exact reap.
                self._check_outer(until)
                return ticket

            self._run.record_retirement(
                ticket, verify=verify_receipt, deadline=deadline
            )
            self._result = Result.RECEIPT_RECORDED
        except (KeyboardInterrupt, Exception):
            pass
        return self._result

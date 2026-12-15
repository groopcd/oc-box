"""Private synchronous authority checks on the original resident pipe pair."""

import os
import select
from threading import current_thread
from time import monotonic

if __package__:
    from . import web_studio_guest_native_entry as entry
    from . import web_studio_guest_native_retirement as retirement
else:
    import web_studio_guest_native_entry as entry
    import web_studio_guest_native_retirement as retirement


BOOT = b"\xb0OGA\x01"
QUERY = b"\xb1OGA\x01"
GRANT = b"\xb2OGA\x01"
STARTUP = b"S"
SETTLING = b"H"
RETIRING = b"R"
SEAL_SIZE = 16
RECORD_SIZE = len(QUERY) + 1 + SEAL_SIZE + 4
MAX_SEQUENCE = 4096


class AuthorityError(ValueError):
    def __init__(self):
        super().__init__("The original resident authority could not be verified.")


def _require(ok):
    if not ok:
        raise AuthorityError()


def record(kind, phase, seal, sequence):
    _require(
        kind in (QUERY, GRANT)
        and phase in (STARTUP, SETTLING, RETIRING)
        and type(seal) is bytes
        and len(seal) == SEAL_SIZE
        and type(sequence) is int
        and 1 <= sequence <= MAX_SEQUENCE
    )
    return kind + phase + seal + sequence.to_bytes(4, "big")


class GuestAuthority:
    """Guest half of the checked authority wire, not a process launcher.

    Only the pinned supervisor may use these original private pipe ends.
    The seal and sequence correlate synchronous checks; they do not prove
    the host's runtime or durable state. The host checks those independently
    before sending each grant. No cached grant survives a checkpoint.
    """

    def __init__(self, source, sink):
        self._source, self._sink = source, sink
        self._rx = retirement._pipe(source, writable=False)
        self._tx = retirement._pipe(sink, writable=True)
        _require(self._rx[1:] != self._tx[1:])
        for fd in (self._rx[0], self._tx[0]):
            os.set_blocking(fd, False)
        self._poller = select.poll()
        self._poller.register(self._rx[0], select.POLLIN)
        self._poller.register(self._tx[0], 0)
        self._pid, self._thread = os.getpid(), current_thread()
        self._startup, self._retirement = object(), object()
        self._held = self._identity = self._seal = None
        self._sequence = 0
        self._attempted = self._spawn_checked = self._lost = self._interrupted = False

    def _events(self, deadline, *, wait=False):
        retirement._remaining(deadline)
        _require(
            os.getpid() == self._pid
            and current_thread() is self._thread
            and not self._lost
            and not self._interrupted
            and retirement._pipe(self._source, writable=False) == self._rx
            and retirement._pipe(self._sink, writable=True) == self._tx
            and not any(os.get_blocking(fd) for fd in (self._rx[0], self._tx[0]))
        )
        events = (
            retirement._poll(self._poller, deadline)
            if wait
            else dict(self._poller.poll(0))
        )
        retirement._remaining(deadline)
        rx, tx = events.get(self._rx[0], 0), events.get(self._tx[0], 0)
        _require(tx == 0 and rx in (0, select.POLLIN))
        return rx == select.POLLIN

    def _read(self, size, deadline):
        data = bytearray()
        while len(data) < size:
            if not self._events(deadline, wait=True):
                continue
            try:
                chunk = os.read(self._rx[0], size + 1 - len(data))
            except BlockingIOError:
                continue
            _require(chunk)
            data.extend(chunk)
        _require(len(data) == size and not self._events(deadline))
        return bytes(data)

    def _ask(self, phase, scope, deadline):
        try:
            _require(not self._events(deadline))
            self._sequence += 1
            raw = record(QUERY, phase, self._seal, self._sequence)
            _require(os.write(self._tx[0], raw) == len(raw))
            expected = record(GRANT, phase, self._seal, self._sequence)
            _require(self._read(len(expected), deadline) == expected)
            return scope
        except (KeyboardInterrupt, Exception):
            self._lost = True
            return None

    def begin(self, *, deadline):
        """One checked startup admission before the supervisor may spawn."""
        if self._attempted:
            return False
        self._attempted = True
        try:
            _require(entry.startup._deadline_valid(deadline))
            raw = self._read(len(BOOT) + SEAL_SIZE, deadline)
            _require(raw.startswith(BOOT))
            self._seal = raw[len(BOOT) :]
            return self._ask(STARTUP, self._startup, deadline) is self._startup
        except (KeyboardInterrupt, Exception):
            self._lost = True
            return False

    def _startup_current(self, deadline):
        if self._identity is not None:
            # The entry rechecks the original native child during handoff.
            # That check now needs the *later* grant, never a startup replay.
            if self._retirement_current(self._identity, deadline) is self._retirement:
                return self._startup
            return None
        return self._ask(STARTUP, self._startup, deadline)

    def before_spawn(self, *, deadline):
        """One fresh check after preparation and before the fixed spawn."""
        _require(self._sequence == 1 and not self._spawn_checked and not self._lost)
        self._spawn_checked = True
        return self._ask(STARTUP, self._startup, deadline) is self._startup

    def _retirement_current(self, identity, deadline):
        if self._identity is not None and identity is self._identity:
            return self._ask(RETIRING, self._retirement, deadline)
        return None

    def adopt(self, child, *, binary, stderr_fd, password, deadline):
        """Attach the existing entry to the already retained direct child."""
        _require(
            self._sequence == (2 if self._spawn_checked else 1)
            and not self._lost
            and self._held is None
        )
        _require(not self._events(deadline))
        self._held = entry.ResidentGuestEntry(
            child,
            self._source,
            self._sink,
            binary=binary,
            stderr_fd=stderr_fd,
            password=password,
            seal=self._seal,
            startup_scope=self._startup,
            current_startup=self._startup_current,
            retirement_scope=self._retirement,
            current_retirement=self._retirement_current,
        )
        if self._held.ready(deadline=deadline) is entry.Readiness.WRITTEN_WITHOUT_ACK:
            self._identity = self._held._startup.identity
            return self._held
        self._lost = True
        return None

    def wait_for_retirement(self):
        """Wait without spending the retirement budget or interpreting EOF."""
        _require(self._identity is not None)
        while not self._events(monotonic() + 1):
            self._poller.poll(250)  # No reads; recheck hangup and deferred SIGINT.

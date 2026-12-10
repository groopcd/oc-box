"""Private connected-socket handoff from the original Terminal supervisor."""

from contextlib import contextmanager, ExitStack
import ctypes
import os
import re
import secrets
import select
import signal
import socket
from struct import Struct
from threading import Lock, current_thread, main_thread
from time import monotonic, monotonic_ns

if __package__:
    from .web_studio_guest_resident_authority import SEAL_SIZE
    from . import web_studio_guest_terminal_peer as native
else:
    from web_studio_guest_resident_authority import SEAL_SIZE
    import web_studio_guest_terminal_peer as native


_FRAME = Struct(f"!4s{SEAL_SIZE}sQ16sQ")
_CRED = Struct("=iII")
_FD = Struct("=i")
_SECOND = 1_000_000_000
_WINDOW = 10
_SO_PASSPIDFD = getattr(socket, "SO_PASSPIDFD", 76)
_SCM_PIDFD = getattr(socket, "SCM_PIDFD", 4)
_PIDFS_MAGIC = 0x50494446


class TerminalLoanError(ValueError):
    def __init__(self):
        super().__init__(
            "The original Studio Terminal socket loan could not be verified."
        )


def _require(ok):
    if not ok:
        raise TerminalLoanError()


def _deadline(until):
    remaining = until - monotonic_ns()
    _require(0 < remaining <= _WINDOW * _SECOND)
    return remaining / _SECOND


def _pack(tag, seal, serial, nonce, until):
    return _FRAME.pack(tag, seal, serial, nonce, until)


def _seal(seal):
    _require(type(seal) is bytes and len(seal) == SEAL_SIZE and any(seal))


def _pin_pidfd(fd):
    _require(type(fd) is int and fd >= 3 and not os.get_inheritable(fd))
    # Older anon-inode pidfds cannot be compared by inode. Both endpoints
    # need an exact task pin even when the sender's numeric PID translates to 0.
    fields = (ctypes.c_long * 64)()
    fstatfs = ctypes.CDLL(None, use_errno=True).fstatfs
    _require(
        fstatfs(ctypes.c_int(fd), ctypes.byref(fields)) == 0
        and fields[0] == _PIDFS_MAGIC
    )
    return os.fstat(fd)


def private_pair():
    """Allocate before launching the sibling; pass only its designated end."""
    host, owner = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        owner.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        owner.setsockopt(socket.SOL_SOCKET, _SO_PASSPIDFD, 1)
        host.setblocking(False)
        owner.setblocking(False)
    except BaseException:
        host.close()
        owner.close()
        raise
    return host, owner


def _endpoint(endpoint, *, receive_credentials=True, peer_may_autobind=False):
    # Linux may autobind on the first send with SO_PASSCRED. Validate
    # anonymity at adoption, before either side starts the exchange.
    _require(
        type(endpoint) is socket.socket
        and endpoint.family == socket.AF_UNIX
        and endpoint.type == socket.SOCK_SEQPACKET
        and endpoint.getsockname() == ""
        and (
            endpoint.getpeername() == ""
            or (
                peer_may_autobind
                and type(endpoint.getpeername()) is bytes
                and re.fullmatch(rb"\x00[0-9a-f]{5}", endpoint.getpeername())
            )
        )
        and endpoint.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED)
        == receive_credentials
        and endpoint.getsockopt(socket.SOL_SOCKET, _SO_PASSPIDFD) == receive_credentials
        and endpoint.fileno() >= 3
        and not os.get_inheritable(endpoint.fileno())
        and not os.get_blocking(endpoint.fileno())
    )


def _send(endpoint, frame, until, stream=None):
    _deadline(until)
    controls = (
        []
        if stream is None
        else [(socket.SOL_SOCKET, socket.SCM_RIGHTS, _FD.pack(stream.fileno()))]
    )
    _require(endpoint.sendmsg([frame], controls, socket.MSG_DONTWAIT) == len(frame))


@contextmanager
def _defer_interrupt():
    """Finish a short custody change before replaying a foreground Ctrl-C."""
    handler = signal.getsignal(signal.SIGINT)
    if current_thread() is not main_thread() or not callable(handler):
        yield
        return
    pending = []

    def remember(number, frame):
        if not pending:
            pending.append((number, frame))

    try:
        signal.signal(signal.SIGINT, remember)
        yield
    finally:
        signal.signal(signal.SIGINT, handler)
        if pending:
            handler(*pending[0])


def _receive(endpoint, until, sender, *, watch, into=None):
    poller = select.poll()
    poller.register(endpoint, select.POLLIN)
    poller.register(watch, select.POLLIN)
    ready = poller.poll(max(1, int(_deadline(until) * 1000)))
    _deadline(until)
    _require(ready == [(endpoint.fileno(), select.POLLIN)])
    # Defer through cleanup as well as registration. Otherwise SIGINT can
    # land after ExitStack has popped a raw-fd callback but before it closes.
    with _defer_interrupt(), ExitStack() as cleanup:
        body, controls, flags, _ = endpoint.recvmsg(
            _FRAME.size + 1,
            socket.CMSG_SPACE(_CRED.size) + 2 * socket.CMSG_SPACE(_FD.size),
            socket.MSG_DONTWAIT | socket.MSG_CMSG_CLOEXEC,
        )
        credentials, descriptors, pidfds = [], [], []
        unexpected = False
        for level, kind, data in controls:
            if level == socket.SOL_SOCKET and kind in (socket.SCM_RIGHTS, _SCM_PIDFD):
                whole = len(data) // _FD.size * _FD.size
                for (fd,) in _FD.iter_unpack(data[:whole]):
                    cleanup.callback(os.close, fd)
                    (pidfds if kind == _SCM_PIDFD else descriptors).append(fd)
                unexpected |= whole != len(data)
            elif (level, kind) == (socket.SOL_SOCKET, socket.SCM_CREDENTIALS):
                credentials.append(data)
            else:
                unexpected = True
        _require(
            len(body) == _FRAME.size
            and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
            and credentials == [sender]
            and len(pidfds) == 1
            and os.path.samestat(_pin_pidfd(pidfds[0]), os.fstat(watch))
            and len(descriptors) == int(into is not None)
            and not unexpected
        )
        if not descriptors:
            return body
        (fd,) = descriptors
        _require(fd >= 3 and not os.get_inheritable(fd))
        # Duplicate once, then close the received fd before yielding the
        # independently owned descriptor. Do not leave a second socket alias.
        duplicate = os.dup(fd)
        try:
            stream = socket.socket(fileno=duplicate)
        except BaseException:
            os.close(duplicate)
            raise
        into.enter_context(stream)
        return body, stream


def _quiet(endpoint, pidfd=None):
    poller = select.poll()
    poller.register(endpoint, select.POLLIN)
    if pidfd is not None:
        poller.register(pidfd, select.POLLIN)
    _require(not poller.poll(0))


class OwnerSocketClient:
    """One serialized host channel, bound to a retained exact sibling pidfd."""

    def __init__(self, endpoint, *, pid, pidfd, uid, gid, seal, port, deadline):
        watch = None
        try:
            _endpoint(endpoint, receive_credentials=False)
            _seal(seal)
            _require(
                type(pid) is int
                and pid > 1
                and type(pidfd) is int
                and pidfd >= 3
                and not os.get_inheritable(pidfd)
                and type(port) is int
                and 0 < port <= 65535
            )
            _require(type(deadline) in (int, float))
            until = int(deadline * _SECOND)
            _deadline(until)
            watch = os.dup(pidfd)
            _pin_pidfd(watch)
            with open(f"/proc/thread-self/fdinfo/{watch}", "rb") as source:
                rows = source.read(4097)
            _require(
                len(rows) <= 4096
                and re.findall(rb"^Pid:\t([0-9]+)$", rows, re.M)
                == [str(pid).encode("ascii")]
            )
            self._sender = _CRED.pack(pid, uid, gid)
            _quiet(endpoint, watch)
            endpoint.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            endpoint.setsockopt(socket.SOL_SOCKET, _SO_PASSPIDFD, 1)
            _send(endpoint, _pack(b"TSH1", seal, 0, bytes(16), until), until)
            reply = _receive(endpoint, until, self._sender, watch=watch)
            _require(reply == _pack(b"TSR1", seal, 0, bytes(16), until))
            _quiet(endpoint, watch)
        except BaseException as error:
            if watch is not None:
                os.close(watch)
            if type(endpoint) is socket.socket:
                endpoint.close()
            if not isinstance(error, Exception):
                raise
            raise TerminalLoanError() from None
        self._wire, self._pidfd, self._seal, self._port = endpoint, watch, seal, port
        self._process = os.getpid()
        self._lock = Lock()
        self._serial = 0
        self._fenced = self._closed = self._close_failed = False

    def take(self, *, deadline, into):
        """Return the verified socket with its cleanup in the caller's stack."""
        _require(type(into) is ExitStack)
        _require(
            type(deadline) in (int, float) and 0 < deadline - monotonic() <= _WINDOW
        )
        _require(self._process == os.getpid())
        remaining = deadline - monotonic()
        _require(remaining > 0)
        acquired = False
        attempted = False
        stream = None
        try:
            with _defer_interrupt():
                acquired = self._lock.acquire(timeout=remaining)
            _require(acquired)
            _require(not self._closed and not self._fenced)
            until = int(deadline * _SECOND)
            # A waiter that expires without issuing a request has not
            # spent any step or made the shared channel uncertain.
            _deadline(until)
            nonce = secrets.token_bytes(16)
            attempted = True
            self._serial += 1
            wire, pidfd = self._wire, self._pidfd
            _quiet(wire, pidfd)
            _send(wire, _pack(b"TSQ1", self._seal, self._serial, nonce, until), until)
            with ExitStack() as held:
                frame, stream = _receive(
                    wire, until, self._sender, into=held, watch=pidfd
                )
                _require(
                    frame == _pack(b"TSL1", self._seal, self._serial, nonce, until)
                )
                _require(
                    stream.family == socket.AF_INET
                    and stream.type == socket.SOCK_STREAM
                    and stream.getpeername() == ("127.0.0.1", self._port)
                    and stream.getsockname()[0] == "127.0.0.1"
                )
                final = _receive(wire, until, self._sender, watch=pidfd)
                _require(
                    final == _pack(b"TSC1", self._seal, self._serial, nonce, until)
                )
                _quiet(wire, pidfd)
                _deadline(until)
                with _defer_interrupt():
                    into.enter_context(stream)
                    held.pop_all()
                return stream
        except (OSError, ValueError, OverflowError):
            if attempted:
                self._close_failed_transfer(stream)
            raise TerminalLoanError() from None
        except BaseException:
            if attempted:
                self._close_failed_transfer(stream)
            raise
        finally:
            if acquired:
                self._lock.release()

    def _close_failed_transfer(self, stream):
        with _defer_interrupt():
            try:
                if stream is not None:
                    stream.close()
            finally:
                self._close()

    def fence_for_exit(self):
        """Stop loans after counted host drain; keep custody alive for EXIT."""
        _require(self._process == os.getpid() and current_thread() is main_thread())
        with _defer_interrupt():
            _require(self._lock.acquire(blocking=False))
            try:
                _require(not self._closed and not self._fenced and self._serial > 0)
                _quiet(self._wire, self._pidfd)
                self._fenced = True
            finally:
                self._lock.release()

    def check_before_bind(self):
        _require(self._process == os.getpid() and current_thread() is main_thread())
        with _defer_interrupt():
            _require(self._lock.acquire(blocking=False))
            try:
                _require(not self._closed and not self._fenced and not self._serial)
                _quiet(self._wire, self._pidfd)
            finally:
                self._lock.release()

    def close(self):
        _require(self._process == os.getpid())
        with _defer_interrupt():
            with self._lock:
                self._close()

    def _close(self):
        _require(not self._close_failed)
        if not self._closed:
            with _defer_interrupt():
                try:
                    try:
                        self._wire.close()
                    finally:
                        os.close(self._pidfd)
                except OSError:
                    self._close_failed = True
                    raise TerminalLoanError() from None
                finally:
                    # Linux has already released the descriptor number
                    # if close(2) reports EINTR or a late I/O error.
                    self._pidfd = None
                    self._closed = True


class OwnerSocketServer:
    """Run on the original supervisor thread; never accept endpoint selectors."""

    def __init__(
        self,
        endpoint,
        peer,
        *,
        host_pid,
        host_pidfd,
        host_uid,
        host_gid,
        seal,
        deadline,
    ):
        watch = None
        try:
            _endpoint(endpoint, peer_may_autobind=True)
            _seal(seal)
            _require(type(peer) is native._OriginalTerminalPeer)
            # The issuer passes its retained host pidfd before any child can
            # run workspace code. A sibling may see PID 0 in SCM_CREDENTIALS;
            # the kernel-supplied pidfs identity still names the real sender.
            _pin_pidfd(host_pidfd)
            watch = os.dup(host_pidfd)
            self._sender = _CRED.pack(host_pid, host_uid, host_gid)
            _require(type(deadline) in (int, float))
            bound = int(deadline * _SECOND)
            raw = _receive(endpoint, bound, self._sender, watch=watch)
            tag, admitted, serial, nonce, until = _FRAME.unpack(raw)
            cutoff = min(until, bound)
            _deadline(cutoff)
            _require(
                tag == b"TSH1"
                and admitted == seal
                and serial == 0
                and nonce == bytes(16)
            )
            _quiet(endpoint)
            _send(endpoint, _pack(b"TSR1", seal, 0, nonce, until), cutoff)
        except BaseException as error:
            if watch is not None:
                os.close(watch)
            if type(endpoint) is socket.socket:
                endpoint.close()
            if not isinstance(error, Exception):
                raise
            raise TerminalLoanError() from None
        self._wire, self._peer, self._seal = endpoint, peer, seal
        self._pidfd = watch
        self._owner = os.getpid(), current_thread()
        self._serial = 0
        self._fenced = False

    def serve_next(self, *, deadline, current=None):
        """Process one available request under the retained carrier's budget."""
        _require(
            self._owner == (os.getpid(), current_thread())
            and not self._fenced
            and self._pidfd is not None
        )
        _require(
            type(deadline) in (int, float)
            and 0 < deadline - monotonic() <= _WINDOW
            and (current is None or callable(current))
        )
        wire, bound = self._wire, int(deadline * _SECOND)
        try:
            raw = _receive(wire, bound, self._sender, watch=self._pidfd)
            tag, seal, serial, nonce, until = _FRAME.unpack(raw)
            _require(
                tag == b"TSQ1"
                and seal == self._seal
                and serial == self._serial + 1
                and any(nonce)
            )
            cutoff = min(until, bound)
            _deadline(cutoff)
            self._serial = serial
            _quiet(wire, self._pidfd)
            until_seconds = cutoff / _SECOND
            if current is not None:
                current(until_seconds)
            with self._peer.connect(deadline=until_seconds) as stream:
                if current is not None:
                    current(until_seconds)
                _quiet(wire, self._pidfd)
                _send(wire, _pack(b"TSL1", seal, serial, nonce, until), cutoff, stream)
            # The connection context has closed its own socket before the
            # host can admit this connection to a counted worker.
            if current is not None:
                current(until_seconds)
            _quiet(wire, self._pidfd)
            _send(wire, _pack(b"TSC1", seal, serial, nonce, until), cutoff)
        except (OSError, ValueError, OverflowError):
            self.close()
            raise TerminalLoanError() from None
        except BaseException:
            self.close()
            raise

    def fileno(self):
        return self._wire.fileno()

    def fence_for_exit(self):
        """Keep validating the original channel but answer no more requests."""
        _require(
            self._owner == (os.getpid(), current_thread())
            and not self._fenced
            and self._serial > 0
        )
        self.check_exit()
        self._fenced = True

    def check_exit(self):
        _require(
            self._owner == (os.getpid(), current_thread()) and self._pidfd is not None
        )
        _quiet(self._wire, self._pidfd)

    def close(self):
        if self._pidfd is not None:
            fd, self._pidfd = self._pidfd, None
            self._wire.close()
            os.close(fd)

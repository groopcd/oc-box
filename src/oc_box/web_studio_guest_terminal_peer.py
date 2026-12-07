"""Unserved exact native TCP connector for the original prepared Terminal owner."""

import base64
from contextlib import contextmanager, ExitStack
import os
import re
import select
import signal
import socket
import stat
import subprocess
from threading import current_thread
from time import monotonic

if __package__:
    from . import web_guest_duplex_worker as duplex, web_native_pair as wire
    from . import web_studio_guest_native_startup as startup
else:
    import web_guest_duplex_worker as duplex
    import web_native_pair as wire
    import web_studio_guest_native_startup as startup


_PEEK = os.WEXITED | os.WNOHANG | os.WNOWAIT
_PATH = os.O_PATH | os.O_CLOEXEC
_MAX_HEAD = 8192
_MAX_BODY = 8192


class TerminalPeerError(ValueError):
    def __init__(self):
        super().__init__("The original Studio Terminal peer could not be verified.")


def _require(ok):
    if not ok:
        raise TerminalPeerError()


def _budget(deadline):
    _require(startup._deadline_valid(deadline))
    left = deadline - monotonic()
    _require(left > 0)
    return left


def _socket_pin(resources, selected):
    _require(selected is not None)
    path, inode = selected
    # O_PATH holds the inode without retaining a listener/connection or
    # making a second usable native socket. Match the kernel-reported tuple.
    fd = os.open(path, _PATH)
    resources.callback(os.close, fd)
    info = os.fstat(fd)
    _require(stat.S_ISSOCK(info.st_mode) and info.st_ino == inode)
    return info


def _info_reply(stream, deadline):
    def receive(size):
        stream.settimeout(_budget(deadline))
        data = stream.recv(size)
        _require(data)
        return data

    separator = b"\r\n\r\n"
    pending = bytearray()
    while (boundary := pending.find(separator)) < 0:
        room = _MAX_HEAD - len(pending)
        _require(room > 0)
        pending.extend(receive(min(4096, room)))
    split = boundary + len(separator)
    head = bytes(pending[:split])
    status, headers, _ = wire._reply(head)
    lengths = headers.get("content-length", [])
    _require(
        head.startswith(b"HTTP/1.1 ")
        and status == 200
        and headers.get("connection") == ["keep-alive"]
        and len(lengths) == 1
        and re.fullmatch(r"[1-9][0-9]{0,3}", lengths[0]) is not None
        and (length := int(lengths[0])) <= _MAX_BODY
    )
    body = pending[split:]
    _require(len(body) <= length)
    while len(body) < length:
        body.extend(receive(length - len(body)))
    return wire._json_reply((status, headers, bytes(body)))


class _OriginalTerminalPeer:
    def __init__(self, resources, child, identity, executable, password, deadline):
        _budget(deadline)
        _require(
            type(child) is subprocess.Popen
            and type(identity) is startup.NativeIdentity
            and type(identity.pid) is int
            and identity.pid == child.pid > 1
            and identity.version == startup.GUEST_OWNER_VERSION
            and type(executable) is int
            and executable >= 3
            and not os.get_inheritable(executable)
            and type(password) is str
            and startup._PASSWORD.fullmatch(password) is not None
        )
        port = startup.named_native_port(identity.url)
        authority = f"127.0.0.1:{port}"
        _require(identity.url == f"http://{authority}")
        self._caller = os.getpid(), current_thread()
        self._child, self._identity, self._port = child, identity, port
        self._proc = f"/proc/{identity.pid}"
        self._live = True
        self._borrowing = False
        # Retain the original executable and network namespace without ever
        # entering a namespace or selecting a destination from a request.
        self._executable = os.dup(executable)
        resources.callback(os.close, self._executable)
        self._namespace = os.open(
            "/proc/thread-self/ns/net", os.O_RDONLY | os.O_CLOEXEC
        )
        resources.callback(os.close, self._namespace)
        self._check_child(deadline)
        self._listener = _socket_pin(resources, self._selected(deadline))
        self._check_socket(self._listener, deadline)
        self._check_child(deadline)
        auth = base64.b64encode(("opencode:" + password).encode("ascii"))
        self._probe = (
            duplex._INFO_REQUEST_LINE
            + f"Host: {authority}\r\n".encode("ascii")
            + b"Authorization: Basic "
            + auth
            + b"\r\nAccept: application/json\r\nAccept-Encoding: identity"
            + b"\r\nConnection: keep-alive\r\n\r\n"
        )

    def _check_child(self, deadline):
        _budget(deadline)
        pid = self._identity.pid
        namespace = os.fstat(self._namespace)
        _require(
            self._live
            and self._caller == (os.getpid(), current_thread())
            and self._child.pid == pid
            and self._child.returncode is None
            and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL
            and os.waitid(os.P_PID, pid, _PEEK) is None
            and os.path.samestat(namespace, os.stat("/proc/thread-self/ns/net"))
            and os.path.samestat(namespace, os.stat(self._proc + "/ns/net"))
            and os.path.samestat(
                os.fstat(self._executable), os.stat(self._proc + "/exe")
            )
        )

    def _selected(self, deadline, client_port=None):
        return duplex._tcp_socket_path(self._proc, self._port, client_port, deadline)

    def _check_socket(self, stamp, deadline, client_port=None):
        selected = self._selected(deadline, client_port)
        _require(
            selected is not None
            and selected[1] == stamp.st_ino
            and os.path.samestat(stamp, os.stat(selected[0]))
        )

    def _open(self, resources, deadline):
        self._check_child(deadline)
        self._check_socket(self._listener, deadline)
        stream = resources.enter_context(
            socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        )
        _require(stream.fileno() >= 3 and not os.get_inheritable(stream.fileno()))
        stream.settimeout(_budget(deadline))
        stream.connect(("127.0.0.1", self._port))
        self._check_child(deadline)
        # For TCP_DEFER_ACCEPT the existing verifier may send one incomplete,
        # credential-free byte. Require the exact accepted socket before
        # transmitting any more bytes, including the native credential.
        primed = duplex._original_peer(stream, self._identity.pid, deadline)
        client_port = stream.getsockname()[1]
        accepted = _socket_pin(resources, self._selected(deadline, client_port))
        self._check_socket(self._listener, deadline)
        self._check_socket(accepted, deadline, client_port)
        self._check_child(deadline)
        stream.settimeout(_budget(deadline))
        stream.sendall(self._probe[int(primed) :])
        info = startup.named_native_info(
            _info_reply(stream, deadline), self._identity.version, self._identity.url
        )
        pending = select.poll()
        pending.register(stream, select.POLLIN)
        self._check_socket(accepted, deadline, client_port)
        self._check_socket(self._listener, deadline)
        self._check_child(deadline)
        _require(info["pid"] == self._identity.pid and not pending.poll(0))
        _budget(deadline)
        return stream

    @contextmanager
    def connect(self, *, deadline):
        """Borrow one authenticated stream; no proxy, retry, or fallback."""
        _require(
            self._live
            and self._caller == (os.getpid(), current_thread())
            and not self._borrowing
        )
        self._borrowing = True
        with ExitStack() as resources:
            try:
                try:
                    stream = self._open(resources, deadline)
                except (OSError, ValueError, OverflowError, RecursionError):
                    raise TerminalPeerError() from None
                yield stream
            except BaseException:
                self._live = False
                self._probe = None
                raise
            finally:
                self._borrowing = False


@contextmanager
def pin_original_peer(child, identity, executable, password, *, deadline):
    """For the same supervisor that retains (and is the sole reaper of) child.

    This is the transport for a separately enforced pre-pair boundary. It
    connects from the original child's network namespace, never via a guest
    exec. The caller supplies the already verified launch executable and
    must independently qualify namespace isolation, Linux procfs, startup and
    creator exclusion through BIND. The borrowed socket stays in the trusted
    scope; its user owns request admission, I/O deadlines, and any handoff.
    """
    with ExitStack() as resources:
        try:
            peer = _OriginalTerminalPeer(
                resources, child, identity, executable, password, deadline
            )
        except (OSError, ValueError, OverflowError):
            raise TerminalPeerError() from None
        try:
            yield peer
        finally:
            peer._live = False
            peer._probe = None

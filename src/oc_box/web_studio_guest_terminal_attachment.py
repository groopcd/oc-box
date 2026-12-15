"""Run the original minted Terminal client on a single verified socket loan."""

import base64
from contextlib import contextmanager, ExitStack
from math import ceil
import os
from pathlib import Path
import re
import select
import socket
import sys
from time import monotonic
from urllib.parse import parse_qs, urlparse

if __package__:
    from . import session_terminal
    from . import web_studio_guest_terminal_peer as peer
else:
    import session_terminal
    import web_studio_guest_terminal_peer as peer


_BOOTSTRAP = """\
import sys
sys.path.insert(0, sys.argv[1])
from importlib import import_module
sys.exit(import_module(sys.argv[2])._child(sys.argv[3:]))
"""
_SECRET = re.compile(rb"[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]")
_GONE = select.POLLERR | select.POLLHUP | select.POLLNVAL
_MAX_START = 5
_require = peer._require


class _RevocableSocket:
    """Keep socket IO interruptible by loss of the original local PTY."""

    def __init__(self, stream, deadline):
        _require(os.isatty(0) and 0 < deadline - monotonic() <= _MAX_START)
        self._stream, self._deadline = stream, deadline
        self._poller = select.poll()
        self._poller.register(0, 0)  # Detect hangup without reading queued input.
        stream.setblocking(False)

    def _events(self, interest, timeout):
        self._poller.register(self._stream, interest)
        events = dict(self._poller.poll(timeout))
        if events.get(0, 0) & _GONE:
            raise BrokenPipeError()
        return events.get(self._stream.fileno(), 0)

    def quiet(self):
        _require(monotonic() < self._deadline and not self._events(select.POLLIN, 0))

    def activate(self):
        _require(monotonic() < self._deadline)
        self._events(0, 0)
        self._deadline = None

    def _ready(self, interest, deadline):
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise TimeoutError()
        events = self._events(interest, ceil(remaining * 1000))
        if not events or monotonic() >= deadline:
            raise TimeoutError()

    def fileno(self):
        return self._stream.fileno()

    def settimeout(self, _):
        # The HTTP and upgrade readers share one startup deadline. Leave
        # the socket nonblocking so the PTY can interrupt their waits.
        pass

    def recv(self, size):
        deadline = self._deadline or monotonic() + 4
        while True:
            self._ready(select.POLLIN, deadline)
            try:
                return self._stream.recv(size)
            except BlockingIOError:
                continue

    def sendall(self, data):
        deadline = self._deadline or monotonic() + 4
        pending = memoryview(data)
        while pending:
            self._ready(select.POLLOUT, deadline)
            try:
                count = self._stream.send(pending)
            except BlockingIOError:
                continue
            if count <= 0:
                raise BrokenPipeError()
            pending = pending[count:]

    def close(self):
        self._stream.close()


@contextmanager
def prepare_child(channel, attempt, password, *, deadline):
    """Hold only the authenticated socket and a bounded anonymous secret pipe."""
    terminal = attempt.terminal
    _require(
        type(password) is str
        and len(password) == 43
        and _SECRET.fullmatch(secret := password.encode("ascii"))
        and 0 < deadline - monotonic() <= _MAX_START
    )
    module = Path(__file__).resolve()
    root = module.parent.parent if __package__ else module.parent
    with ExitStack() as held:
        stream = channel.take(deadline=deadline, into=held)
        reader, writer = os.pipe2(os.O_CLOEXEC)
        try:
            try:
                _require(os.write(writer, secret) == len(secret))
            finally:
                os.close(writer)
            argv = [
                sys.executable,
                "-I",
                "-S",
                "-B",
                "-c",
                _BOOTSTRAP,
                str(root),
                __name__,
                str(stream.fileno()),
                str(reader),
                str(int(deadline * 1_000_000_000)),
                terminal.identity.endpoint,
                terminal.session_id,
                terminal.directory,
                terminal.pty_id,
                str(terminal.identity.native_pid),
                attempt.attachment_id,
                str(terminal.pty_pid),
                attempt.minted_project,
                terminal.identity.version,
            ]
            yield argv, (stream.fileno(), reader)
        finally:
            os.close(reader)


def _run_on_socket(
    stream,
    secret,
    address,
    session,
    cwd,
    pty,
    native_pid,
    attachment,
    shell_pid,
    project,
    version,
    deadline,
):
    port = peer.startup.named_native_port(address)
    _require(
        _SECRET.fullmatch(secret)
        and stream.family == socket.AF_INET
        and stream.type == socket.SOCK_STREAM
        and stream.getpeername() == ("127.0.0.1", port)
        and stream.getsockname()[0] == "127.0.0.1"
        and not os.get_inheritable(stream.fileno())
    )
    listing = f"/api/experimental/session/{session}/terminal"
    detail = f"/api/experimental/persistent-pty/{pty}"
    reads = frozenset(
        (
            "/api/info",
            f"/api/session/{session}",
            listing,
            listing + "/read",
            detail,
            detail + "/snapshot",
        )
    )
    authorization = "Basic " + base64.b64encode(b"opencode:" + secret).decode("ascii")
    headers = (
        f" HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: {authorization}"
        "\r\nAccept: application/json\r\nAccept-Encoding: identity"
        "\r\nConnection: keep-alive\r\n\r\n"
    ).encode("ascii")
    stream = _RevocableSocket(stream, deadline)
    upgraded = False

    def request(method, path):
        _require(not upgraded and method == "GET" and path in reads)
        stream.quiet()
        stream.sendall(b"GET " + path.encode("ascii") + headers)
        return peer._http_json(stream, deadline, peer._MAX_BODY, keep_alive=True)

    def upgrade(path):
        nonlocal upgraded
        route, mark, query = path.partition("?")
        _require(
            not upgraded and route == detail + "/connect" and mark and len(query) <= 256
        )
        fields = parse_qs(query, strict_parsing=True, max_num_fields=5)
        _require(
            fields.keys()
            == {"cursor", "role", "attachment_id", "takeover", "input_protocol"}
            and fields["role"] == ["controller"]
            and fields["attachment_id"] == [attachment]
            and fields["takeover"] == ["false"]
            and fields["input_protocol"] == ["1"]
            and len(fields["cursor"]) == 1
            and re.fullmatch(r"(?:0|[1-9][0-9]{0,15})", fields["cursor"][0])
            and session_terminal._native_offset(int(fields["cursor"][0]))
        )
        stream.quiet()
        upgraded = True
        websocket = session_terminal.WebSocket(
            urlparse(address),
            path,
            authorization,
            _connected=stream,
            _deadline=deadline,
        )
        stream.activate()
        return websocket

    return session_terminal.run(
        address,
        session,
        cwd,
        existing_only=True,
        resident=(pty, native_pid, attachment, shell_pid),
        minted_project=project,
        resident_version=version,
        _transport=(request, upgrade),
    )


def _child(arguments):
    try:
        (
            sock,
            key,
            until,
            address,
            session,
            cwd,
            pty,
            native,
            attach,
            shell,
            project,
            version,
        ) = arguments
        sock, key = int(sock), int(key)
        _require(
            sock >= 3
            and key >= 3
            and sock != key
            and re.fullmatch(r"[1-9][0-9]{0,19}", until)
        )
        for fd in (sock, key):
            _require(os.get_inheritable(fd))
            os.set_inheritable(fd, False)
        with socket.socket(fileno=sock) as stream:
            with os.fdopen(key, "rb") as reader:
                secret = reader.read(44)
            return _run_on_socket(
                stream,
                secret,
                address,
                session,
                cwd,
                pty,
                int(native),
                attach,
                int(shell),
                project,
                version,
                int(until) / 1_000_000_000,
            )
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return 1

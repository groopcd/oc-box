"""Run the original minted Terminal client on a single verified socket loan."""

import base64
from contextlib import contextmanager
import os
from pathlib import Path
import re
import select
import socket
import sys
from time import monotonic
from urllib.parse import urlparse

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
_require = peer._require


@contextmanager
def prepare_child(channel, attempt, password, *, deadline):
    """Hold only the authenticated socket and a bounded anonymous secret pipe."""
    terminal = attempt.terminal
    _require(
        type(password) is str
        and len(password) == 43
        and _SECRET.fullmatch(secret := password.encode("ascii"))
    )
    module = Path(__file__).resolve()
    root = module.parent.parent if __package__ else module.parent
    with channel.take(deadline=deadline) as stream:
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
    poller = select.poll()
    poller.register(stream, select.POLLIN)
    upgraded = False

    def request(method, path):
        _require(
            not upgraded and method == "GET" and path in reads and not poller.poll(0)
        )
        deadline = monotonic() + 4
        stream.settimeout(peer._budget(deadline))
        stream.sendall(b"GET " + path.encode("ascii") + headers)
        return peer._http_json(stream, deadline, peer._MAX_BODY, keep_alive=True)

    def upgrade(path):
        nonlocal upgraded
        _require(
            not upgraded
            and path.startswith(detail + "/connect?")
            and not poller.poll(0)
        )
        upgraded = True
        # session_terminal builds this exact PTY's controller URL from the
        # checked snapshot and mandates takeover=false for a resident client.
        return session_terminal.WebSocket(
            urlparse(address),
            path,
            authorization,
            _connected=stream,
            _deadline=monotonic() + 4,
        )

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
        _require(sock >= 3 and key >= 3 and sock != key)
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
            )
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return 1

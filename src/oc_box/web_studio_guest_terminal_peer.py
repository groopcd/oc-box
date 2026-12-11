"""Unserved exact native TCP connector for the original prepared Terminal owner."""

import base64
from contextlib import contextmanager, ExitStack
import json
import os
import re
import select
import signal
import socket
import stat
import subprocess
from threading import current_thread
from time import monotonic
from urllib.parse import parse_qs, urlparse

if __package__:
    from . import web_guest_duplex_worker as duplex, web_native_pair as wire
    from . import session_terminal as terminal
    from . import web_studio_guest_native_startup as startup
else:
    import web_guest_duplex_worker as duplex
    import web_native_pair as wire
    import session_terminal as terminal
    import web_studio_guest_native_startup as startup


_PEEK = os.WEXITED | os.WNOHANG | os.WNOWAIT
_PATH = os.O_PATH | os.O_CLOEXEC
_MAX_HEAD = 8192
_MAX_BODY = 8192
_PTY_ROUTE = re.compile(r"/api/experimental/persistent-pty/pty[A-Za-z0-9_-]{1,200}")
_BASH = "/usr/bin/bash"
_BASH_ARGS = ("--noprofile", "--norc", "-i")
_BASH_INPUTRC = "/etc/inputrc"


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


def _http_json(stream, deadline, limit, *, keep_alive=False):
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
        and (
            headers.get("connection") == ["keep-alive"]
            if keep_alive
            else headers.get("connection", []) in ([], ["close"], ["keep-alive"])
        )
        and len(lengths) == 1
        and re.fullmatch(r"[1-9][0-9]{0,3}", lengths[0]) is not None
        and (length := int(lengths[0])) <= limit
    )
    body = pending[split:]
    _require(len(body) <= length)
    while len(body) < length:
        body.extend(receive(length - len(body)))
    if not keep_alive:
        stream.settimeout(_budget(deadline))
        _require(stream.recv(1) == b"")
        _budget(deadline)
    return wire._json_reply((status, headers, bytes(body)))


class _OriginalTerminalPeer:
    def __init__(self, resources, child, identity, executable, password, deadline):
        _budget(deadline)
        _require(
            type(child) is subprocess.Popen
            and type(identity) is startup.NativeIdentity
            and type(identity.pid) is int
            and identity.pid == child.pid > 1
            and startup.is_studio_version(identity.version)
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
        self._creation_lane_taken = self._create_attempted = False
        self._created_terminal = None
        self._attach_attempted = False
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
        self._auth = b"Basic " + auth
        self._probe = (
            duplex._INFO_REQUEST_LINE
            + f"Host: {authority}\r\n".encode("ascii")
            + b"Authorization: "
            + self._auth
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
        # Linux /proc/<pid>/net/tcp seq_file pagination can skip an entry when
        # concurrent sockets leave ehash across 4 KiB pages; retry boundedly.
        for _ in range(4):
            selected = duplex._tcp_socket_path(
                self._proc, self._port, client_port, deadline
            )
            if selected is not None:
                return selected
        return None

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
            _http_json(stream, deadline, _MAX_BODY, keep_alive=True),
            self._identity.version,
            self._identity.url,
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
                self._probe = self._auth = None
                raise
            finally:
                self._borrowing = False

    def first_terminal_requests(self, root, cwd, *, before_dispatch=None):
        """Use only same-connection authentication for the fixed CREATE lane.

        The caller must first establish continuous creator exclusion. This
        helper bounds the wire and spends the mutation attempt before its
        first connection; it cannot certify absence of other creators.
        """
        _require(type(root) is str and re.fullmatch(r"ses[A-Za-z0-9_-]{1,125}", root))
        _require(
            type(cwd) is str
            and cwd.startswith("/")
            and len(cwd) <= 4096
            and all(part not in ("", ".", "..") for part in cwd[1:].split("/"))
            and not any(ord(char) < 32 or ord(char) == 127 for char in cwd)
        )
        _require(
            self._live
            and self._caller == (os.getpid(), current_thread())
            and not self._creation_lane_taken
            and (before_dispatch is None or callable(before_dispatch))
        )
        self._creation_lane_taken = True
        session = f"/api/session/{root}"
        create = f"/api/experimental/session/{root}/terminal"
        reads = frozenset(
            {
                "/api/info",
                "/api/session/active",
                "/api/experimental/job",
                session,
                session + "/inbox",
                create,
                create + "/read",
            }
        )
        created = None

        def request(method, path, *, deadline, max_body=_MAX_BODY):
            nonlocal created
            _require(
                self._live
                and self._caller == (os.getpid(), current_thread())
                and type(method) is str
                and type(path) is str
                and type(max_body) is int
                and 0 < max_body <= _MAX_BODY
            )
            if method == "POST":
                _require(path == create and not self._create_attempted)
                self._create_attempted = True
                # Use the placed shell view and bypass native shell lookup.
                data = {
                    "command": _BASH,
                    "args": _BASH_ARGS,
                    "cwd": cwd,
                    "title": "Terminal",
                    "env": {"INPUTRC": _BASH_INPUTRC},
                    "size": {"cols": 80, "rows": 24},
                }
            else:
                _require(
                    method == "GET"
                    and (path in reads or (created is not None and path == created))
                )
                data = None
            if method == "POST" and before_dispatch is not None:
                result = self._request(
                    method,
                    path,
                    data,
                    deadline,
                    max_body,
                    before_dispatch=before_dispatch,
                )
            else:
                result = self._request(method, path, data, deadline, max_body)
            if method == "POST":
                row = result.get("data")
                _require(
                    result.keys() == {"data"}
                    and type(row) is dict
                    and row.get("sessionID") == root
                    and row.get("cwd") == cwd
                    and row.get("status") == "running"
                    and type(pid := row.get("pid")) is int
                    and 1 < pid <= 2**31 - 1
                    and type(pty_id := row.get("id")) is str
                )
                detail = "/api/experimental/persistent-pty/" + pty_id
                _require(_PTY_ROUTE.fullmatch(detail))
                created = detail
                self._created_terminal = (root, cwd, pty_id, pid)
            return result

        return request

    def attach_first_terminal(self, attachment, project):
        """Run the original minted Terminal client with verified socket loans.

        The caller is the retained, locally approved attachment worker inside
        the same protected placement. It owns its original PTY and exit
        accounting. A broker for another process must preserve this scope;
        there is no alternate loopback route if the protected loan is lost.
        """
        _require(
            self._live
            and self._caller == (os.getpid(), current_thread())
            and self._created_terminal is not None
            and type(attachment) is str
            and re.fullmatch(r"[A-Za-z0-9_-]{24}", attachment)
            and type(project) is str
            and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", project)
            and not self._attach_attempted
        )
        self._attach_attempted = True
        root, cwd, terminal_id, shell_pid = self._created_terminal
        session = f"/api/session/{root}"
        listing = f"/api/experimental/session/{root}/terminal"
        detail = f"/api/experimental/persistent-pty/{terminal_id}"
        reads = frozenset(
            {
                "/api/info",
                session,
                listing,
                listing + "/read",
                detail,
                detail + "/snapshot",
            }
        )
        upgraded = False
        with ExitStack() as streams:

            def request(method, path):
                _require(not upgraded and method == "GET" and path in reads)
                return self._request(
                    method,
                    path,
                    None,
                    monotonic() + 4,
                    4096 if path == "/api/info" else _MAX_BODY,
                )

            def upgrade(path):
                nonlocal upgraded
                _require(not upgraded)
                route, mark, query = path.partition("?")
                _require(route == detail + "/connect" and mark and len(query) <= 256)
                expected = parse_qs(query, strict_parsing=True, max_num_fields=5)
                _require(
                    expected.keys()
                    == {"cursor", "role", "attachment_id", "takeover", "input_protocol"}
                    and expected["role"] == ["controller"]
                    and expected["attachment_id"] == [attachment]
                    and expected["takeover"] == ["false"]
                    and expected["input_protocol"] == ["1"]
                    and len(expected["cursor"]) == 1
                    and re.fullmatch(r"[0-9]{1,17}", expected["cursor"][0])
                )
                upgraded = True
                deadline = monotonic() + 4
                stream = streams.enter_context(self.connect(deadline=deadline))
                return terminal.WebSocket(
                    urlparse(self._identity.url),
                    path,
                    self._auth.decode("ascii"),
                    _connected=stream,
                    _deadline=deadline,
                )

            return terminal.run(
                self._identity.url,
                root,
                cwd,
                existing_only=True,
                resident=(terminal_id, self._identity.pid, attachment, shell_pid),
                minted_project=project,
                resident_version=self._identity.version,
                _transport=(request, upgrade),
            )

    def _request(self, method, path, data, deadline, limit, *, before_dispatch=None):
        try:
            body = (
                None
                if data is None
                else json.dumps(
                    data, ensure_ascii=True, allow_nan=False, separators=(",", ":")
                ).encode("ascii")
            )
            _require(body is None or len(body) <= _MAX_BODY)
            with self.connect(deadline=deadline) as stream:
                header = (
                    (
                        f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{self._port}\r\n"
                        "Content-Type: application/json\r\n"
                        "Accept-Encoding: identity\r\nConnection: close\r\n"
                    ).encode("ascii")
                    + b"Authorization: "
                    + self._auth
                    + b"\r\n"
                )
                packet = header + b"\r\n"
                if body is not None:
                    packet = (
                        header
                        + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                        + body
                    )
                if before_dispatch is not None:
                    before_dispatch(deadline)
                stream.settimeout(_budget(deadline))
                stream.sendall(packet)
                value = _http_json(stream, deadline, limit)
                self._check_child(deadline)
                self._check_socket(self._listener, deadline)
                return value
        except (
            OSError,
            ValueError,
            TypeError,
            OverflowError,
            RecursionError,
        ):
            raise TerminalPeerError() from None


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
            peer._probe = peer._auth = None

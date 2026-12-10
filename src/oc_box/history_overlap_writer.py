"""Pinned audited native archive service for one external CLI action.

The caller owns the destination lock, native database/path preflight, and
separately admitted CLI invocation with explicit ``--server``.
"""

import base64
import contextlib
import math
import os
import re
import secrets
import select
import signal
import socket
import subprocess
import threading
import time

if __package__:
    from . import history_reader, history_recovery, runtime_safeguard
    from .web_named_native_profile import named_native_json, named_native_port
else:
    import history_reader
    import history_recovery
    import runtime_safeguard
    from web_named_native_profile import named_native_json, named_native_port


_SERVER_INFO = "/api/info"
_MIGRATION = "/api/experimental/migration/v1"
_MAX_HEADER = 8192
_MAX_REPLY = 16384
_MAX_PROC_ROWS = 32768
_EOF_GRACE = 5
_KILL_GRACE = 2
_CATEGORIES = frozenset(
    (
        "admission",
        "binding",
        "cleanup",
        "deadline",
        "identity",
        "protocol",
        "readiness",
        "unsupported",
    )
)


class WriterRefusal(ValueError):
    """Fixed refusal only, with retirement uncertainty separate."""

    def __init__(self, category, *, operation="archive service", cleanup=False):
        assert category in _CATEGORIES
        assert operation == "archive service"
        super().__init__(f"Host history {operation} refused ({category}).")
        self.category = category
        self.history_destination_cleanup_failed = cleanup


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise WriterRefusal("deadline")
    return remaining


def _absolute(path):
    path = os.fspath(path)
    if (
        type(path) is not str
        or not path.startswith("/")
        or path.startswith("//")
        or len(os.fsencode(path)) > 4096
        or not path.isprintable()
        or os.path.normpath(path) != path
    ):
        raise WriterRefusal("binding")
    return path


def _same_dir(row):
    return (row.st_dev, row.st_ino, row.st_uid, row.st_mode)


def _readable(*fds, timeout=0):
    poll = select.poll()
    for fd in fds:
        poll.register(fd, select.POLLIN)
    return {fd for fd, _ in poll.poll(math.ceil(timeout * 1000))}


def _exact_wait(child, pidfd, deadline):
    if not _readable(pidfd, timeout=max(0, deadline - time.monotonic())):
        return False
    # Popen.wait/poll can synthesize a return code after ChildProcessError.
    # Positive proof requires an actual waitid result for this direct child.
    event = os.waitid(os.P_PIDFD, pidfd, os.WEXITED | os.WNOHANG)
    if event is None or event.si_pid != child.pid:
        return False
    if event.si_code == os.CLD_EXITED:
        child.returncode = event.si_status
    elif event.si_code in (os.CLD_KILLED, os.CLD_DUMPED):
        child.returncode = -event.si_status
    else:
        return False
    return True


@contextlib.contextmanager
def _defer_sigint():
    """Keep Ctrl-C from escaping between Popen and ownership, or during reap."""
    handler = signal.getsignal(signal.SIGINT)
    pending = []

    def remember(number, frame):
        if not pending:
            pending.append(frame)

    def deliver():
        if pending:
            handler(signal.SIGINT, pending.pop())

    if callable(handler):
        signal.signal(signal.SIGINT, remember)
    try:
        yield deliver
    finally:
        if callable(handler):
            signal.signal(signal.SIGINT, handler)


class _Child:
    def __init__(self):
        self.process = None
        self.pidfd = None

    def start(self, host, env, cwd, fd, deadline):
        _remaining(deadline)
        if runtime_safeguard._signature(os.fstat(host.fd)) != host.identity:
            raise WriterRefusal("identity")
        binary = f"/proc/{os.getpid()}/fd/{host.fd}"
        self.process = subprocess.Popen(
            [
                binary,
                "serve",
                "--stdio",
                "--hostname",
                "127.0.0.1",
                "--port",
                "0",
                "--log-level",
                "none",
            ],
            cwd=f"/proc/{os.getpid()}/fd/{fd}",
            env={**env, "PWD": cwd},
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            bufsize=0,
            start_new_session=True,
            umask=0o077,
        )
        self.pidfd = os.pidfd_open(self.process.pid)
        os.set_blocking(self.process.stdout.fileno(), False)

    def _alive(self):
        return self.pidfd is not None and not _readable(self.pidfd)

    def check(self, host, path, fd):
        proc = f"/proc/{self.process.pid}"
        if (
            not self._alive()
            or self.process.pid != os.getsid(self.process.pid)
            or self.process.pid != os.getpgid(self.process.pid)
            or runtime_safeguard._signature(os.fstat(host.fd)) != host.identity
            or runtime_safeguard._signature(os.stat(proc + "/exe")) != host.identity
            or os.readlink(proc + "/cwd") != path
            or _same_dir(os.stat(proc + "/cwd")) != _same_dir(os.fstat(fd))
            or _same_dir(os.stat(path, follow_symlinks=False))
            != _same_dir(os.fstat(fd))
        ):
            raise WriterRefusal("identity")

    def port(self, deadline):
        output = bytearray()
        stdout = self.process.stdout.fileno()
        while b"\n" not in output:
            ready = _readable(stdout, self.pidfd, timeout=_remaining(deadline))
            if stdout not in ready or self.pidfd in ready:
                raise WriterRefusal("readiness")
            chunk = os.read(stdout, 4097 - len(output))
            if not chunk or len(output) + len(chunk) > 4096:
                raise WriterRefusal("readiness")
            output.extend(chunk)
        try:
            if not output.endswith(b"\n") or output.count(b"\n") != 1:
                raise ValueError
            value = named_native_json(output[:-1])
            if type(value) is not dict or value.keys() != {"url"}:
                raise ValueError
            port = named_native_port(value["url"])
            if value["url"] != f"http://127.0.0.1:{port}":
                raise ValueError
        except (ValueError, RecursionError):
            raise WriterRefusal("readiness") from None
        return port

    def own_socket(self, port, peer_port, deadline):
        """Return the inode of the exact listener or accepted peer owned by the child."""
        proc = f"/proc/{self.process.pid}"
        local = f"0100007F:{port:04X}".encode()
        peer = f"0100007F:{peer_port:04X}".encode() if peer_port else b"00000000:0000"
        state = b"01" if peer_port else b"0A"
        matches = []
        with open(proc + "/net/tcp", "rb") as table:
            table.readline(513)
            for count in range(_MAX_PROC_ROWS + 1):
                _remaining(deadline)
                line = table.readline(513)
                if not line:
                    break
                if count == _MAX_PROC_ROWS or len(line) > 512:
                    raise WriterRefusal("identity")
                row = line.split()
                if len(row) >= 10 and row[1:4] == [local, peer, state]:
                    matches.append(row[9])
        if len(matches) != 1 or not matches[0].isdigit() or matches[0] == b"0":
            raise WriterRefusal("identity")
        target = b"socket:[" + matches[0] + b"]"
        with os.scandir(os.fsencode(proc + "/fd")) as entries:
            for count, entry in enumerate(entries):
                _remaining(deadline)
                if count >= 1024:
                    break
                try:
                    if os.readlink(entry.path) == target and self._alive():
                        return matches[0]
                except FileNotFoundError:
                    continue
        raise WriterRefusal("identity")

    def retire(self):
        if self.process is None:
            return True
        p = self.process
        try:
            alive = self._alive()
            p.stdin.close()
            # If opening the pidfd failed during startup, try only to recover
            # owned cleanup, never to turn that failure into a successful write.
            if self.pidfd is None:
                self.pidfd = os.pidfd_open(p.pid)
            if not _exact_wait(p, self.pidfd, time.monotonic() + _EOF_GRACE):
                with contextlib.suppress(ProcessLookupError):
                    signal.pidfd_send_signal(self.pidfd, signal.SIGKILL)
                _exact_wait(p, self.pidfd, time.monotonic() + _KILL_GRACE)
                return False
            if not alive or p.returncode != 0:
                return False
            # EOF with no extra byte on the direct control channel. Never claim
            # that cleanup is proven from the numeric exit status alone.
            if not _readable(p.stdout.fileno()) or os.read(p.stdout.fileno(), 1):
                return False
            try:
                os.killpg(p.pid, 0)
            except ProcessLookupError:
                return True
            return False
        except OSError:
            return False
        finally:
            p.stdin.close()
            p.stdout.close()
            if self.pidfd is not None:
                os.close(self.pidfd)
                self.pidfd = None


class _Exchange:
    """Fixed HTTP/1.1 wire; one connection, never proxy, redirect, or retry."""

    def __init__(self, stream, port, password, deadline):
        self.stream, self.port, self.deadline = stream, port, deadline
        self.authorization = b"Basic " + base64.b64encode(
            b"opencode:" + password.encode()
        )

    def send(self, data):
        self.stream.settimeout(_remaining(self.deadline))
        self.stream.sendall(data)
        _remaining(self.deadline)

    def header(self, method, path, *, authenticated=True, close=False):
        header = (
            f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n"
            f"Connection: {'close' if close else 'keep-alive'}\r\n"
        ).encode()
        if authenticated:
            header += b"Authorization: " + self.authorization + b"\r\n"
        return header + b"\r\n"

    def _read(self, size):
        self.stream.settimeout(_remaining(self.deadline))
        return self.stream.recv(size)

    def receive(self, *, close=False, max_body=_MAX_REPLY):
        head = bytearray()
        while b"\r\n\r\n" not in head:
            chunk = self._read(_MAX_HEADER - len(head))
            if not chunk:
                raise WriterRefusal("protocol")
            head.extend(chunk)
        raw, body = head.split(b"\r\n\r\n", 1)
        status_line, *lines = raw.split(b"\r\n")
        match = re.fullmatch(rb"HTTP/1\.1 ([1-5][0-9]{2}) [\x20-\x7e]+", status_line)
        headers = {}
        for line in lines:
            parsed = re.fullmatch(rb"([A-Za-z0-9-]+):[ \t]*([\x20-\x7e]+)", line)
            if not parsed:
                raise WriterRefusal("protocol")
            name, value = parsed[1].lower(), parsed[2]
            if name in headers:
                raise WriterRefusal("protocol")
            headers[name] = value
        length = headers.get(b"content-length", b"")
        if (
            not match
            or headers.keys()
            & {
                b"transfer-encoding",
                b"content-encoding",
                b"location",
                b"set-cookie",
                b"set-cookie2",
            }
            or headers.get(b"content-type") != b"application/json"
            or headers.get(b"connection", b"").lower()
            != (b"close" if close else b"keep-alive")
            or re.fullmatch(rb"[1-9][0-9]{0,7}", length) is None
            or not len(body) <= int(length) <= max_body
        ):
            raise WriterRefusal("protocol")
        size = int(length)
        while len(body) < size:
            chunk = self._read(min(65536, size - len(body)))
            if not chunk:
                raise WriterRefusal("protocol")
            body.extend(chunk)
        if close and self._read(1):
            raise WriterRefusal("protocol")
        try:
            value = named_native_json(body)
        except (ValueError, RecursionError):
            raise WriterRefusal("protocol") from None
        return int(match[1]), headers, value

    def get(self, path, *, authenticated=True):
        self.send(self.header("GET", path, authenticated=authenticated))
        return self.receive()


def _ready(exchange, child, version, tmpdir):
    code, _, info = exchange.get(_SERVER_INFO)
    if (
        code != 200
        or type(info) is not dict
        or info.keys()
        != {"version", "pid", "hostname", "urls", "paths", "capabilities"}
        or info["version"] != version
        or type(info["pid"]) is not int
        or info["pid"] != child.process.pid
        or info["hostname"] != socket.gethostname()
        or info["urls"] != [f"http://127.0.0.1:{exchange.port}"]
        or info["paths"] != {"tmp": tmpdir + "/opencode"}
        or type(info["capabilities"]) is not dict
        or info["capabilities"].keys() != {"persistentPty"}
        or info["capabilities"]["persistentPty"] is not True
    ):
        raise WriterRefusal("identity")
    code, _, migration = exchange.get(_MIGRATION)
    if code != 200 or migration != {"status": "completed"}:
        raise WriterRefusal("readiness")


def _authenticated_peer(stream, child, port, password, deadline):
    stream.settimeout(_remaining(deadline))
    stream.connect(("127.0.0.1", port))
    exchange = _Exchange(stream, port, password, deadline)
    code, headers, denied = exchange.get(_SERVER_INFO, authenticated=False)
    if (
        code != 401
        or headers.get(b"www-authenticate") != b'Basic realm="Secure Area"'
        or denied != {"_tag": "UnauthorizedError", "message": "Authentication required"}
    ):
        raise WriterRefusal("identity")
    peer = stream.getsockname()[1]
    child.own_socket(port, peer, deadline)
    return exchange, peer


def _can_pin_child():
    return (
        signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL
        and hasattr(os, "P_PIDFD")
        and hasattr(os, "pidfd_open")
        and hasattr(signal, "pidfd_send_signal")
        and threading.current_thread() is threading.main_thread()
    )


@contextlib.contextmanager
def pinned_archive_service(host, env, cwd, *, gate, deadline, version="2.4.3"):
    """Lease an audited archive service for one external native CLI action.

    The caller owns the verified ordinary archive store, the controller
    directory, and a separately admitted, bounded CLI invocation with explicit
    ``--server``. Cleanup has its own budget.
    """
    audited = history_reader.audited_disconnect(version)
    operation = "archive service"
    if (
        type(host) is not runtime_safeguard.HostBinary
        or audited is None
        or host.digest != audited[0]
        or not _can_pin_child()
    ):
        raise WriterRefusal("unsupported", operation=operation)
    if (
        type(env) is not dict
        or type(deadline) not in (int, float)
        or not math.isfinite(deadline)
        or not callable(gate)
    ):
        raise WriterRefusal("binding", operation=operation)
    deadline = min(deadline, time.monotonic() + 60)
    child = _Child()
    category = "binding"
    failure = action_failure = None
    clean = False
    try:
        _remaining(deadline)
        env = env.copy()
        if env != history_reader.fence_environment(env, version=version):
            raise WriterRefusal("binding")
        tmpdir = _absolute(env.get("TMPDIR") or "/tmp")
        cwd = _absolute(cwd)
        if os.path.basename(cwd) != "controller":
            raise WriterRefusal("binding")
        password = secrets.token_urlsafe(32)
        with history_reader._native_directory(cwd, deadline, "database-unsafe") as fd:
            if fd is None:
                raise WriterRefusal("binding")
            directory_info = os.fstat(fd)
            if directory_info.st_mode & 0o077:
                raise WriterRefusal("binding")
            directory = _same_dir(directory_info)

            def verify(listener=None):
                with history_reader._native_directory(
                    cwd, deadline, "database-unsafe"
                ) as current:
                    if current is None or _same_dir(os.fstat(current)) != directory:
                        raise WriterRefusal("identity")
                child.check(host, cwd, fd)
                inode = child.own_socket(port, None, deadline)
                if listener is not None and inode != listener:
                    raise WriterRefusal("identity")
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as stream:
                    exchange, peer = _authenticated_peer(
                        stream, child, port, password, deadline
                    )
                    _ready(exchange, child, version, tmpdir)
                    child.own_socket(port, peer, deadline)
                child.check(host, cwd, fd)
                if (
                    _same_dir(os.fstat(fd)) != directory
                    or child.own_socket(port, None, deadline) != inode
                ):
                    raise WriterRefusal("identity")
                _remaining(deadline)
                return inode

            category = "admission"
            started = False
            with _defer_sigint() as pending:
                try:
                    with gate():
                        history_reader._check_system_config()
                        child.start(
                            host,
                            {**env, "OPENCODE_PASSWORD": password},
                            cwd,
                            fd,
                            deadline,
                        )
                        started = True
                finally:
                    pending()
            if not started:
                raise WriterRefusal("admission")
            category = "readiness"
            port = child.port(deadline)
            listener = verify()
            try:
                yield {"url": f"http://127.0.0.1:{port}", "password": password}
            except Exception as exc:
                action_failure = exc
            category = "identity"
            verify(listener)
    except BaseException as exc:
        failure = exc
    finally:
        try:
            with _defer_sigint() as pending:
                clean = child.retire()
            pending()
        except Exception:
            clean = False
        except BaseException as exc:
            if history_recovery.local_cleanup_unverified(failure):
                exc.history_local_cleanup_failed = True
            failure = exc
    if failure is not None and not isinstance(failure, Exception):
        if history_recovery.local_cleanup_unverified(action_failure):
            # A deferred interrupt may replace the action exception, but
            # clean service retirement does not prove local CLI cleanup.
            failure.history_local_cleanup_failed = True
        action_failure = failure
    if action_failure is not None:
        if not clean:
            action_failure.history_destination_cleanup_failed = True
        raise action_failure
    if failure is not None or not clean:
        if isinstance(failure, WriterRefusal):
            category = failure.category
        elif (
            isinstance(failure, history_reader.Refusal)
            and failure.category == "deadline"
        ):
            category = "deadline"
        raise WriterRefusal(
            category if failure is not None else "cleanup",
            operation=operation,
            cleanup=not clean,
        ) from None

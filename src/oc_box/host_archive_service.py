"""Per-session direct-HTTP host archive writer and independent fresh reader.

Each archive update runs strictly two sequential, positively retired
``opencode serve --stdio --port 0`` servers on loopback:

1. ``S_write`` verifies ``/api/info`` and ``/api/experimental/migration/v1``,
   optionally enforces child-session refusal and deletes an existing copy when
   ``replace=True``, imports via ``POST /api/experimental/session/import``,
   and positively retires (stdin EOF -> ``waitid(P_PIDFD)`` exit 0 -> strict
   stdout EOF -> ``killpg(pid, 0)`` ``ESRCH``) before ``S_read`` starts.
2. ``S_read`` is a completely fresh server that verifies ``/api/info`` and
   ``/api/experimental/migration/v1``, reads ``GET /api/experimental/session/<id>/export``,
   and positively retires before returning the independent native projection.

This module is stdlib-only and safe to call from both the main thread and
background worker threads.
"""

import base64
import contextlib
import json
import math
import os
import re
import secrets
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
from urllib.parse import quote

if __package__:
    from . import history_reader, opencode_compat, runtime_safeguard
    from .web_named_native_profile import named_native_json, named_native_port
else:
    import history_reader
    import opencode_compat
    import runtime_safeguard
    from web_named_native_profile import named_native_json, named_native_port


_SERVER_INFO = "/api/info"
_MIGRATION = "/api/experimental/migration/v1"
_IMPORT = "/api/experimental/session/import"
_EXPORT = "/api/experimental/session/{target}/export"
_SESSION = "/api/session/{target}"
_CHILDREN = "/api/session?parentID={target}&limit=1"

_DEFAULT_MIN_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_BYTES = _DEFAULT_MIN_ARCHIVE_BYTES
MIN_DYNAMIC_ARCHIVE_BYTES = 16 * 1024 * 1024
_BASE_DYNAMIC_ARCHIVE_BYTES = 256 * 1024 * 1024
MAX_DYNAMIC_ARCHIVE_BYTES = 512 * 1024 * 1024
_DYNAMIC_RAM_DIVISOR = 8
_HIGH_DYNAMIC_RAM_DIVISOR = 16
_READBACK_HEADROOM_BYTES = 16 * 1024 * 1024
_MAX_HEADER = 8192
_MAX_REPLY = 65536
_MAX_PROC_ROWS = 32768
_EOF_GRACE = 5.0
_KILL_GRACE = 2.0
_DEFAULT_TIMEOUT = 60.0
_MAX_ARCHIVE_TIMEOUT = 300.0
_MIGRATION_POLL = 0.05

_LOOPBACK_HEX = f"{int.from_bytes(socket.inet_aton('127.0.0.1'), sys.byteorder):08X}"

CATEGORIES = frozenset(
    (
        "unsupported",
        "oversize",
        "binding",
        "admission",
        "startup",
        "identity",
        "conflict",
        "child-sessions",
        "host-content",
        "request",
        "cleanup",
        "deadline",
    )
)


def _host_mem_available_bytes():
    """Read live Linux MemAvailable in bytes, or None when unavailable."""
    try:
        with open("/proc/meminfo", "rb") as stream:
            for _ in range(128):
                line = stream.readline(256)
                if not line:
                    break
                if line.startswith(b"MemAvailable:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        value = int(parts[1])
                        unit = parts[2].lower() if len(parts) >= 3 else b"kb"
                        if unit == b"kb":
                            return value * 1024
                        if unit == b"b":
                            return value
                        if unit == b"mb":
                            return value * 1024 * 1024
                    return None
    except OSError:
        return None
    return None


def direct_archive_limit(max_bytes=None):
    """Compute the direct-HTTP archive byte bound from live host free memory.

    Uses 1/8 of live ``MemAvailable`` up to 256 MiB, and 1/16 above 256 MiB up
    to 512 MiB (clamped to ``[16 MiB, 512 MiB]``), so low/medium-RAM hosts keep
    in-memory buffers conservative while high-RAM hosts (>= 8 GiB available)
    keep 256–512 MiB sessions on the fast direct path. Falls back to
    ``MAX_ARCHIVE_BYTES`` (64 MiB) if ``/proc/meminfo`` is unavailable, and
    honors any explicitly lowered ``MAX_ARCHIVE_BYTES``.
    """
    if max_bytes is not None:
        if type(max_bytes) is not int or max_bytes < 1:
            raise DirectArchiveError("binding", operation="archive")
        return min(max_bytes, MAX_DYNAMIC_ARCHIVE_BYTES)
    configured = MAX_ARCHIVE_BYTES
    if type(configured) is not int or configured < 1:
        return _DEFAULT_MIN_ARCHIVE_BYTES
    if configured < _DEFAULT_MIN_ARCHIVE_BYTES:
        return configured
    ceiling = MAX_DYNAMIC_ARCHIVE_BYTES
    available = _host_mem_available_bytes()
    if type(available) is not int or available <= 0:
        return min(configured, ceiling)
    dynamic = available // _DYNAMIC_RAM_DIVISOR
    if dynamic > _BASE_DYNAMIC_ARCHIVE_BYTES:
        dynamic = max(
            _BASE_DYNAMIC_ARCHIVE_BYTES,
            available // _HIGH_DYNAMIC_RAM_DIVISOR,
        )
    return max(MIN_DYNAMIC_ARCHIVE_BYTES, min(ceiling, dynamic))


def scaled_archive_timeout(
    size_bytes, base=_DEFAULT_TIMEOUT, *, maximum=_MAX_ARCHIVE_TIMEOUT
):
    """Return a bounded write/import timeout scaled gently with payload size."""
    if type(maximum) not in (int, float) or not math.isfinite(maximum) or maximum <= 0:
        maximum = _MAX_ARCHIVE_TIMEOUT
    if type(base) not in (int, float) or not math.isfinite(base) or base <= 0:
        base_f = _DEFAULT_TIMEOUT
    else:
        base_f = float(base)
    cap = float(maximum)
    if type(size_bytes) not in (int, float) or size_bytes <= 0:
        return min(cap, base_f)
    if isinstance(size_bytes, float) and not math.isfinite(size_bytes):
        return min(cap, base_f)
    if base_f >= cap or size_bytes >= (cap - base_f) * (2 * 1024 * 1024):
        return cap
    return min(cap, max(base_f, base_f + size_bytes / (2 * 1024 * 1024)))


class DirectArchiveError(RuntimeError):
    """Fixed-category error only; never carries stderr, credentials, or transcripts."""

    def __init__(
        self,
        category,
        *,
        history_destination_cleanup_failed=False,
        mutated=False,
        operation="archive",
    ):
        if category not in CATEGORIES:
            raise ValueError(f"Unknown direct archive category: {category!r}")
        if operation not in ("archive", "write", "readback"):
            raise ValueError(f"Unknown direct archive operation: {operation!r}")
        self.category = category
        self.history_destination_cleanup_failed = bool(
            history_destination_cleanup_failed
        )
        self.mutated = bool(mutated)
        self.operation = operation
        super().__init__(f"Direct host history {operation} refused ({category}).")


def _remaining(deadline, *, operation="archive"):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise DirectArchiveError("deadline", operation=operation)
    return remaining


def _can_pin_child():
    return (
        signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL
        and hasattr(os, "P_PIDFD")
        and hasattr(os, "pidfd_open")
        and hasattr(signal, "pidfd_send_signal")
    )


def _valid_archive_id(archive_id):
    return (
        type(archive_id) is str
        and re.fullmatch(r"ses[A-Za-z0-9_-]{1,253}", archive_id) is not None
    )


def _absolute_dir(path, *, operation="archive"):
    try:
        raw = os.fspath(path)
    except TypeError:
        raise DirectArchiveError("binding", operation=operation) from None
    if (
        type(raw) is not str
        or not raw.startswith("/")
        or raw.startswith("//")
        or len(os.fsencode(raw)) > 4096
        or not raw.isprintable()
        or os.path.normpath(raw) != raw
    ):
        raise DirectArchiveError("binding", operation=operation)
    return raw


def _same_dir(row):
    return (row.st_dev, row.st_ino, row.st_uid, row.st_mode)


def _exe_signature(row):
    return (row.st_dev, row.st_ino, row.st_uid, row.st_mode)


def _fenced_env(env, expected_version, *, operation="archive"):
    if type(env) is not dict:
        raise DirectArchiveError("binding", operation=operation)
    for key, value in env.items():
        if (
            type(key) is not str
            or type(value) is not str
            or "\0" in key
            or "\0" in value
        ):
            raise DirectArchiveError("binding", operation=operation)
    fenced = history_reader.fence_environment(env, version=expected_version)
    fenced.setdefault("PATH", "/usr/bin:/bin")
    fenced.setdefault("LANG", "C.UTF-8")
    return fenced


def _resolve_executable(executable, env, *, operation="archive"):
    """Validate executable and return ``(path, exe_sig, is_elf, host_binary)``."""
    if isinstance(executable, runtime_safeguard.HostBinary):
        try:
            info = os.fstat(executable.fd)
            if runtime_safeguard._signature(info) != executable.identity:
                raise DirectArchiveError("identity", operation=operation)
            return (
                f"/proc/{os.getpid()}/fd/{executable.fd}",
                _exe_signature(info),
                True,
                executable,
            )
        except OSError:
            raise DirectArchiveError("binding", operation=operation) from None
    try:
        raw = os.fspath(executable)
    except TypeError:
        raise DirectArchiveError("binding", operation=operation) from None
    if type(raw) is not str or not raw or "\0" in raw or len(os.fsencode(raw)) > 4096:
        raise DirectArchiveError("binding", operation=operation)
    if "/" not in raw:
        resolved = shutil.which(raw, path=env.get("PATH") or os.defpath)
        if not resolved:
            raise DirectArchiveError("binding", operation=operation)
        raw = resolved
    if not raw.startswith("/"):
        raise DirectArchiveError("binding", operation=operation)
    try:
        info = os.stat(raw)
        if not stat.S_ISREG(info.st_mode) or not (info.st_mode & 0o111):
            raise DirectArchiveError("binding", operation=operation)
        with open(raw, "rb") as stream:
            magic = stream.read(4)
        return raw, _exe_signature(info), magic == b"\x7fELF", None
    except OSError:
        raise DirectArchiveError("binding", operation=operation) from None


_FORBIDDEN_INFO_KEYS = frozenset(
    {"parentID", "permission", "permissions", "fork", "revert"}
)


def _extract_archive_parts(archive_id, archive, *, operation="write"):
    if (
        type(archive) is not dict
        or type(info := archive.get("info")) is not dict
        or type(info.get("id")) is not str
        or info.get("id") != archive_id
        or any(type(key) is not str for key in info)
        or bool(info.keys() & _FORBIDDEN_INFO_KEYS)
        or type(messages := archive.get("messages")) is not list
    ):
        raise DirectArchiveError("binding", operation=operation)
    return info, messages


def _encode_import_body(info, messages, cwd_str, limit, *, operation="write"):
    dumps = json.dumps
    body = bytearray()

    def append_bytes(chunk):
        if len(chunk) > limit - len(body):
            raise DirectArchiveError("oversize", mutated=False, operation=operation)
        body.extend(chunk)

    try:
        prefix = (
            '{"location":'
            + dumps(
                {"directory": cwd_str},
                allow_nan=False,
                ensure_ascii=False,
                separators=(",", ":"),
            )
            + ',"info":'
            + dumps(info, allow_nan=False, ensure_ascii=False, separators=(",", ":"))
            + ',"messages":['
        ).encode("utf-8")
        append_bytes(prefix)
        for idx, msg in enumerate(messages):
            encoded = dumps(
                msg, allow_nan=False, ensure_ascii=False, separators=(",", ":")
            ).encode("utf-8")
            if idx:
                append_bytes(b",")
            append_bytes(encoded)
        append_bytes(b"]}")
    except DirectArchiveError:
        raise
    except (ValueError, TypeError, RecursionError):
        raise DirectArchiveError("binding", operation=operation) from None
    return body


def _assert_str_dict_keys(root, *, operation="write"):
    active = set()
    verified = set()
    stack = [(root, False)]
    while stack:
        current, leaving = stack.pop()
        obj_id = id(current)
        if leaving:
            active.discard(obj_id)
            verified.add(obj_id)
            continue
        if obj_id in verified:
            continue
        if isinstance(current, dict):
            if obj_id in active:
                raise DirectArchiveError("binding", operation=operation)
            active.add(obj_id)
            stack.append((current, True))
            for key, value in current.items():
                if type(key) is not str:
                    raise DirectArchiveError("binding", operation=operation)
                if isinstance(value, (dict, list, tuple)):
                    stack.append((value, False))
        elif isinstance(current, (list, tuple)):
            if obj_id in active:
                raise DirectArchiveError("binding", operation=operation)
            active.add(obj_id)
            stack.append((current, True))
            for item in current:
                if isinstance(item, (dict, list, tuple)):
                    stack.append((item, False))


def _prepare_import_body_from_dict(
    archive_id, archive, cwd_str, *, max_bytes=None, operation="write"
):
    if not _valid_archive_id(archive_id) or type(cwd_str) is not str:
        raise DirectArchiveError("binding", operation=operation)
    limit = direct_archive_limit(max_bytes)
    info, messages = _extract_archive_parts(archive_id, archive, operation=operation)
    _assert_str_dict_keys(info, operation=operation)
    _assert_str_dict_keys(messages, operation=operation)
    del archive
    try:
        return _encode_import_body(info, messages, cwd_str, limit, operation=operation)
    finally:
        del info, messages


def _prepare_import_body(
    archive_id, payload_bytes, cwd_str, *, max_bytes=None, operation="write"
):
    if not _valid_archive_id(archive_id) or type(cwd_str) is not str:
        raise DirectArchiveError("binding", operation=operation)
    if not isinstance(payload_bytes, (bytes, bytearray, memoryview)):
        raise DirectArchiveError("binding", operation=operation)
    limit = direct_archive_limit(max_bytes)
    if isinstance(payload_bytes, memoryview):
        if payload_bytes.nbytes < 1:
            raise DirectArchiveError("binding", operation=operation)
        if payload_bytes.nbytes > limit:
            raise DirectArchiveError("oversize", mutated=False, operation=operation)
        raw = payload_bytes.tobytes()
    else:
        raw = payload_bytes
        if len(raw) < 1:
            raise DirectArchiveError("binding", operation=operation)
        if len(raw) > limit:
            raise DirectArchiveError("oversize", mutated=False, operation=operation)
    try:
        archive = named_native_json(raw)
    except (ValueError, RecursionError):
        raise DirectArchiveError("binding", operation=operation) from None
    del raw
    info, messages = _extract_archive_parts(archive_id, archive, operation=operation)
    del archive
    try:
        return _encode_import_body(info, messages, cwd_str, limit, operation=operation)
    finally:
        del info, messages


def _readable(*fds, timeout=0):
    poll = select.poll()
    for fd in fds:
        poll.register(fd, select.POLLIN)
    return {fd for fd, _ in poll.poll(max(0, math.ceil(timeout * 1000)))}


def _exact_wait(child, pidfd, deadline):
    if not _readable(pidfd, timeout=max(0.0, deadline - time.monotonic())):
        return False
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
    """Defer Ctrl-C around spawn/reap only when executing on the main thread."""
    if threading.current_thread() is not threading.main_thread():
        yield lambda: None
        return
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
    def __init__(self, *, operation="archive"):
        self.process = None
        self.pidfd = None
        self.operation = operation

    def start(self, exec_path, env, cwd_str, cwd_fd, deadline):
        _remaining(deadline, operation=self.operation)
        self.process = subprocess.Popen(
            [
                exec_path,
                "serve",
                "--stdio",
                "--hostname",
                "127.0.0.1",
                "--port",
                "0",
                "--log-level",
                "none",
            ],
            cwd=f"/proc/{os.getpid()}/fd/{cwd_fd}",
            env={**env, "PWD": cwd_str},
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

    def check(self, cwd_str, cwd_fd, expected_exe_sig, is_elf, host_binary):
        proc = f"/proc/{self.process.pid}"
        try:
            if (
                not self._alive()
                or self.process.pid != os.getsid(self.process.pid)
                or self.process.pid != os.getpgid(self.process.pid)
                or _same_dir(os.stat(proc + "/cwd")) != _same_dir(os.fstat(cwd_fd))
                or _same_dir(os.stat(cwd_str, follow_symlinks=False))
                != _same_dir(os.fstat(cwd_fd))
            ):
                raise DirectArchiveError("identity", operation=self.operation)
            if host_binary is not None:
                if (
                    runtime_safeguard._signature(os.fstat(host_binary.fd))
                    != host_binary.identity
                ):
                    raise DirectArchiveError("identity", operation=self.operation)
            if is_elf and _exe_signature(os.stat(proc + "/exe")) != expected_exe_sig:
                raise DirectArchiveError("identity", operation=self.operation)
        except DirectArchiveError:
            raise
        except OSError:
            raise DirectArchiveError("identity", operation=self.operation) from None

    def port(self, deadline):
        output = bytearray()
        stdout = self.process.stdout.fileno()
        while b"\n" not in output:
            ready = _readable(
                stdout,
                self.pidfd,
                timeout=_remaining(deadline, operation=self.operation),
            )
            if not ready:
                _remaining(deadline, operation=self.operation)
                continue
            if self.pidfd in ready or stdout not in ready:
                raise DirectArchiveError("startup", operation=self.operation)
            try:
                chunk = os.read(stdout, 4097 - len(output))
            except BlockingIOError:
                continue
            if not chunk or len(output) + len(chunk) > 4096:
                raise DirectArchiveError("startup", operation=self.operation)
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
            raise DirectArchiveError("startup", operation=self.operation) from None
        return port

    def own_socket(self, port, peer_port, deadline):
        """Return the inode of the exact listener or accepted peer owned by the child."""
        proc = f"/proc/{self.process.pid}"
        local = f"{_LOOPBACK_HEX}:{port:04X}".encode()
        peer = (
            f"{_LOOPBACK_HEX}:{peer_port:04X}".encode()
            if peer_port
            else b"00000000:0000"
        )
        state = b"01" if peer_port else b"0A"
        matches = []
        try:
            with open(proc + "/net/tcp", "rb") as table:
                table.readline(513)
                for count in range(_MAX_PROC_ROWS + 1):
                    _remaining(deadline, operation=self.operation)
                    line = table.readline(513)
                    if not line:
                        break
                    if count == _MAX_PROC_ROWS or len(line) > 512:
                        raise DirectArchiveError("identity", operation=self.operation)
                    row = line.split()
                    if len(row) >= 10 and row[1:4] == [local, peer, state]:
                        matches.append(row[9])
            if len(matches) != 1 or not matches[0].isdigit() or matches[0] == b"0":
                raise DirectArchiveError("identity", operation=self.operation)
            target = b"socket:[" + matches[0] + b"]"
            with os.scandir(os.fsencode(proc + "/fd")) as entries:
                for count, entry in enumerate(entries):
                    _remaining(deadline, operation=self.operation)
                    if count >= 1024:
                        break
                    try:
                        if os.readlink(entry.path) == target and self._alive():
                            return matches[0]
                    except FileNotFoundError:
                        continue
        except DirectArchiveError:
            raise
        except OSError:
            raise DirectArchiveError("identity", operation=self.operation) from None
        raise DirectArchiveError("identity", operation=self.operation)

    def retire(self):
        """Positively retire child: stdin close -> pidfd exit 0 -> stdout EOF -> ESRCH."""
        if self.process is None:
            return True
        p = self.process
        try:
            alive = self._alive()
            with contextlib.suppress(OSError):
                p.stdin.close()
            if self.pidfd is None:
                self.pidfd = os.pidfd_open(p.pid)
            if not _exact_wait(p, self.pidfd, time.monotonic() + _EOF_GRACE):
                with contextlib.suppress(ProcessLookupError, OSError):
                    os.killpg(p.pid, signal.SIGKILL)
                with contextlib.suppress(ProcessLookupError, OSError):
                    signal.pidfd_send_signal(self.pidfd, signal.SIGKILL)
                _exact_wait(p, self.pidfd, time.monotonic() + _KILL_GRACE)
                return False
            if not alive or p.returncode != 0:
                return False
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
            with contextlib.suppress(OSError):
                p.stdin.close()
            with contextlib.suppress(OSError):
                p.stdout.close()
            if self.pidfd is not None:
                with contextlib.suppress(OSError):
                    os.close(self.pidfd)
                self.pidfd = None


class _Exchange:
    """Fixed HTTP/1.1 loopback wire; one connection, no proxy, redirect, or retry."""

    def __init__(self, stream, port, password, deadline, *, operation="archive"):
        self.stream = stream
        self.port = port
        self.deadline = deadline
        self.operation = operation
        self.authorization = b"Basic " + base64.b64encode(
            b"opencode:" + password.encode("utf-8")
        )

    def send(self, data):
        self.stream.settimeout(_remaining(self.deadline, operation=self.operation))
        self.stream.sendall(data)
        _remaining(self.deadline, operation=self.operation)

    def header(
        self, method, path, *, authenticated=True, content_length=None, close=False
    ):
        connection = "close" if close else "keep-alive"
        header = (
            f"{method} {path} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.port}\r\n"
            f"Connection: {connection}\r\n"
        ).encode("ascii")
        if authenticated:
            header += b"Authorization: " + self.authorization + b"\r\n"
        if content_length is not None:
            header += (
                b"Content-Type: application/json\r\n"
                + f"Content-Length: {content_length}\r\n".encode("ascii")
            )
        return header + b"\r\n"

    def _read(self, size):
        self.stream.settimeout(_remaining(self.deadline, operation=self.operation))
        return self.stream.recv(size)

    def receive(
        self,
        *,
        close=False,
        max_body=_MAX_REPLY,
        allow_empty_status=(),
        unsupported_statuses=(),
    ):
        head = bytearray()
        while b"\r\n\r\n" not in head:
            if len(head) >= _MAX_HEADER:
                raise DirectArchiveError("request", operation=self.operation)
            chunk = self._read(_MAX_HEADER - len(head))
            if not chunk:
                raise DirectArchiveError("request", operation=self.operation)
            head.extend(chunk)
        raw, body = head.split(b"\r\n\r\n", 1)
        status_line, *lines = raw.split(b"\r\n")
        match = re.fullmatch(rb"HTTP/1\.1 ([1-5][0-9]{2}) [\x20-\x7e]+", status_line)
        if not match:
            raise DirectArchiveError("request", operation=self.operation)
        code = int(match[1])
        headers = {}
        for line in lines:
            parsed = re.fullmatch(rb"([A-Za-z0-9-]+):[ \t]*([\x20-\x7e]+)", line)
            if not parsed:
                raise DirectArchiveError("request", operation=self.operation)
            name, value = parsed[1].lower(), parsed[2]
            if name in headers:
                raise DirectArchiveError("request", operation=self.operation)
            headers[name] = value
        if code in unsupported_statuses:
            with contextlib.suppress(OSError):
                self.stream.close()
            return code, headers, None
        if headers.keys() & {
            b"transfer-encoding",
            b"content-encoding",
            b"location",
            b"set-cookie",
            b"set-cookie2",
        }:
            raise DirectArchiveError("request", operation=self.operation)
        conn_hdr = headers.get(b"connection", b"" if close else b"keep-alive").lower()
        if conn_hdr != (b"close" if close else b"keep-alive"):
            raise DirectArchiveError("request", operation=self.operation)

        if code == 204 or (
            code in allow_empty_status and headers.get(b"content-length", b"0") == b"0"
        ):
            if b"content-length" in headers and headers[b"content-length"] != b"0":
                raise DirectArchiveError("request", operation=self.operation)
            if body:
                raise DirectArchiveError("request", operation=self.operation)
            if close and self._read(1):
                raise DirectArchiveError("request", operation=self.operation)
            return code, headers, None

        content_type = headers.get(b"content-type", b"").lower()
        length = headers.get(b"content-length", b"")
        if (
            not (
                content_type == b"application/json"
                or content_type.startswith(b"application/json;")
            )
            or re.fullmatch(rb"[1-9][0-9]{0,8}", length) is None
            or not len(body) <= int(length) <= max_body
        ):
            raise DirectArchiveError("request", operation=self.operation)
        size = int(length)
        while len(body) < size:
            chunk = self._read(min(262144, size - len(body)))
            if not chunk:
                raise DirectArchiveError("request", operation=self.operation)
            body.extend(chunk)
        if close and self._read(1):
            raise DirectArchiveError("request", operation=self.operation)
        try:
            value = named_native_json(body)
        except (ValueError, RecursionError):
            raise DirectArchiveError("request", operation=self.operation) from None
        return code, headers, value

    def get(
        self,
        path,
        *,
        authenticated=True,
        close=False,
        unsupported_statuses=(),
        max_body=_MAX_REPLY,
    ):
        self.send(self.header("GET", path, authenticated=authenticated, close=close))
        return self.receive(
            close=close,
            unsupported_statuses=unsupported_statuses,
            max_body=max_body,
        )

    def delete(self, path, *, close=False):
        self.send(self.header("DELETE", path, authenticated=True, close=close))
        return self.receive(close=close, allow_empty_status=(200, 204))


def _authenticated_peer(stream, child, port, password, deadline, *, operation):
    stream.settimeout(_remaining(deadline, operation=operation))
    stream.connect(("127.0.0.1", port))
    with contextlib.suppress(OSError):
        stream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    exchange = _Exchange(stream, port, password, deadline, operation=operation)
    code, headers, denied = exchange.get(_SERVER_INFO, authenticated=False)
    if (
        code != 401
        or headers.get(b"www-authenticate") != b'Basic realm="Secure Area"'
        or denied != {"_tag": "UnauthorizedError", "message": "Authentication required"}
    ):
        raise DirectArchiveError("identity", operation=operation)
    peer = stream.getsockname()[1]
    child.own_socket(port, peer, deadline)
    return exchange, peer


def _verify_ready(exchange, child, expected_version, deadline, *, operation):
    code, _, info = exchange.get(_SERVER_INFO)
    if (
        code != 200
        or type(info) is not dict
        or type(info.get("pid")) is not int
        or info["pid"] != child.process.pid
        or info.get("urls") != [f"http://127.0.0.1:{exchange.port}"]
        or type(info.get("version")) is not str
        or not info["version"]
        or (expected_version is not None and info["version"] != expected_version)
    ):
        raise DirectArchiveError("identity", operation=operation)
    while True:
        code, _, migration = exchange.get(
            _MIGRATION, unsupported_statuses=(404, 405, 501)
        )
        if code in (404, 405, 501):
            raise DirectArchiveError("unsupported", operation=operation)
        if code != 200 or type(migration) is not dict:
            raise DirectArchiveError("startup", operation=operation)
        state = migration.get("data", migration)
        if type(state) is not dict:
            raise DirectArchiveError("startup", operation=operation)
        status = state.get("status")
        if status == "completed" and state == {"status": "completed"}:
            return info
        if status == "error" or status not in ("pending", "running", "in_progress"):
            raise DirectArchiveError("startup", operation=operation)
        remaining = _remaining(deadline, operation=operation)
        time.sleep(min(_MIGRATION_POLL, remaining))


def _open_cwd(cwd_str, *, operation):
    try:
        fd = os.open(
            cwd_str, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        )
    except OSError:
        raise DirectArchiveError("binding", operation=operation) from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
            os.close(fd)
            raise DirectArchiveError("binding", operation=operation)
        return fd
    except DirectArchiveError:
        raise
    except OSError:
        os.close(fd)
        raise DirectArchiveError("binding", operation=operation) from None


def _run_write(
    exec_path,
    expected_exe_sig,
    is_elf,
    host_binary,
    fenced_env,
    cwd_str,
    archive_id,
    body,
    *,
    replace,
    expected_version,
    gate,
    deadline,
):
    """Run S_write and positively retire it before returning."""
    operation = "write"
    child = _Child(operation=operation)
    clean = False
    mutated = False
    error = None
    category = "binding"
    try:
        _remaining(deadline, operation=operation)
        password = secrets.token_urlsafe(32)
        cwd_fd = _open_cwd(cwd_str, operation=operation)
        try:
            category = "admission"
            with gate():
                with _defer_sigint() as pending:
                    try:
                        child.start(
                            exec_path,
                            {**fenced_env, "OPENCODE_PASSWORD": password},
                            cwd_str,
                            cwd_fd,
                            deadline,
                        )
                    finally:
                        pending()
            category = "startup"
            port = child.port(deadline)
            category = "identity"
            child.check(cwd_str, cwd_fd, expected_exe_sig, is_elf, host_binary)
            child.own_socket(port, None, deadline)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as stream:
                exchange, peer = _authenticated_peer(
                    stream, child, port, password, deadline, operation=operation
                )
                _verify_ready(
                    exchange, child, expected_version, deadline, operation=operation
                )
                if replace:
                    category = "request"
                    quoted = quote(archive_id, safe="")
                    code, _, children = exchange.get(_CHILDREN.format(target=quoted))
                    if (
                        code != 200
                        or type(children) is not dict
                        or type(children.get("data")) is not list
                        or type(children.get("cursor")) is not dict
                        or (
                            not children["data"]
                            and children["cursor"].get("next") is not None
                        )
                    ):
                        raise DirectArchiveError("request", operation=operation)
                    if children["data"]:
                        raise DirectArchiveError("child-sessions", operation=operation)
                    # Look at what deleting would discard. A copy that cannot be
                    # read here is left to the command-line path, which decides;
                    # so is one far larger than its replacement, whose read could
                    # use up the time the write is given.
                    try:
                        code, _, current = exchange.get(
                            _EXPORT.format(target=quoted),
                            max_body=min(
                                direct_archive_limit(),
                                max(MIN_DYNAMIC_ARCHIVE_BYTES, 2 * len(body)),
                            ),
                        )
                        written = code == 200 and opencode_compat.written_on_host(
                            current["data"]["messages"], archive_id, native=True
                        )
                    except DirectArchiveError as exc:
                        if exc.category not in ("request", "deadline"):
                            raise
                        code, written = None, False
                    except (
                        AttributeError,
                        KeyError,
                        TypeError,
                        TimeoutError,
                        socket.timeout,
                    ):
                        code, written = None, False
                    if code not in (200, 404):
                        raise DirectArchiveError("unsupported", operation=operation)
                    if written:
                        raise DirectArchiveError("host-content", operation=operation)
                    category = "admission"
                    with gate():
                        child.check(
                            cwd_str, cwd_fd, expected_exe_sig, is_elf, host_binary
                        )
                        child.own_socket(port, peer, deadline)
                        del_header = exchange.header(
                            "DELETE",
                            _SESSION.format(target=quoted),
                            authenticated=True,
                            close=False,
                        )
                        category = "request"
                        mutated = True
                        exchange.send(del_header)
                    del_code, _, _ = exchange.receive(
                        close=False, allow_empty_status=(200, 204)
                    )
                    if del_code not in (200, 204, 404):
                        raise DirectArchiveError(
                            "request", mutated=mutated, operation=operation
                        )
                category = "admission"
                with gate():
                    child.check(cwd_str, cwd_fd, expected_exe_sig, is_elf, host_binary)
                    child.own_socket(port, peer, deadline)
                    header = exchange.header(
                        "POST", _IMPORT, content_length=len(body), close=True
                    )
                    category = "request"
                    mutated = True
                    exchange.send(header)
                exchange.send(body)
                code, _, value = exchange.receive(
                    close=True, unsupported_statuses=(404, 405, 501)
                )
                if code in (404, 405, 501) and not replace:
                    mutated = False
                    raise DirectArchiveError(
                        "unsupported", mutated=False, operation=operation
                    )
                if code == 409:
                    # A refused create left the host conversation as it was.
                    mutated = mutated and replace
                    raise DirectArchiveError(
                        "conflict", mutated=mutated, operation=operation
                    )
                if (
                    code != 200
                    or type(value) is not dict
                    or value.keys() != {"data"}
                    or type(data := value["data"]) is not dict
                    or data.get("id") != archive_id
                    or data.get("location") != {"directory": cwd_str}
                ):
                    raise DirectArchiveError(
                        "request", mutated=mutated, operation=operation
                    )
                child.check(cwd_str, cwd_fd, expected_exe_sig, is_elf, host_binary)
                _remaining(deadline, operation=operation)
        finally:
            with contextlib.suppress(OSError):
                os.close(cwd_fd)
    except (KeyboardInterrupt, SystemExit) as exc:
        error = exc
    except DirectArchiveError as exc:
        category = exc.category
        mutated = mutated or exc.mutated
        error = True
    except (TimeoutError, socket.timeout):
        category = "deadline" if time.monotonic() >= deadline else category
        error = True
    except Exception:
        error = True
    finally:
        try:
            with _defer_sigint() as pending:
                clean = child.retire()
            pending()
        except (KeyboardInterrupt, SystemExit) as exc:
            error = exc
        except Exception:
            clean = False

    if isinstance(error, (KeyboardInterrupt, SystemExit)):
        error.history_destination_cleanup_failed = not clean
        if mutated:
            with contextlib.suppress(AttributeError, TypeError):
                error.mutated = True
        raise error from None
    if error is not None or not clean:
        raise DirectArchiveError(
            category if error is not None else "cleanup",
            history_destination_cleanup_failed=not clean,
            mutated=mutated,
            operation=operation,
        ) from None


def _run_readback(
    exec_path,
    expected_exe_sig,
    is_elf,
    host_binary,
    fenced_env,
    cwd_str,
    archive_id,
    *,
    expected_version,
    gate,
    deadline,
    max_body=None,
):
    """Run an independent fresh S_read, positively retire it, and return native export."""
    operation = "readback"
    child = _Child(operation=operation)
    clean = False
    error = None
    result = None
    category = "binding"
    try:
        _remaining(deadline, operation=operation)
        password = secrets.token_urlsafe(32)
        cwd_fd = _open_cwd(cwd_str, operation=operation)
        try:
            category = "admission"
            with gate():
                with _defer_sigint() as pending:
                    try:
                        child.start(
                            exec_path,
                            {**fenced_env, "OPENCODE_PASSWORD": password},
                            cwd_str,
                            cwd_fd,
                            deadline,
                        )
                    finally:
                        pending()
            category = "startup"
            port = child.port(deadline)
            category = "identity"
            child.check(cwd_str, cwd_fd, expected_exe_sig, is_elf, host_binary)
            child.own_socket(port, None, deadline)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as stream:
                exchange, peer = _authenticated_peer(
                    stream, child, port, password, deadline, operation=operation
                )
                _verify_ready(
                    exchange, child, expected_version, deadline, operation=operation
                )
                category = "admission"
                quoted = quote(archive_id, safe="")
                with gate():
                    child.check(cwd_str, cwd_fd, expected_exe_sig, is_elf, host_binary)
                    child.own_socket(port, peer, deadline)
                    header = exchange.header(
                        "GET", _EXPORT.format(target=quoted), close=True
                    )
                    category = "request"
                    exchange.send(header)
                readback_limit = (
                    max_body if max_body is not None else direct_archive_limit()
                )
                code, _, envelope = exchange.receive(
                    close=True, max_body=readback_limit
                )
                if (
                    code != 200
                    or type(envelope) is not dict
                    or envelope.keys() != {"data"}
                    or type(data := envelope["data"]) is not dict
                    or data.keys() != {"info", "messages"}
                    or type(info := data["info"]) is not dict
                    or info.get("id") != archive_id
                    or type(data["messages"]) is not list
                ):
                    raise DirectArchiveError("request", operation=operation)
                child.check(cwd_str, cwd_fd, expected_exe_sig, is_elf, host_binary)
                _remaining(deadline, operation=operation)
                result = data
        finally:
            with contextlib.suppress(OSError):
                os.close(cwd_fd)
    except (KeyboardInterrupt, SystemExit) as exc:
        error = exc
    except DirectArchiveError as exc:
        category = exc.category
        error = True
    except (TimeoutError, socket.timeout):
        category = "deadline" if time.monotonic() >= deadline else category
        error = True
    except Exception:
        error = True
    finally:
        try:
            with _defer_sigint() as pending:
                clean = child.retire()
            pending()
        except (KeyboardInterrupt, SystemExit) as exc:
            error = exc
        except Exception:
            clean = False

    if isinstance(error, (KeyboardInterrupt, SystemExit)):
        error.history_destination_cleanup_failed = not clean
        raise error from None
    if error is not None or not clean:
        raise DirectArchiveError(
            category if error is not None else "cleanup",
            history_destination_cleanup_failed=not clean,
            operation=operation,
        ) from None
    return result


def _validate_common(
    executable,
    env,
    cwd,
    archive_id,
    expected_version,
    fence_version,
    gate,
    deadline,
    *,
    operation,
):
    if not _can_pin_child():
        raise DirectArchiveError("unsupported", operation=operation)
    if not callable(gate):
        raise DirectArchiveError("binding", operation=operation)
    if expected_version is not None and (
        type(expected_version) is not str or not expected_version
    ):
        raise DirectArchiveError("binding", operation=operation)
    if fence_version is not None and (
        type(fence_version) is not str or not fence_version
    ):
        raise DirectArchiveError("binding", operation=operation)
    if deadline is None:
        deadline = time.monotonic() + _DEFAULT_TIMEOUT
    elif type(deadline) not in (int, float) or not math.isfinite(deadline):
        raise DirectArchiveError("binding", operation=operation)
    _remaining(deadline, operation=operation)
    if not _valid_archive_id(archive_id):
        raise DirectArchiveError("binding", operation=operation)
    cwd_str = _absolute_dir(cwd, operation=operation)
    fenced = _fenced_env(
        env,
        fence_version if fence_version is not None else expected_version,
        operation=operation,
    )
    exec_path, exe_sig, is_elf, host_binary = _resolve_executable(
        executable, env, operation=operation
    )
    return exec_path, exe_sig, is_elf, host_binary, fenced, cwd_str, deadline


def archive_session_direct(
    executable,
    env,
    cwd,
    archive_id,
    payload_bytes=None,
    *,
    archive_dict=None,
    replace=False,
    expected_version=None,
    fence_version=None,
    gate=contextlib.nullcontext,
    deadline=None,
    max_bytes=None,
    before_readback=None,
):
    """Archive one session via two sequential, positively retired stdio servers.

    Pass either encoded ``payload_bytes`` or an already-parsed ``archive_dict``
    (never both or neither). ``S_write`` performs optional child-cascade check +
    delete (when ``replace=True``) and ``POST /api/experimental/session/import``,
    then positively retires before ``S_read`` starts to perform independent
    ``GET /api/experimental/session/<archive_id>/export`` readback.
    """
    if type(replace) is not bool:
        raise DirectArchiveError("binding", operation="archive")
    if before_readback is not None and not callable(before_readback):
        raise DirectArchiveError("binding", operation="archive")
    exec_path, exe_sig, is_elf, host_binary, fenced, cwd_str, deadline = (
        _validate_common(
            executable,
            env,
            cwd,
            archive_id,
            expected_version,
            fence_version,
            gate,
            deadline,
            operation="archive",
        )
    )
    limit = direct_archive_limit(max_bytes)
    if (payload_bytes is None) == (archive_dict is None):
        raise DirectArchiveError("binding", operation="write")
    if archive_dict is not None:
        body = _prepare_import_body_from_dict(
            archive_id, archive_dict, cwd_str, max_bytes=limit, operation="write"
        )
    else:
        body = _prepare_import_body(
            archive_id, payload_bytes, cwd_str, max_bytes=limit, operation="write"
        )
    del payload_bytes, archive_dict
    body_len = len(body)
    try:
        _run_write(
            exec_path,
            exe_sig,
            is_elf,
            host_binary,
            fenced,
            cwd_str,
            archive_id,
            body,
            replace=replace,
            expected_version=expected_version,
            gate=gate,
            deadline=deadline,
        )
    finally:
        # Release the full encoded HTTP request body before launching S_read so
        # write and readback buffers never overlap in host RAM.
        del body
    if limit < MIN_DYNAMIC_ARCHIVE_BYTES:
        readback_limit = limit
    else:
        headroom = min(_READBACK_HEADROOM_BYTES, max(65536, body_len // 4))
        readback_limit = min(
            MAX_DYNAMIC_ARCHIVE_BYTES + _READBACK_HEADROOM_BYTES,
            max(limit, body_len) + headroom,
        )
    try:
        if before_readback is not None:
            before_readback()
        return _run_readback(
            exec_path,
            exe_sig,
            is_elf,
            host_binary,
            fenced,
            cwd_str,
            archive_id,
            expected_version=expected_version,
            gate=gate,
            deadline=deadline,
            max_body=readback_limit,
        )
    except DirectArchiveError as exc:
        exc.mutated = True
        raise
    except BaseException as exc:
        with contextlib.suppress(AttributeError, TypeError):
            exc.mutated = True
        raise


def readback_session_direct(
    executable,
    env,
    cwd,
    archive_id,
    *,
    expected_version=None,
    fence_version=None,
    gate=contextlib.nullcontext,
    deadline=None,
    max_bytes=None,
):
    """Perform standalone fresh readback via one positively retired stdio server."""
    exec_path, exe_sig, is_elf, host_binary, fenced, cwd_str, deadline = (
        _validate_common(
            executable,
            env,
            cwd,
            archive_id,
            expected_version,
            fence_version,
            gate,
            deadline,
            operation="readback",
        )
    )
    limit = direct_archive_limit(max_bytes)
    if limit < MIN_DYNAMIC_ARCHIVE_BYTES:
        readback_limit = limit
    else:
        headroom = min(_READBACK_HEADROOM_BYTES, max(65536, limit // 4))
        readback_limit = min(
            MAX_DYNAMIC_ARCHIVE_BYTES + _READBACK_HEADROOM_BYTES,
            limit + headroom,
        )
    return _run_readback(
        exec_path,
        exe_sig,
        is_elf,
        host_binary,
        fenced,
        cwd_str,
        archive_id,
        expected_version=expected_version,
        gate=gate,
        deadline=deadline,
        max_body=readback_limit,
    )

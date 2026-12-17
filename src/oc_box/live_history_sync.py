"""Fast live-history transport, paced background sync, and loopback activity probe.

This module implements three cohesive stdlib-only components for V2 workspaces:

- ``LiveExportWorker`` (Pillar 1): a pass-local persistent Python worker
  running inside the container (or locally in offline tests) with an HTTP/1.1
  keep-alive connection to the private loopback service, supporting framed
  ``sessions``, ``export``, ``export-wire``, and ``activity`` requests.
- ``LiveBackgroundSync`` (Pillar 3): an opt-in daemon thread owned by an active
  V2 owner launch that incrementally syncs settled, non-busy session trees to
  the host archive via ``host_archive_service.archive_session_direct`` while
  emitting zero stdout/stderr.
- ``probe_activity_worker`` (Pillar 4): a drop-in activity waiter matching
  ``workspace_service.wait_history`` semantics using one lightweight Python
  loopback worker instead of repeated cold CLI boots.
"""

import contextlib
import contextvars
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import select
import signal
import stat
import subprocess
import sys
import threading
import time
from urllib.parse import quote, urlparse

if __package__:
    from . import (
        history_reader,
        host_archive_service,
        lifecycle_output,
        opencode_compat,
        opencode_v2_io,
        runtime_safeguard,
        workspace_control,
        workspace_service,
    )
else:
    import history_reader
    import host_archive_service
    import lifecycle_output
    import opencode_compat
    import opencode_v2_io
    import runtime_safeguard
    import workspace_control
    import workspace_service


PROTOCOL = "oc-box.live-history/1"
MAX_CONTROL = 65536
MAX_ACTIVITY_PAYLOAD = opencode_v2_io.HISTORY_WORKER_ACTIVITY_PAYLOAD
MAX_SESSIONS_PAYLOAD = opencode_v2_io.HISTORY_WORKER_SESSIONS_PAYLOAD
MAX_DB_HASHES_PAYLOAD = opencode_v2_io.HISTORY_WORKER_DB_HASHES_PAYLOAD
MAX_EXPORT_PAYLOAD = opencode_v2_io.HISTORY_WORKER_EXPORT_PAYLOAD
MAX_PAYLOAD = MAX_EXPORT_PAYLOAD
_MIN_EXPORT_PAYLOAD_FLOOR = 128 * 1024 * 1024
MAX_WORKSPACE_HISTORY_FILES = 20000
MAX_WORKSPACE_HISTORY_BYTES = 16 * 1024 * 1024 * 1024
MAX_BG_RUN_ADDED_FILES = 2000
MAX_BG_RUN_ADDED_BYTES = 512 * 1024 * 1024
DEFAULT_WORKER_TIMEOUT = 600.0
DEFAULT_ACTION_TIMEOUT = 180.0
DEFAULT_STARTUP_TIMEOUT = 45.0
_MAX_WORKER_TIMEOUT = 86400.0
_EOF_GRACE = 5.0
_KILL_GRACE = 2.0
_MAX_BG_WRITE_TIMEOUT = 25.0
_MAX_BG_ARCHIVE_BYTES = 64 * 1024 * 1024
_LOCK_NAME = ".host-archive.lock"

_SESSION_ID_RE = re.compile(r"ses[A-Za-z0-9_-]{1,253}")
_SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")

STATUS_DEFAULT_DIR = "/dev/shm/oc-box-history-sync"
STATUS_STATES = frozenset(
    ("starting", "syncing", "synced", "paused", "deferred", "error")
)
STATUS_REASONS = frozenset(
    ("active", "host-service", "lock-busy", "quit-sync", "error")
)
STATUS_FIELDS = frozenset(
    (
        "version",
        "state",
        "reason",
        "synced",
        "total",
        "pending",
        "busy",
        "percent",
        "updated_at",
    )
)
STATUS_MAX_COUNT = 99999

WORKER_CATEGORIES = frozenset(
    (
        "binding",
        "startup",
        "protocol",
        "transport",
        "pending",
        "contract",
        "timeout",
        "cleanup",
        "closed",
        "aborted",
    )
)

DB_HASH_UNAVAILABLE_REASONS = frozenset(
    (
        "invalid-path",
        "missing-db",
        "unsafe-file",
        "journal-present",
        "pre-mid-mismatch",
        "mid-post-mismatch",
        "schema-invalid",
        "data-invalid",
        "deadline",
        "sqlite-error",
        "io-error",
    )
)

_UNSET = object()


# Compact stdlib-only worker loaded from ``live_history_worker.py`` and
# delivered over private stdin via ``STDIN_BOOTSTRAP`` so argv never approaches
# Linux's 128 KiB MAX_ARG_STRLEN ceiling.
_WORKER_PATH = Path(__file__).resolve().parent / "live_history_worker.py"
WORKER_SCRIPT = _WORKER_PATH.read_text(encoding="utf-8")

# Unbuffered os.read(0, ...) loader: leaves FD 0 positioned at byte 0 of the
# worker's framed stdin protocol with zero BufferedReader read-ahead.
STDIN_BOOTSTRAP = (
    "import os\n"
    "h = bytearray()\n"
    "while len(h) < 16:\n"
    "    b = os.read(0, 1)\n"
    "    if not b:\n"
    "        raise EOFError()\n"
    "    if b == b'\\n':\n"
    "        break\n"
    "    h.extend(b)\n"
    "else:\n"
    "    raise ValueError('header')\n"
    "n = int(h)\n"
    "if not (0 < n <= 1048576):\n"
    "    raise ValueError('size')\n"
    "buf = bytearray()\n"
    "while len(buf) < n:\n"
    "    c = os.read(0, n - len(buf))\n"
    "    if not c:\n"
    "        raise EOFError()\n"
    "    buf.extend(c)\n"
    "exec(compile(bytes(buf), '<oc-box-worker>', 'exec'), {'__name__': '__main__'})\n"
)


def encode_bootstrap_script(script):
    """Frame a UTF-8 worker script for STDIN_BOOTSTRAP delivery."""
    raw = script.encode("utf-8") if isinstance(script, str) else bytes(script)
    if not (0 < len(raw) <= 1048576):
        raise ValueError("Worker script size out of bounds")
    return f"{len(raw)}\n".encode("ascii") + raw


def action_payload_limit(action):
    """Return the memory-safe host payload byte ceiling for one worker action."""
    if action == "activity":
        return min(MAX_ACTIVITY_PAYLOAD, MAX_PAYLOAD)
    if action == "sessions":
        return min(MAX_SESSIONS_PAYLOAD, MAX_PAYLOAD)
    if action == "db_session_hashes":
        return min(MAX_DB_HASHES_PAYLOAD, MAX_PAYLOAD)
    if action in ("export", "export-wire"):
        ceiling = min(MAX_EXPORT_PAYLOAD, MAX_PAYLOAD)
        if ceiling <= _MIN_EXPORT_PAYLOAD_FLOOR:
            return ceiling
        dynamic = host_archive_service.direct_archive_limit()
        return min(ceiling, max(_MIN_EXPORT_PAYLOAD_FLOOR, dynamic))
    raise LiveWorkerError("binding")


class LiveWorkerError(RuntimeError):
    """Fixed-category worker error preserving recovery/disconnect attributes."""

    def __init__(
        self,
        category,
        *,
        fixed_message=None,
        returncode=None,
        history_pending_reason=None,
        history_source_read_failed=False,
        history_audited_disconnect=False,
        history_source_cleanup_failed=False,
    ):
        if category not in WORKER_CATEGORIES:
            raise ValueError(f"Unknown live worker category: {category!r}")
        self.category = category
        self.fixed_message = fixed_message
        self.returncode = returncode
        self.history_pending_reason = history_pending_reason
        self.history_source_read_failed = bool(history_source_read_failed)
        self.history_audited_disconnect = bool(history_audited_disconnect)
        self.history_source_cleanup_failed = bool(history_source_cleanup_failed)
        detail = (
            fixed_message or f"OpenCode 2.x live history worker failed ({category})."
        )
        super().__init__(detail)


def _readable(*fds, timeout=0.0):
    poll = select.poll()
    for fd in fds:
        poll.register(fd, select.POLLIN)
    return {fd for fd, _ in poll.poll(max(0, math.ceil(timeout * 1000)))}


def _writable(fd, timeout=0.0):
    poll = select.poll()
    poll.register(fd, select.POLLOUT)
    return bool(poll.poll(max(0, math.ceil(timeout * 1000))))


def _exact_wait(child, pidfd, deadline):
    if pidfd is not None:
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
    remaining = max(0.0, deadline - time.monotonic())
    try:
        child.wait(timeout=remaining)
        return True
    except subprocess.TimeoutExpired:
        return False


def _validate_endpoint(endpoint):
    if not isinstance(endpoint, dict):
        raise LiveWorkerError("binding", fixed_message=opencode_v2_io.ENDPOINT)
    url, password = endpoint.get("url"), endpoint.get("password")
    if not isinstance(url, str) or not isinstance(password, str) or not password:
        raise LiveWorkerError("binding", fixed_message=opencode_v2_io.ENDPOINT)
    parsed = urlparse(url)
    if (
        parsed.scheme != "http"
        or parsed.hostname != "127.0.0.1"
        or not parsed.port
        or parsed.username
        or parsed.password
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
    ):
        raise LiveWorkerError("binding", fixed_message=opencode_v2_io.ENDPOINT)
    return {"url": url, "password": password}


def _validate_directory(directory):
    if (
        not isinstance(directory, str)
        or not directory.startswith("/")
        or len(directory) > 4096
        or any(ch in directory for ch in "\0\r\n")
    ):
        raise LiveWorkerError("binding")
    return directory


def _validate_status_dir(status_dir):
    if (
        not isinstance(status_dir, str)
        or not status_dir.startswith("/")
        or len(status_dir) > 4096
        or any(ch in status_dir for ch in "\0\r\n")
    ):
        raise LiveWorkerError("binding")
    parts = [part for part in status_dir.rstrip("/").split("/") if part]
    if not parts or any(part in (".", "..") for part in parts):
        raise LiveWorkerError("binding")
    return "/" + "/".join(parts)


def _validate_db_path(db_path):
    if (
        not isinstance(db_path, str)
        or not db_path.startswith("/")
        or db_path.startswith("//")
        or db_path == "/"
        or len(db_path) > 4096
        or any(ch in db_path for ch in "\0\r\n")
        or os.path.normpath(db_path) != db_path
    ):
        raise LiveWorkerError("binding")
    parts = [part for part in db_path.split("/") if part]
    if not parts or any(part in (".", "..") for part in parts):
        raise LiveWorkerError("binding")
    return db_path


def _default_db_path(data):
    if not isinstance(data, dict):
        return None
    home = data.get("home")
    if (
        not isinstance(home, str)
        or not home.startswith("/")
        or home.startswith("//")
        or home == "/"
        or len(home) > 4000
        or any(ch in home for ch in "\0\r\n")
        or os.path.normpath(home) != home
    ):
        return None
    return home + "/.local/share/opencode/oc-box-v2.db"


def _compute_percent(synced, total):
    if total <= 0 or synced >= total:
        return 100
    return min(99, max(0, (synced * 100) // total))


def _clamp_count(value):
    return min(STATUS_MAX_COUNT, max(0, int(value)))


def validate_status_snapshot(snapshot):
    """Validate closed advisory sync status schema (no IDs, paths, or raw text)."""
    if not isinstance(snapshot, dict) or set(snapshot) != STATUS_FIELDS:
        raise LiveWorkerError("binding")
    if type(snapshot["version"]) is not int or snapshot["version"] != 1:
        raise LiveWorkerError("binding")
    state = snapshot["state"]
    if not isinstance(state, str) or state not in STATUS_STATES:
        raise LiveWorkerError("binding")
    reason = snapshot["reason"]
    if reason is not None and (
        not isinstance(reason, str) or reason not in STATUS_REASONS
    ):
        raise LiveWorkerError("binding")
    counts = {}
    for key in ("synced", "total", "pending", "busy"):
        val = snapshot[key]
        if type(val) is not int or not 0 <= val <= STATUS_MAX_COUNT:
            raise LiveWorkerError("binding")
        counts[key] = val
    percent = snapshot["percent"]
    if type(percent) is not int or not 0 <= percent <= 100:
        raise LiveWorkerError("binding")
    updated_at = snapshot["updated_at"]
    if (
        type(updated_at) not in (int, float)
        or not math.isfinite(updated_at)
        or not 0 < updated_at <= (2**53 - 1)
    ):
        raise LiveWorkerError("binding")
    return {
        "version": 1,
        "state": state,
        "reason": reason,
        **counts,
        "percent": percent,
        "updated_at": float(updated_at),
    }


def _build_status_snapshot(
    state,
    *,
    reason=None,
    synced=0,
    total=0,
    pending=0,
    busy=0,
    percent=None,
    updated_at=None,
):
    s = _clamp_count(synced)
    t = _clamp_count(total)
    p = _clamp_count(pending)
    b = _clamp_count(busy)
    pct = (
        int(percent)
        if percent is not None
        else (0 if state == "starting" and t == 0 else _compute_percent(s, t))
    )
    ts = time.time() if updated_at is None else float(updated_at)
    return validate_status_snapshot(
        {
            "version": 1,
            "state": state,
            "reason": reason,
            "synced": s,
            "total": t,
            "pending": p,
            "busy": b,
            "percent": max(0, min(100, pct)),
            "updated_at": ts,
        }
    )


def _audited_disconnect_flags(version):
    profile = history_reader.snapshot_profile(version)
    source_read_failed = profile == "2.3" or (
        history_reader.audited_disconnect(version) is not None
        and runtime_safeguard.current() is None
    )
    audited = source_read_failed and profile in history_reader.SNAPSHOT_24_PLUS
    return source_read_failed, audited


class LiveExportWorker:
    """Pass-local persistent worker speaking framed JSON over stdin/stdout pipes.

    Runs 1 subprocess per pass (instead of N ``podman exec`` boots), using a
    persistent HTTP/1.1 keep-alive connection to ``127.0.0.1``. Never auto-restarts
    a failed/closed child and never replays requests.
    """

    def __init__(
        self,
        endpoint,
        directory,
        *,
        box=None,
        data=None,
        connection=None,
        engine_env=None,
        command=None,
        command_env=None,
        local=False,
        worker_timeout=DEFAULT_WORKER_TIMEOUT,
        action_timeout=DEFAULT_ACTION_TIMEOUT,
        startup_timeout=DEFAULT_STARTUP_TIMEOUT,
        abort_event=None,
        version=None,
        status_dir=None,
        db_path=None,
        gate=contextlib.nullcontext,
        spawn_options=None,
    ):
        self._endpoint = _validate_endpoint(endpoint)
        self._directory = _validate_directory(directory)
        self._status_dir = (
            _validate_status_dir(status_dir) if status_dir is not None else None
        )
        self._db_path = (
            _validate_db_path(db_path)
            if db_path is not None
            else (None if local else _default_db_path(data))
        )
        if worker_timeout is not None and (
            type(worker_timeout) not in (int, float)
            or not math.isfinite(worker_timeout)
            or not 0 < worker_timeout <= _MAX_WORKER_TIMEOUT
        ):
            raise LiveWorkerError("binding")
        if (
            type(action_timeout) not in (int, float)
            or not math.isfinite(action_timeout)
            or not 0 < action_timeout <= DEFAULT_ACTION_TIMEOUT
        ):
            raise LiveWorkerError("binding")
        if (
            type(startup_timeout) not in (int, float)
            or not math.isfinite(startup_timeout)
            or startup_timeout <= 0
        ):
            raise LiveWorkerError("binding")

        self._box = box
        self._data = data
        self._connection = connection
        self._engine_env = engine_env
        self._explicit_stdin_prefix = (
            bytes(getattr(command, "stdin_prefix", b""))
            if command is not None and getattr(command, "stdin_prefix", b"")
            else b""
        )
        self._explicit_command = list(command) if command is not None else None
        self._explicit_env = dict(command_env) if command_env is not None else None
        self._pending_stdin_prefix = b""
        self._local = bool(local)
        self._worker_timeout = worker_timeout
        self._action_timeout = float(action_timeout)
        self._startup_timeout = float(startup_timeout)
        if not callable(gate):
            raise LiveWorkerError("binding")
        if spawn_options is not None and (
            not isinstance(spawn_options, dict) or not set(spawn_options) <= {"cwd"}
        ):
            raise LiveWorkerError("binding")
        self._abort_event = abort_event
        self._gate = gate
        self._spawn_options = dict(spawn_options) if spawn_options is not None else {}
        self._version = (
            version
            if version is not None
            else (data.get("opencode_version") if isinstance(data, dict) else None)
        )

        self._child = None
        self._pidfd = None
        self._buffer = bytearray()
        self._sequence = 0
        self._started = False
        self._closed = False
        self.last_export_sha256 = None
        self._failed = False
        self._expected_fatal_exit = False
        self._aborted = False
        self._timed_out = False

    def _build_command(self):
        if self._explicit_command is not None:
            env = (
                self._explicit_env
                if self._explicit_env is not None
                else {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
            )
            if self._explicit_stdin_prefix:
                self._pending_stdin_prefix = self._explicit_stdin_prefix
            elif (
                len(self._explicit_command) >= 2
                and self._explicit_command[-2] == "-c"
                and self._explicit_command[-1] == STDIN_BOOTSTRAP
            ):
                self._pending_stdin_prefix = encode_bootstrap_script(WORKER_SCRIPT)
            else:
                self._pending_stdin_prefix = b""
            return self._explicit_command, env
        if self._local:
            self._pending_stdin_prefix = encode_bootstrap_script(WORKER_SCRIPT)
            return (
                [sys.executable, "-I", "-S", "-B", "-c", STDIN_BOOTSTRAP],
                {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
            )
        if self._box is None or self._data is None or self._connection is None:
            raise LiveWorkerError("binding")
        cmd = workspace_service.history_worker_command(
            self._box,
            self._data,
            self._connection,
            STDIN_BOOTSTRAP,
            **(
                {"engine_env": self._engine_env} if self._engine_env is not None else {}
            ),
        )
        self._pending_stdin_prefix = getattr(
            cmd, "stdin_prefix", b""
        ) or encode_bootstrap_script(WORKER_SCRIPT)
        return list(cmd), cmd.environment

    def _alive(self):
        if self._child is None:
            return False
        if self._pidfd is not None:
            return not _readable(self._pidfd)
        return self._child.poll() is None

    def _check_abort(self):
        if self._abort_event is not None and self._abort_event.is_set():
            self._failed = True
            self._aborted = True
            raise LiveWorkerError("aborted")

    def _write_all(self, payload, deadline):
        fd = self._child.stdin.fileno()
        offset = 0
        while offset < len(payload):
            self._check_abort()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._failed = True
                self._timed_out = True
                raise LiveWorkerError("timeout")
            wait = min(0.05 if self._abort_event is not None else 0.1, remaining)
            if not _writable(fd, timeout=wait):
                continue
            try:
                written = os.write(fd, payload[offset : offset + 65536])
            except BlockingIOError:
                continue
            except OSError:
                self._failed = True
                raise LiveWorkerError("protocol") from None
            if written <= 0:
                self._failed = True
                raise LiveWorkerError("protocol")
            offset += written

    def _read_exact(self, size, deadline, *, line=False):
        fd = self._child.stdout.fileno()
        while True:
            self._check_abort()
            if line:
                end = self._buffer.find(b"\n")
                if end >= 0:
                    if end >= size:
                        self._failed = True
                        raise LiveWorkerError("protocol")
                    value = bytes(self._buffer[:end])
                    del self._buffer[: end + 1]
                    return value
                if len(self._buffer) >= size:
                    self._failed = True
                    raise LiveWorkerError("protocol")
            elif len(self._buffer) >= size:
                value = bytes(self._buffer[:size])
                del self._buffer[:size]
                return value
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._failed = True
                self._timed_out = True
                raise LiveWorkerError("timeout")
            wait = min(0.05 if self._abort_event is not None else 0.1, remaining)
            if not _readable(fd, timeout=wait):
                continue
            try:
                need = (
                    size - len(self._buffer)
                    if not line
                    else min(4096, size - len(self._buffer))
                )
                chunk = os.read(fd, min(65536, max(1, need)))
            except BlockingIOError:
                continue
            except OSError:
                self._failed = True
                raise LiveWorkerError("protocol") from None
            if not chunk:
                self._failed = True
                raise LiveWorkerError("protocol")
            self._buffer.extend(chunk)

    def start(self):
        if self._closed or self._failed:
            raise LiveWorkerError("closed")
        if self._started:
            return
        self._started = True
        cmd, env = self._build_command()
        deadline = time.monotonic() + self._startup_timeout
        try:
            with self._gate():
                self._child = subprocess.Popen(
                    cmd,
                    env=env,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    bufsize=0,
                    start_new_session=True,
                    **self._spawn_options,
                )
            if hasattr(os, "pidfd_open") and hasattr(os, "P_PIDFD"):
                self._pidfd = os.pidfd_open(self._child.pid)
            os.set_blocking(self._child.stdin.fileno(), False)
            os.set_blocking(self._child.stdout.fileno(), False)
        except Exception as exc:
            self._failed = True
            if self._gate is not contextlib.nullcontext:
                if __package__:
                    from . import history_recovery
                else:
                    import history_recovery
                if isinstance(
                    exc,
                    (history_recovery.RecoveryError, workspace_control.ControlError),
                ):
                    raise
            raise LiveWorkerError("startup") from None

        init_msg = {
            "endpoint": self._endpoint,
            "directory": self._directory,
            "timeout": self._worker_timeout,
        }
        if self._status_dir is not None:
            init_msg["status_dir"] = self._status_dir
        if self._db_path is not None:
            init_msg["db_path"] = self._db_path
        init_payload = (json.dumps(init_msg, separators=(",", ":")) + "\n").encode(
            "utf-8"
        )
        if len(init_payload) > MAX_CONTROL:
            self._failed = True
            raise LiveWorkerError("binding")
        startup_wire = (
            self._pending_stdin_prefix + init_payload
            if self._pending_stdin_prefix
            else init_payload
        )
        self._pending_stdin_prefix = b""
        try:
            with self._gate():
                self._write_all(startup_wire, min(deadline, time.monotonic() + 10.0))
        except BaseException:
            self._failed = True
            raise
        try:
            greeting = json.loads(
                self._read_exact(4096, deadline, line=True).decode("utf-8")
            )
        except LiveWorkerError:
            raise
        except Exception:
            self._failed = True
            raise LiveWorkerError("startup") from None
        if greeting != {"protocol": PROTOCOL}:
            self._failed = True
            raise LiveWorkerError("startup")

    def run(
        self,
        action,
        *,
        session=None,
        wire=False,
        if_not_match=None,
        directory=_UNSET,
        timeout=None,
        if_unchanged_disk_state=None,
    ):
        """Send one framed action and return a ``CompletedProcess``-compatible result.

        Never restarts a failed/closed worker or replays a request.
        """
        self.last_export_sha256 = None
        if self._closed or self._failed:
            raise LiveWorkerError("closed")
        if action not in (
            "sessions",
            "export",
            "export-wire",
            "activity",
            "db_session_hashes",
        ):
            raise LiveWorkerError("binding")
        if action in ("export", "export-wire"):
            if (
                not isinstance(session, str)
                or _SESSION_ID_RE.fullmatch(session) is None
            ):
                raise LiveWorkerError("binding")
            if if_not_match is not None and (
                not isinstance(if_not_match, str)
                or _SHA256_HEX_RE.fullmatch(if_not_match) is None
            ):
                raise LiveWorkerError("binding")
        elif session is not None or if_not_match is not None:
            raise LiveWorkerError("binding")
        if directory is not _UNSET:
            if action != "db_session_hashes":
                raise LiveWorkerError("binding")
            if directory is not None:
                _validate_directory(directory)
        if if_unchanged_disk_state is not None:
            if (
                action != "db_session_hashes"
                or not isinstance(if_unchanged_disk_state, str)
                or _SHA256_HEX_RE.fullmatch(if_unchanged_disk_state) is None
            ):
                raise LiveWorkerError("binding")
        if type(wire) is not bool:
            raise LiveWorkerError("binding")

        eff_timeout = self._action_timeout if timeout is None else float(timeout)
        if not math.isfinite(eff_timeout) or eff_timeout <= 0:
            raise LiveWorkerError("binding")
        req_timeout = min(eff_timeout, DEFAULT_ACTION_TIMEOUT)

        if not self._started:
            self.start()

        # Strict liveness & clean-channel check before every request.
        if (
            not self._alive()
            or self._buffer
            or _readable(self._child.stdout.fileno(), timeout=0.0)
        ):
            self._failed = True
            raise LiveWorkerError("protocol")

        self._sequence += 1
        packet = {"id": self._sequence, "action": action, "timeout": req_timeout}
        if session is not None:
            packet["session"] = session
        if action == "export" and wire:
            packet["wire"] = True
        if if_not_match is not None:
            packet["if_not_match"] = if_not_match
        if directory is not _UNSET:
            packet["directory"] = directory
        if if_unchanged_disk_state is not None:
            packet["if_unchanged_disk_state"] = if_unchanged_disk_state
        payload = (json.dumps(packet, separators=(",", ":")) + "\n").encode("utf-8")
        if len(payload) > MAX_CONTROL:
            self._failed = True
            raise LiveWorkerError("binding")

        deadline = time.monotonic() + eff_timeout + 0.5
        try:
            with self._gate():
                self._write_all(payload, min(deadline, time.monotonic() + 5.0))
        except BaseException:
            self._failed = True
            raise
        try:
            header = json.loads(
                self._read_exact(MAX_CONTROL, deadline, line=True).decode("utf-8")
            )
        except LiveWorkerError:
            raise
        except Exception:
            self._failed = True
            raise LiveWorkerError("protocol") from None

        if (
            not isinstance(header, dict)
            or type(header.get("id")) is not int
            or header["id"] != self._sequence
        ):
            self._failed = True
            raise LiveWorkerError("protocol")

        if "http_status" in header:
            if (
                set(header) != {"id", "http_status"}
                or type(header["http_status"]) is not int
            ):
                self._failed = True
                raise LiveWorkerError("protocol")
            self._failed = True
            self._expected_fatal_exit = True
            return subprocess.CompletedProcess([], 1, "", "")

        if "error" in header:
            reason = header["error"]
            if (
                not isinstance(reason, str)
                or reason not in opencode_v2_io.FIXED_MESSAGES
                or not set(header) <= {"id", "error", "pending_reason"}
            ):
                self._failed = True
                raise LiveWorkerError("protocol")
            stderr = opencode_v2_io.MARKER + reason
            detail = header.get("pending_reason")
            if (
                reason == opencode_v2_io.UNSETTLED
                and detail in opencode_v2_io.UNSETTLED_REASONS
            ):
                stderr += "\n" + opencode_v2_io.PENDING_REASON_MARKER + detail
            if reason not in opencode_v2_io.PENDING_MESSAGES:
                self._failed = True
                self._expected_fatal_exit = True
            return subprocess.CompletedProcess([], 2, "", stderr)

        if "activity_error" in header and action == "activity":
            if set(header) != {"id", "activity_error"} or not isinstance(
                header["activity_error"], dict
            ):
                self._failed = True
                raise LiveWorkerError("protocol")
            return subprocess.CompletedProcess(
                [], 0, json.dumps({"activity_error": header["activity_error"]}), ""
            )

        is_export = action in ("export", "export-wire")
        want_wire = action == "export-wire" or (action == "export" and wire)
        if header.get("unchanged") is True:
            if (
                not is_export
                or if_not_match is None
                or set(header) != {"id", "unchanged", "export_sha256", "interrupted"}
                or header.get("export_sha256") != if_not_match
                or type(header.get("interrupted")) is not bool
            ):
                self._failed = True
                raise LiveWorkerError("protocol")
            result = subprocess.CompletedProcess([], 0, b"" if want_wire else "", "")
            result.export_unchanged = True
            result.export_sha256 = header["export_sha256"]
            result.export_interrupted = header["interrupted"]
            self.last_export_sha256 = header["export_sha256"]
            return result

        size = header.get("size")
        payload_limit = action_payload_limit(action)
        allowed_keys = {"id", "size", "wire"} | (
            {"export_sha256", "interrupted"} if is_export else set()
        )
        export_sha256 = header.get("export_sha256") if is_export else None
        export_interrupted = header.get("interrupted") if is_export else None
        if (
            not set(header) <= allowed_keys
            or type(size) is not int
            or not 0 < size <= payload_limit
            or (want_wire and header.get("wire") is not True)
            or (not want_wire and "wire" in header)
            or (
                is_export
                and (
                    not isinstance(export_sha256, str)
                    or _SHA256_HEX_RE.fullmatch(export_sha256) is None
                    or type(export_interrupted) is not bool
                )
            )
        ):
            self._failed = True
            raise LiveWorkerError("protocol")
        body = self._read_exact(size, deadline)
        if want_wire:
            result = subprocess.CompletedProcess([], 0, body, "")
            result.quiet_export_envelope = True
            result.export_sha256 = export_sha256
            result.export_interrupted = export_interrupted
            self.last_export_sha256 = export_sha256
            return result
        try:
            text = body.decode("utf-8")
        except UnicodeError:
            self._failed = True
            raise LiveWorkerError("protocol") from None
        result = subprocess.CompletedProcess([], 0, text, "")
        if is_export:
            result.export_sha256 = export_sha256
            result.export_interrupted = export_interrupted
            self.last_export_sha256 = export_sha256
        return result

    def _raise_for_completed(self, result):
        reason = opencode_v2_io.fixed_message(result.stderr)
        if reason in opencode_v2_io.PENDING_MESSAGES:
            raise LiveWorkerError(
                "pending",
                fixed_message=reason,
                returncode=result.returncode,
                history_pending_reason=opencode_v2_io.pending_reason(result.stderr),
            )
        if reason == opencode_v2_io.HISTORY_TRANSPORT:
            read_failed, audited = _audited_disconnect_flags(self._version)
            raise LiveWorkerError(
                "transport",
                fixed_message=reason,
                returncode=result.returncode,
                history_source_read_failed=True
                if self._version is None
                else read_failed,
                history_audited_disconnect=audited,
            )
        if reason == opencode_v2_io.NOT_READY:
            raise LiveWorkerError(
                "timeout",
                fixed_message=reason,
                returncode=result.returncode,
                history_source_read_failed=True,
            )
        raise LiveWorkerError(
            "contract" if reason is not None else "protocol",
            fixed_message=reason,
            returncode=result.returncode,
        )

    def sessions(self, *, timeout=None):
        result = self.run("sessions", timeout=timeout)
        if result.returncode != 0:
            self._raise_for_completed(result)
        try:
            data = json.loads(result.stdout)
        except (ValueError, RecursionError):
            self._failed = True
            raise LiveWorkerError("protocol") from None
        if not isinstance(data, list):
            self._failed = True
            raise LiveWorkerError("protocol")
        return data

    def export(self, session_id, *, wire=False, timeout=None):
        result = self.run("export", session=session_id, wire=wire, timeout=timeout)
        if result.returncode != 0:
            self._raise_for_completed(result)
        if wire:
            return result.stdout
        try:
            data = json.loads(result.stdout)
        except (ValueError, RecursionError):
            self._failed = True
            raise LiveWorkerError("protocol") from None
        if not isinstance(data, dict):
            self._failed = True
            raise LiveWorkerError("protocol")
        return data

    def export_checked(
        self, session_id, *, wire=False, if_not_match=None, timeout=None
    ):
        """Export a session with cryptographic raw-export SHA-256 unchanged support."""
        result = self.run(
            "export",
            session=session_id,
            wire=wire,
            if_not_match=if_not_match,
            timeout=timeout,
        )
        if result.returncode != 0:
            self._raise_for_completed(result)
        sha256 = getattr(result, "export_sha256", None)
        interrupted = bool(getattr(result, "export_interrupted", False))
        if getattr(result, "export_unchanged", False) is True:
            return None, sha256, True, interrupted
        if wire:
            return result.stdout, sha256, False, interrupted
        try:
            data = json.loads(result.stdout)
        except (ValueError, RecursionError):
            self._failed = True
            raise LiveWorkerError("protocol") from None
        if not isinstance(data, dict):
            self._failed = True
            raise LiveWorkerError("protocol")
        return data, sha256, False, interrupted

    def activity(self, *, timeout=None):
        result = self.run("activity", timeout=timeout)
        if result.returncode != 0:
            self._raise_for_completed(result)
        try:
            data = json.loads(result.stdout)
        except (ValueError, RecursionError):
            self._failed = True
            raise LiveWorkerError("protocol") from None
        if not isinstance(data, dict):
            self._failed = True
            raise LiveWorkerError("protocol")
        return data

    def db_session_hashes(
        self, timeout=60.0, *, directory=_UNSET, if_unchanged_disk_state=None
    ):
        """Compute read-only cryptographic per-session SQLite row hashes."""
        result = self.run(
            "db_session_hashes",
            timeout=timeout,
            directory=directory,
            if_unchanged_disk_state=if_unchanged_disk_state,
        )
        if result.returncode != 0:
            self._raise_for_completed(result)
        try:
            data = json.loads(result.stdout)
        except Exception:
            self._failed = True
            raise LiveWorkerError("protocol") from None
        if (
            not isinstance(data, dict)
            or data.get("ok") is not True
            or type(data.get("available")) is not bool
        ):
            self._failed = True
            raise LiveWorkerError("protocol")
        if data["available"] is False:
            reason = data.get("reason")
            if (
                set(data) != {"ok", "available", "reason"}
                or not isinstance(reason, str)
                or reason not in DB_HASH_UNAVAILABLE_REASONS
            ):
                self._failed = True
                raise LiveWorkerError("protocol")
            return {"ok": True, "available": False, "reason": reason}
        if data.get("disk_unchanged") is True:
            disk_sha = data.get("disk_state_sha256")
            if (
                set(data) != {"ok", "available", "disk_unchanged", "disk_state_sha256"}
                or if_unchanged_disk_state is None
                or not isinstance(disk_sha, str)
                or disk_sha != if_unchanged_disk_state
                or _SHA256_HEX_RE.fullmatch(disk_sha) is None
            ):
                self._failed = True
                raise LiveWorkerError("protocol")
            return data
        allowed_keys = {
            "ok",
            "available",
            "schema_sha256",
            "hashes",
            "ineligible",
            "disk_state_sha256",
        }
        required_keys = {"ok", "available", "schema_sha256", "hashes", "ineligible"}
        disk_sha = data.get("disk_state_sha256")
        if (
            not (required_keys <= set(data) <= allowed_keys)
            or not isinstance(data["schema_sha256"], str)
            or _SHA256_HEX_RE.fullmatch(data["schema_sha256"]) is None
            or not isinstance(data["hashes"], dict)
            or not isinstance(data["ineligible"], list)
            or (
                "disk_state_sha256" in data
                and (
                    not isinstance(disk_sha, str)
                    or _SHA256_HEX_RE.fullmatch(disk_sha) is None
                )
            )
        ):
            self._failed = True
            raise LiveWorkerError("protocol")
        for sid, digest in data["hashes"].items():
            if (
                not isinstance(sid, str)
                or _SESSION_ID_RE.fullmatch(sid) is None
                or not isinstance(digest, str)
                or _SHA256_HEX_RE.fullmatch(digest) is None
            ):
                self._failed = True
                raise LiveWorkerError("protocol")
        for sid in data["ineligible"]:
            if not isinstance(sid, str) or _SESSION_ID_RE.fullmatch(sid) is None:
                self._failed = True
                raise LiveWorkerError("protocol")
        return data

    def publish_status(self, snapshot, *, timeout=2.0):
        """Publish one closed advisory status snapshot to the guest status file.

        Returns ``True`` if the guest persisted the snapshot, ``False`` if status
        output is disabled or best-effort writing failed. Never fails sync on
        guest filesystem errors.
        """
        if self._closed or self._failed:
            raise LiveWorkerError("closed")
        clean = validate_status_snapshot(snapshot)
        if (
            type(timeout) not in (int, float)
            or not math.isfinite(timeout)
            or not 0 < timeout <= DEFAULT_ACTION_TIMEOUT
        ):
            raise LiveWorkerError("binding")
        eff_timeout = float(timeout)
        req_timeout = min(eff_timeout, DEFAULT_ACTION_TIMEOUT)

        if not self._started:
            self.start()

        if (
            not self._alive()
            or self._buffer
            or _readable(self._child.stdout.fileno(), timeout=0.0)
        ):
            self._failed = True
            raise LiveWorkerError("protocol")

        self._sequence += 1
        packet = {
            "id": self._sequence,
            "action": "status",
            "status": clean,
            "timeout": req_timeout,
        }
        payload = (json.dumps(packet, separators=(",", ":")) + "\n").encode("utf-8")
        if len(payload) > MAX_CONTROL:
            self._failed = True
            raise LiveWorkerError("binding")

        deadline = time.monotonic() + eff_timeout + 0.5
        try:
            with self._gate():
                self._write_all(payload, min(deadline, time.monotonic() + 5.0))
        except BaseException:
            self._failed = True
            raise
        try:
            header = json.loads(
                self._read_exact(MAX_CONTROL, deadline, line=True).decode("utf-8")
            )
        except LiveWorkerError:
            raise
        except Exception:
            self._failed = True
            raise LiveWorkerError("protocol") from None

        if (
            not isinstance(header, dict)
            or set(header) != {"id", "status_ok"}
            or type(header.get("id")) is not int
            or header["id"] != self._sequence
            or type(header.get("status_ok")) is not bool
        ):
            self._failed = True
            raise LiveWorkerError("protocol")
        return header["status_ok"]

    def close(self):
        """Close stdin, enforce strict stdout EOF + pidfd reap + ESRCH."""
        if self._closed:
            return
        self._closed = True
        if self._child is None:
            return
        p = self._child
        pidfd = self._pidfd
        self._child = None
        self._pidfd = None
        clean = False
        interruption = None
        try:
            alive_before = (
                (not _readable(pidfd)) if pidfd is not None else (p.poll() is None)
            )
            pre_dirty = bool(self._buffer) or (
                not self._expected_fatal_exit
                and _readable(p.stdout.fileno(), timeout=0.0)
            )
            with contextlib.suppress(OSError):
                p.stdin.close()
            drain_exit = self._aborted or self._timed_out
            if drain_exit:
                drain_deadline = time.monotonic() + _EOF_GRACE
                stdout_fd = p.stdout.fileno()
                while True:
                    left = drain_deadline - time.monotonic()
                    if left <= 0:
                        break
                    fds = (stdout_fd, pidfd) if pidfd is not None else (stdout_fd,)
                    ready = _readable(*fds, timeout=min(0.05, left))
                    if stdout_fd in ready:
                        with contextlib.suppress(BlockingIOError, OSError):
                            chunk = os.read(stdout_fd, 65536)
                            if not chunk and (pidfd is None or pidfd in ready):
                                break
                    if pidfd is not None and pidfd in ready:
                        break
                    if pidfd is None and p.poll() is not None:
                        break
                reaped = _exact_wait(
                    p, pidfd, max(drain_deadline, time.monotonic() + 0.1)
                )
            else:
                reaped = _exact_wait(p, pidfd, time.monotonic() + _EOF_GRACE)
            if not reaped:
                with contextlib.suppress(ProcessLookupError, OSError):
                    os.killpg(p.pid, signal.SIGKILL)
                if pidfd is not None and hasattr(signal, "pidfd_send_signal"):
                    with contextlib.suppress(ProcessLookupError, OSError):
                        signal.pidfd_send_signal(pidfd, signal.SIGKILL)
                _exact_wait(p, pidfd, time.monotonic() + _KILL_GRACE)
                clean = False
            else:
                if self._expected_fatal_exit:
                    ok_status = p.returncode in (0, 2)
                elif drain_exit:
                    ok_status = p.returncode in (0, 2)
                else:
                    ok_status = alive_before and p.returncode == 0
                if drain_exit:
                    # Drain any remaining buffered bytes after exit before checking ESRCH.
                    with contextlib.suppress(BlockingIOError, OSError):
                        while os.read(p.stdout.fileno(), 65536):
                            pass
                    eof_ok = True
                else:
                    eof_ok = (
                        not pre_dirty
                        and not self._buffer
                        and bool(_readable(p.stdout.fileno(), timeout=0.0))
                        and os.read(p.stdout.fileno(), 1) == b""
                    )
                if ok_status and eof_ok:
                    try:
                        os.killpg(p.pid, 0)
                    except ProcessLookupError:
                        clean = True
                    else:
                        clean = False
        except OSError:
            clean = False
        except BaseException as exc:
            clean = False
            interruption = exc
            with contextlib.suppress(BaseException):
                os.killpg(p.pid, signal.SIGKILL)
            if pidfd is not None and hasattr(signal, "pidfd_send_signal"):
                with contextlib.suppress(BaseException):
                    signal.pidfd_send_signal(pidfd, signal.SIGKILL)
            with contextlib.suppress(BaseException):
                _exact_wait(p, pidfd, time.monotonic() + _KILL_GRACE)
        finally:
            with contextlib.suppress(BaseException):
                p.stdin.close()
            with contextlib.suppress(BaseException):
                p.stdout.close()
            if pidfd is not None:
                with contextlib.suppress(BaseException):
                    os.close(pidfd)
        if interruption is not None:
            with contextlib.suppress(AttributeError, TypeError):
                interruption.history_source_cleanup_failed = True
            if isinstance(interruption, SystemExit) and interruption.code in (None, 0):
                interruption.code = 1
            raise interruption
        if not clean:
            raise LiveWorkerError("cleanup", history_source_cleanup_failed=True)

    def __enter__(self):
        try:
            self.start()
        except BaseException:
            with contextlib.suppress(LiveWorkerError):
                self.close()
            raise
        return self

    def __exit__(self, exc_type, exc, tb):
        try:
            self.close()
        except LiveWorkerError as cleanup:
            if exc is None:
                raise
            exc.history_source_cleanup_failed = True
        return False


def busy_session_trees(sessions, active, jobs):
    """Return every active/job session ID and its direct ancestor chain up to root."""
    parent_of = {}
    for item in sessions or ():
        if not isinstance(item, dict):
            continue
        sid = item.get("id")
        parent = item.get("parentID")
        if isinstance(sid, str) and sid and isinstance(parent, str) and parent:
            parent_of[sid] = parent

    seeds = set()
    if isinstance(active, dict):
        for sid in active:
            if isinstance(sid, str) and sid:
                seeds.add(sid)
    if isinstance(jobs, list):
        for job in jobs:
            if not isinstance(job, dict):
                continue
            for key in ("sessionID", "childSessionID", "child_session_id"):
                val = job.get(key)
                if isinstance(val, str) and val:
                    seeds.add(val)

    visited = set()
    for seed in seeds:
        cur = seed
        while cur and cur not in visited:
            visited.add(cur)
            cur = parent_of.get(cur)
    return frozenset(visited)


@contextlib.contextmanager
def host_archive_lock(state_root, *, blocking=True, deadline=None):
    """Exclusive flock on ``<state_root>/.host-archive.lock`` without symlink following.

    When ``blocking=False``, yields ``True`` if acquired or ``False`` immediately
    if held by another process. When ``blocking=True``, retries on unlink/replace
    races and yields ``True`` once held (or ``False`` if ``deadline`` expires).
    """
    root = Path(state_root)
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    lock_path = root / _LOCK_NAME
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    while True:
        if deadline is not None and (
            type(deadline) not in (int, float) or not math.isfinite(deadline)
        ):
            raise ValueError("Invalid host archive lock deadline.")
        if blocking and deadline is not None and time.monotonic() >= deadline:
            yield False
            return
        fd = os.open(lock_path, flags, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
                raise OSError("Unsafe host archive lock file.")
            if stat.S_IMODE(info.st_mode) & 0o077:
                os.fchmod(fd, 0o600)
            use_nonblock = (not blocking) or (deadline is not None)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | (fcntl.LOCK_NB if use_nonblock else 0))
            except BlockingIOError:
                if not blocking:
                    yield False
                    return
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    yield False
                    return
                time.sleep(min(0.05, remaining))
                continue
            try:
                current = os.stat(lock_path, follow_symlinks=False)
            except FileNotFoundError:
                current = None
            if current is None or (current.st_dev, current.st_ino) != (
                info.st_dev,
                info.st_ino,
            ):
                with contextlib.suppress(OSError):
                    fcntl.flock(fd, fcntl.LOCK_UN)
                if not blocking:
                    yield False
                    return
                continue
            try:
                yield True
            finally:
                with contextlib.suppress(OSError):
                    fcntl.flock(fd, fcntl.LOCK_UN)
            return
        finally:
            with contextlib.suppress(OSError):
                os.close(fd)


@contextlib.contextmanager
def try_host_archive_lock(state_root):
    """Non-blocking exclusive lock on ``<state_root>/.host-archive.lock``.

    Yields ``True`` if acquired, or ``False`` immediately if held by another
    sync/process. Never follows symlinks or blocks.
    """
    with host_archive_lock(state_root, blocking=False) as acquired:
        yield acquired


def _check_service_dir(root, deadline):
    """Exact parity with ``history_reader._check_24_host_service`` for an explicit root."""
    category = "host-service-state"
    with history_reader._native_directory(root, deadline, category) as fd:
        identity = (
            None
            if fd is None
            else history_reader._native_directory_identity(os.fstat(fd), category)
        )
        if fd is not None:
            with os.scandir(fd) as entries:
                for count, entry in enumerate(entries, 1):
                    if time.monotonic() >= deadline:
                        raise history_reader.Refusal("deadline")
                    if count > history_reader.MAX_SERVICE_ENTRIES or re.fullmatch(
                        r"service(?:-[A-Za-z0-9._-]+)?\.json", entry.name
                    ):
                        raise history_reader.Refusal(category)
    with history_reader._native_directory(root, deadline, category) as fd:
        current = (
            None
            if fd is None
            else history_reader._native_directory_identity(os.fstat(fd), category)
        )
        if current != identity:
            raise history_reader.Refusal(category)


def _check_host_service(host_env, deadline):
    """Check the REAL host state directory for an active OpenCode service*.json.

    Production passes ``host_env=None`` (because ``private_host_env`` redirects
    ``XDG_STATE_HOME`` to an isolated per-workspace directory), so this inspects
    the real host state dir via ``history_reader._check_24_host_service``.
    Explicit ``host_env`` overrides (used in tests/smokes) resolve ``XDG_STATE_HOME``
    or ``HOME/.local/state`` without falling back to the real host home.
    """
    if not isinstance(host_env, dict):
        history_reader._check_24_host_service(deadline)
        return
    env_state = host_env.get("XDG_STATE_HOME")
    if isinstance(env_state, str) and env_state:
        os_state = os.environ.get("XDG_STATE_HOME")
        if env_state == os_state:
            history_reader._check_24_host_service(deadline)
            return
        _check_service_dir(Path(env_state) / "opencode", deadline)
        return
    env_home = host_env.get("HOME")
    if isinstance(env_home, str) and env_home:
        _check_service_dir(Path(env_home) / ".local" / "state" / "opencode", deadline)
        return
    history_reader._check_24_host_service(deadline)


def _archive_digest_and_size(box, archived):
    """Compute exact canonical SHA-256 matching ``oc_box._write_history_archive``."""
    chunker = getattr(box, "_json_byte_chunks", None)
    digest = hashlib.sha256()
    size = 0
    if callable(chunker):
        for chunk in chunker(archived):
            digest.update(chunk)
            size += len(chunk)
    else:
        raw = (json.dumps(archived, indent=2) + "\n").encode("utf-8")
        digest.update(raw)
        size = len(raw)
    return digest.hexdigest(), size


class LiveBackgroundSync:
    """Paced on-the-fly background sync daemon owned by an active V2 Owner.

    Runs in daemon thread ``oc-box-live-sync``, emits ZERO stdout/stderr,
    and holds 1 ``LiveExportWorker``.
    """

    def __init__(
        self,
        box,
        path,
        data,
        connection,
        *,
        stop_token=None,
        poll_interval=15.0,
        cooldown_polls=2,
        max_sessions_per_cycle=2,
        executable=None,
        host_env=None,
        state_root=None,
        engine_env=None,
        worker_factory=None,
        write_timeout=12.0,
        max_bg_archive_bytes=None,
        expected_version=None,
        status_dir=None,
        max_history_files=None,
        max_history_bytes=None,
        max_run_added_files=None,
        max_run_added_bytes=None,
    ):
        self._box = box
        self._path = Path(path)
        self._data = dict(data)
        self._connection = dict(connection)
        self._stop_token = stop_token
        self._poll_interval = max(0.01, float(poll_interval))
        self._cooldown_polls = max(1, int(cooldown_polls))
        self._max_sessions_per_cycle = max(1, int(max_sessions_per_cycle))
        self._executable = executable
        self._host_env = dict(host_env) if host_env is not None else None
        self._state_root = self._resolve_state_root(state_root)
        self._engine_env = dict(engine_env) if engine_env is not None else None
        self._worker_factory = worker_factory
        self._write_timeout = max(1.0, float(write_timeout))
        self._max_bg_archive_bytes = (
            max(1, int(max_bg_archive_bytes))
            if max_bg_archive_bytes is not None
            else None
        )
        self._expected_version = (
            expected_version
            if expected_version is not None
            else self._data.get("opencode_version")
        )
        self._status_dir = (
            _validate_status_dir(status_dir) if status_dir is not None else None
        )
        self._max_history_files = (
            None if max_history_files is None else max(0, int(max_history_files))
        )
        self._max_history_bytes = (
            None if max_history_bytes is None else max(0, int(max_history_bytes))
        )
        self._max_run_added_files = (
            None if max_run_added_files is None else max(0, int(max_run_added_files))
        )
        self._max_run_added_bytes = (
            None if max_run_added_bytes is None else max(0, int(max_run_added_bytes))
        )
        self._bg_added_files = 0
        self._bg_added_bytes = 0
        self._last_quota_delta = (0, 0)

        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._thread = None
        self._worker = None
        self._started = False
        self._stopped = False

        self._seen = {}  # sid -> (updated_ts, consecutive_count)
        self._busy_updated = {}  # sid -> last observed updated_ts while excluded
        self._clean_watermarks = {}  # sid -> (updated_ts, digest)
        self._db_seed_attempted = False
        self._failed_watermarks = {}  # sid -> (updated_ts, fail_count, retry_after)
        self._deferred_quit_watermarks = {}  # sid -> updated_ts deferred to Quit sync
        self._deferred_unchanged_large = {}  # sid -> updated_ts (unmodified large session)
        self._dirty_sids = set()
        self._touched_sids = set()
        self._host_uncertain_sids = set()
        self._initial_present = None
        self._last_counts = (0, 0, 0, 0, 0)  # synced, total, pending, busy, percent
        self._last_status = None
        self._synced_count = 0
        self._cli_fallback_count = 0
        self._skipped_busy = 0
        self._deferred_host_service = 0
        self._deferred_large = 0
        self._errors = 0
        self._worker_cleanup_clean = True
        self._write_clean = True

    def _effective_max_bg_archive_bytes(self):
        if self._max_bg_archive_bytes is not None:
            return self._max_bg_archive_bytes
        configured = _MAX_BG_ARCHIVE_BYTES
        if type(configured) is int and configured > 0:
            return configured
        return 64 * 1024 * 1024

    def _known_archive_size(self, state_snapshot, sid, archives):
        """Return known private archive size in bytes without reading its content."""
        if not isinstance(state_snapshot, dict):
            return None
        host_sessions = state_snapshot.get("host_sessions")
        host_id = host_sessions.get(sid) if isinstance(host_sessions, dict) else None
        if self._box.valid_session_id(host_id):
            target = archives / (host_id + ".json")
            try:
                info = target.lstat()
                if stat.S_ISREG(info.st_mode) and info.st_size > 0:
                    return info.st_size
            except OSError:
                pass
        for field in ("export_digests", "db_hashes"):
            entries = state_snapshot.get(field)
            entry = entries.get(sid) if isinstance(entries, dict) else None
            if isinstance(entry, dict):
                sz = entry.get("size")
                if type(sz) is int and sz > 0:
                    return sz
        return None

    def _mark_touched(self, *sids):
        valid = [sid for sid in sids if self._box.valid_session_id(sid)]
        if not valid:
            return
        with self._lock:
            self._touched_sids.update(valid)

    def touched_sessions(self):
        with self._lock:
            return frozenset(self._touched_sids)

    def _mark_host_uncertain(self, *sids):
        valid = [sid for sid in sids if self._box.valid_session_id(sid)]
        if not valid:
            return
        with self._lock:
            self._host_uncertain_sids.update(valid)
            self._touched_sids.update(valid)

    def host_uncertain_sessions(self):
        with self._lock:
            return frozenset(self._host_uncertain_sids)

    def _invalidate_mutated_session_state(self, latest_state, sid, archive_id):
        """Durably record host ownership and clear stale checkpoints after a mutated write failure.

        Returns True only when sessions.json was durably persisted; callers must
        fail closed (write_clean=False) if persistence fails.
        """
        if not isinstance(latest_state, dict):
            return False
        latest_state.setdefault("host_sessions", {})[sid] = archive_id
        if isinstance(latest_state.get("synced"), dict):
            latest_state["synced"].pop(sid, None)
        if isinstance(latest_state.get("export_digests"), dict):
            latest_state["export_digests"].pop(sid, None)
        if isinstance(latest_state.get("db_hashes"), dict):
            latest_state["db_hashes"].pop(sid, None)
        latest_state.pop("db_snapshot_stamp", None)
        try:
            self._box.atomic_json(self._box.session_file(self._path), latest_state)
        except OSError:
            return False
        return True

    def _seed_export_digest_unchanged(
        self,
        sid,
        archive_id,
        digest,
        size,
        export_sha256,
        target,
        state_snapshot,
        matcher,
        *,
        already_locked,
    ):
        digest_builder = getattr(self._box, "_export_digest_entry", None)
        if (
            not callable(digest_builder)
            or not isinstance(export_sha256, str)
            or _SHA256_HEX_RE.fullmatch(export_sha256) is None
            or state_snapshot.get("host_sessions", {}).get(sid) != archive_id
        ):
            return
        entry = digest_builder(
            self._data, sid, archive_id, digest, export_sha256, target
        )
        if entry is None:
            return
        existing = state_snapshot.get("export_digests")
        if isinstance(existing, dict) and existing.get(sid) == entry:
            return

        def persist(latest):
            if (
                latest.get("synced", {}).get(sid) != digest
                or latest.get("host_sessions", {}).get(sid) != archive_id
            ):
                return
            if callable(matcher) and not matcher(target, digest, size):
                return
            fresh = digest_builder(
                self._data, sid, archive_id, digest, export_sha256, target
            )
            if fresh is None:
                return
            cur = latest.get("export_digests")
            if isinstance(cur, dict) and cur.get(sid) == fresh:
                return
            if not isinstance(cur, dict):
                latest["export_digests"] = {}
            latest["export_digests"][sid] = fresh
            try:
                self._box.atomic_json(self._box.session_file(self._path), latest)
            except BaseException:
                with self._lock:
                    self._write_clean = False
                raise

        if already_locked:
            persist(state_snapshot)
            return
        if self._stop_event.is_set() or not self._stop_unchanged():
            return
        with try_host_archive_lock(self._state_root) as locked:
            if not locked or self._stop_event.is_set() or not self._stop_unchanged():
                return
            persist(self._box.session_state(self._path))

    def _resolve_state_root(self, state_root):
        if state_root is not None:
            return Path(state_root)
        if self._path.parent.parent.name == "workspaces":
            return self._path.parents[2]
        getter = getattr(self._box, "state_root", None)
        if callable(getter):
            return Path(getter())
        return self._path.parent

    def _stop_unchanged(self):
        if self._stop_token is None:
            return True
        try:
            return bool(workspace_control.unchanged(self._path, self._stop_token))
        except workspace_control.ControlError:
            return False
        except Exception:
            return False

    def _publish_status(
        self,
        worker,
        state,
        *,
        reason=None,
        synced=None,
        total=None,
        pending=None,
        busy=None,
        percent=None,
    ):
        with self._lock:
            last_s, last_t, last_p, last_b, last_pct = self._last_counts
        s = last_s if synced is None else _clamp_count(synced)
        t = last_t if total is None else _clamp_count(total)
        p = last_p if pending is None else _clamp_count(pending)
        b = last_b if busy is None else _clamp_count(busy)
        if percent is not None:
            pct = max(0, min(100, int(percent)))
        elif synced is None and total is None:
            pct = last_pct
        elif state == "starting" and t == 0:
            pct = 0
        else:
            pct = _compute_percent(s, t)
        snapshot = _build_status_snapshot(
            state,
            reason=reason,
            synced=s,
            total=t,
            pending=p,
            busy=b,
            percent=pct,
        )
        with self._lock:
            self._last_counts = (s, t, p, b, pct)
        if not self._stop_event.is_set() and worker is not None:
            publisher = getattr(worker, "publish_status", None)
            if callable(publisher):
                try:
                    publisher(snapshot, timeout=2.0)
                except LiveWorkerError as exc:
                    if exc.category == "aborted":
                        raise
                except Exception:
                    pass
        with self._lock:
            self._last_status = dict(snapshot)

    def last_status(self):
        with self._lock:
            return dict(self._last_status) if self._last_status is not None else None

    def _ensure_worker(self):
        if self._worker is not None:
            return self._worker
        if callable(self._worker_factory):
            worker = self._worker_factory(self._stop_event)
        else:
            default_exec = getattr(self._box, "_DEFAULT_EXEC_COMMAND", None)
            in_container = (
                default_exec is None
                or getattr(self._box, "exec_command", None) is default_exec
            )
            worker = LiveExportWorker(
                {key: self._connection[key] for key in ("url", "password")},
                self._box.container_project(self._data),
                box=self._box,
                data=self._data,
                connection=self._connection,
                engine_env=self._engine_env,
                worker_timeout=None,
                action_timeout=min(30.0, DEFAULT_ACTION_TIMEOUT),
                abort_event=self._stop_event,
                version=self._data.get("opencode_version"),
                status_dir=(
                    self._status_dir
                    if self._status_dir is not None
                    else (STATUS_DEFAULT_DIR if in_container else None)
                ),
            )
        try:
            worker.start()
        except BaseException:
            with contextlib.suppress(Exception):
                worker.close()
            raise
        self._worker = worker
        with self._lock:
            self._worker_cleanup_clean = True
        self._publish_status(
            worker,
            "starting",
            reason=None,
            synced=0,
            total=0,
            pending=0,
            busy=0,
            percent=0,
        )
        return worker

    def _close_worker(self):
        worker = self._worker
        self._worker = None
        if worker is None:
            return True
        try:
            worker.close()
            return True
        except Exception:
            with self._lock:
                self._worker_cleanup_clean = False
                self._errors += 1
            return False

    def _resolve_host_target(self):
        executable = (
            self._executable
            if self._executable is not None
            else self._box.host_command(self._data)[0]
        )
        host_env = (
            self._host_env
            if self._host_env is not None
            else self._box.private_host_env(self._path, self._data)
        )
        cwd = self._path.parent / "controller"
        cwd.mkdir(parents=True, exist_ok=True, mode=0o700)
        return executable, host_env, cwd

    def _archive_via_cli_fallback(
        self,
        executable,
        host_env,
        cwd,
        target,
        archived,
        archive_id,
        *,
        replace,
        latest_state,
        sid,
        deadline,
    ):
        """Silent fenced host ``--pure import`` fallback with one shared deadline."""
        if not host_archive_service._valid_archive_id(archive_id):
            raise host_archive_service.DirectArchiveError("binding", operation="write")
        release = (
            self._expected_version or self._data.get("opencode_version") or "2.0.0"
        )
        fenced_env = host_archive_service._fenced_env(
            host_env, release, operation="write"
        )

        mutated = False

        def run_cli(*arguments, check=True, mutates=False):
            nonlocal mutated
            if self._stop_event.is_set() or not self._stop_unchanged():
                raise host_archive_service.DirectArchiveError(
                    "admission", mutated=mutated
                )
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise host_archive_service.DirectArchiveError(
                    "deadline", operation="write", mutated=mutated
                )
            if mutates:
                mutated = True
            cmd = opencode_compat.command(release, executable, arguments)
            return self._box.run(
                cmd,
                env=fenced_env,
                cwd=cwd,
                stdin=subprocess.DEVNULL,
                capture=True,
                private=True,
                check=check,
                timeout=remaining,
            )

        try:
            if replace:
                quoted_id = quote(archive_id, safe="")
                child_res = run_cli(
                    "api",
                    "get",
                    "/api/session?parentID=" + quoted_id + "&limit=1",
                )
                try:
                    response = json.loads(child_res.stdout)
                except (ValueError, RecursionError):
                    raise host_archive_service.DirectArchiveError("request") from None
                if (
                    not isinstance(response, dict)
                    or not isinstance(response.get("data"), list)
                    or not isinstance(response.get("cursor"), dict)
                    or (
                        not response["data"]
                        and response["cursor"].get("next") is not None
                    )
                ):
                    raise host_archive_service.DirectArchiveError("request")
                if response["data"]:
                    raise host_archive_service.DirectArchiveError("child-sessions")
                run_cli(
                    "--pure",
                    "session",
                    "delete",
                    archive_id,
                    check=False,
                    mutates=True,
                )

            run_cli("--pure", "import", str(target), mutates=True)
            export_res = run_cli("--pure", "export", archive_id)
            try:
                imported = json.loads(export_res.stdout)
            except (ValueError, RecursionError):
                raise host_archive_service.DirectArchiveError("request") from None
            self._box._verify_host_projection(self._path, archived, imported)
        except BaseException as exc:
            if mutated and isinstance(exc, host_archive_service.DirectArchiveError):
                exc.mutated = True
            if mutated:
                if not self._invalidate_mutated_session_state(
                    latest_state, sid, archive_id
                ):
                    with self._lock:
                        self._write_clean = False
            raise

    def _within_history_quota(self, archives, target, incoming_size):
        """Enforce bounded workspace archive totals and per-run background growth."""
        self._last_quota_delta = (0, 0)
        max_files = (
            MAX_WORKSPACE_HISTORY_FILES
            if self._max_history_files is None
            else self._max_history_files
        )
        max_bytes = (
            MAX_WORKSPACE_HISTORY_BYTES
            if self._max_history_bytes is None
            else self._max_history_bytes
        )
        max_run_files = (
            MAX_BG_RUN_ADDED_FILES
            if self._max_run_added_files is None
            else self._max_run_added_files
        )
        max_run_bytes = (
            MAX_BG_RUN_ADDED_BYTES
            if self._max_run_added_bytes is None
            else self._max_run_added_bytes
        )
        if incoming_size < 0 or max_files < 1 or max_bytes < 1:
            return False
        file_count = 0
        total_bytes = 0
        target_exists = False
        target_existing_size = 0
        try:
            with os.scandir(archives) as entries:
                for entry in entries:
                    try:
                        info = entry.stat(follow_symlinks=False)
                    except OSError:
                        return False
                    if not stat.S_ISREG(info.st_mode):
                        continue
                    file_count += 1
                    total_bytes += info.st_size
                    if entry.name == target.name:
                        target_exists = True
                        target_existing_size = info.st_size
        except OSError:
            return False
        delta_files = 0 if target_exists else 1
        delta_bytes = max(0, incoming_size - target_existing_size)
        projected_files = file_count + delta_files
        projected_bytes = total_bytes - target_existing_size + incoming_size
        if projected_files > max_files or projected_bytes > max_bytes:
            return False
        if (
            self._bg_added_files + delta_files > max_run_files
            or self._bg_added_bytes + delta_bytes > max_run_bytes
        ):
            return False
        self._last_quota_delta = (delta_files, delta_bytes)
        return True

    def _poll_activity(self, worker):
        reply = worker.activity(timeout=10.0)
        if "activity_error" in reply:
            raise LiveWorkerError("transport")
        active_env = reply.get("active")
        jobs_env = reply.get("jobs")
        if (
            not isinstance(active_env, dict)
            or not isinstance(active_env.get("data"), dict)
            or not isinstance(jobs_env, dict)
            or not isinstance(jobs_env.get("data"), list)
        ):
            raise LiveWorkerError("protocol")
        return active_env["data"], jobs_env["data"]

    def _seed_watermarks_from_db_hashes(self, worker, sessions, excluded, state):
        """One-time cold-start watermark seeding from verified cryptographic DB hashes."""
        if opencode_compat.major(self._data.get("opencode_version", "1.0.0")) != 2:
            return
        inv_sha_fn = getattr(self._box, "_inventory_item_sha256", None)
        ctx_fn = getattr(self._box, "_db_hash_context", None)
        matcher = getattr(self._box, "_archive_matches_checkpoint", None)
        if not (callable(inv_sha_fn) and callable(ctx_fn) and callable(matcher)):
            return
        db_hashes = state.get("db_hashes")
        synced_map = state.get("synced")
        host_sessions = state.get("host_sessions")
        if (
            not isinstance(db_hashes, dict)
            or not db_hashes
            or not isinstance(synced_map, dict)
            or not isinstance(host_sessions, dict)
        ):
            return
        archives = self._path.parent / "history"
        candidates = {}
        archive_jobs = {}
        for item in sessions:
            if not isinstance(item, dict):
                continue
            sid = item.get("id")
            if not self._box.valid_session_id(sid) or sid in excluded:
                continue
            entry = db_hashes.get(sid)
            if not isinstance(entry, dict):
                continue
            entry_keys = set(entry)
            if entry_keys == {"sha256", "ctx", "size"}:
                pass
            elif (
                entry_keys == {"sha256", "ctx", "size", "interrupted"}
                and entry.get("interrupted") is True
            ):
                pass
            else:
                continue
            time_obj = item.get("time")
            updated = time_obj.get("updated") if isinstance(time_obj, dict) else None
            if type(updated) not in (int, float) or not math.isfinite(updated):
                continue
            checkpoint = synced_map.get(sid)
            host_id = host_sessions.get(sid)
            if (
                not isinstance(checkpoint, str)
                or _SHA256_HEX_RE.fullmatch(checkpoint) is None
                or not self._box.valid_session_id(host_id)
                or not isinstance(entry.get("sha256"), str)
                or _SHA256_HEX_RE.fullmatch(entry["sha256"]) is None
                or not isinstance(entry.get("ctx"), str)
                or _SHA256_HEX_RE.fullmatch(entry["ctx"]) is None
                or type(entry.get("size")) is not int
                or entry["size"] <= 0
            ):
                continue
            try:
                inv_sha = inv_sha_fn(item)
            except Exception:
                continue
            if (
                not isinstance(inv_sha, str)
                or _SHA256_HEX_RE.fullmatch(inv_sha) is None
            ):
                continue
            target = archives / (host_id + ".json")
            candidates[sid] = (updated, host_id, checkpoint, inv_sha, entry, target)
            archive_jobs.setdefault((target, checkpoint, entry["size"]), None)

        if not candidates:
            return

        import concurrent.futures

        def _abortable_match(*args):
            if self._stop_event.is_set() or not self._stop_unchanged():
                return False
            return bool(matcher(*args))

        max_workers = min(8, max(1, os.cpu_count() or 4), len(archive_jobs))
        verified_keys = {}
        raw_snapshot = None
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=max_workers, thread_name_prefix="oc-box-bg-seed"
        ) as pool:
            futures = {key: pool.submit(_abortable_match, *key) for key in archive_jobs}
            try:
                raw_snapshot = worker.db_session_hashes(timeout=30.0)
            except LiveWorkerError as exc:
                if exc.category == "aborted" or self._stop_event.is_set():
                    raise
                if getattr(worker, "_failed", False):
                    self._close_worker()
                raw_snapshot = None
            except Exception:
                raw_snapshot = None
            finally:
                stopping = self._stop_event.is_set() or not self._stop_unchanged()
                usable = (
                    not stopping
                    and isinstance(raw_snapshot, dict)
                    and raw_snapshot.get("ok") is True
                    and raw_snapshot.get("available") is True
                )
                if not usable:
                    for fut in futures.values():
                        fut.cancel()
                else:
                    for key, fut in futures.items():
                        try:
                            verified_keys[key] = bool(fut.result())
                        except Exception:
                            verified_keys[key] = False

        if self._stop_event.is_set() or not self._stop_unchanged():
            return
        if (
            not isinstance(raw_snapshot, dict)
            or raw_snapshot.get("ok") is not True
            or raw_snapshot.get("available") is not True
        ):
            return
        schema_sha256 = raw_snapshot.get("schema_sha256")
        hashes = raw_snapshot.get("hashes")
        ineligible_raw = raw_snapshot.get("ineligible")
        if (
            not isinstance(schema_sha256, str)
            or _SHA256_HEX_RE.fullmatch(schema_sha256) is None
            or not isinstance(hashes, dict)
            or not isinstance(ineligible_raw, (list, set, frozenset))
        ):
            return
        ineligible = frozenset(ineligible_raw)
        for sid, (
            updated,
            host_id,
            checkpoint,
            inv_sha,
            entry,
            target,
        ) in candidates.items():
            if sid in ineligible:
                continue
            live_db_sha = hashes.get(sid)
            if (
                not isinstance(live_db_sha, str)
                or _SHA256_HEX_RE.fullmatch(live_db_sha) is None
            ):
                continue
            if entry["sha256"] != live_db_sha:
                self._dirty_sids.add(sid)
                continue
            try:
                if entry.get("interrupted") is True:
                    expected_ctx = ctx_fn(
                        self._data,
                        sid,
                        host_id,
                        checkpoint,
                        schema_sha256,
                        inv_sha,
                        interrupted=True,
                    )
                else:
                    expected_ctx = ctx_fn(
                        self._data, sid, host_id, checkpoint, schema_sha256, inv_sha
                    )
            except Exception:
                continue
            if entry["ctx"] != expected_ctx:
                self._dirty_sids.add(sid)
                continue
            if verified_keys.get((target, checkpoint, entry["size"])) is not True:
                self._dirty_sids.add(sid)
                continue
            self._clean_watermarks[sid] = (updated, checkpoint)

    def _cycle(self):
        if self._stop_event.is_set() or not self._stop_unchanged():
            self._stop_event.set()
            return

        worker = self._ensure_worker()
        active, jobs = self._poll_activity(worker)
        sessions = worker.sessions(timeout=15.0)
        active_excluded = busy_session_trees(sessions, active, [])
        excluded = busy_session_trees(sessions, active, jobs)
        if active_excluded:
            self._mark_touched(*active_excluded)
        present = set()
        busy_sids = set()
        synced_sids = set()
        pending_sids = set()
        candidates = []
        backed_off_failed = False
        deferred_quit = False
        cycle_had_error = False
        now_mono = time.monotonic()

        state = self._box.session_state(self._path)
        synced_map = state.get("synced", {}) if isinstance(state, dict) else {}

        if not self._db_seed_attempted:
            self._db_seed_attempted = True
            if (
                not self._clean_watermarks
                and isinstance(state, dict)
                and isinstance(state.get("db_hashes"), dict)
                and bool(state["db_hashes"])
                and callable(getattr(worker, "db_session_hashes", None))
            ):
                self._seed_watermarks_from_db_hashes(worker, sessions, excluded, state)
                if self._stop_event.is_set() or not self._stop_unchanged():
                    self._stop_event.set()
                    return
                if self._worker is None:
                    return

        for item in sessions:
            if not isinstance(item, dict):
                continue
            sid = item.get("id")
            if not self._box.valid_session_id(sid):
                continue
            present.add(sid)
            updated = item.get("time", {}).get("updated")
            current_digest = synced_map.get(sid)
            if sid in excluded:
                busy_sids.add(sid)
                prev_seen = self._seen.pop(sid, None)
                prev_busy = self._busy_updated.get(sid)
                if prev_seen is not None and prev_busy is None:
                    prev_busy = prev_seen[0]
                self._busy_updated[sid] = updated
                self._clean_watermarks.pop(sid, None)
                self._failed_watermarks.pop(sid, None)
                self._deferred_quit_watermarks.pop(sid, None)
                self._deferred_unchanged_large.pop(sid, None)
                self._dirty_sids.add(sid)
                if (
                    sid in active_excluded
                    or current_digest is None
                    or (prev_busy is not None and prev_busy != updated)
                ):
                    self._mark_touched(sid)
                continue
            self._busy_updated.pop(sid, None)
            if type(updated) not in (int, float):
                self._seen.pop(sid, None)
                if current_digest is not None and sid not in self._dirty_sids:
                    synced_sids.add(sid)
                else:
                    pending_sids.add(sid)
                continue
            prev = self._seen.get(sid)
            if prev is not None and prev[0] == updated:
                count = prev[1] + 1
            else:
                if prev is not None:
                    self._dirty_sids.add(sid)
                    self._mark_touched(sid)
                self._failed_watermarks.pop(sid, None)
                self._deferred_quit_watermarks.pop(sid, None)
                self._deferred_unchanged_large.pop(sid, None)
                count = 1
            self._seen[sid] = (updated, count)
            watermark_clean = current_digest is not None and self._clean_watermarks.get(
                sid
            ) == (updated, current_digest)
            if watermark_clean:
                self._dirty_sids.discard(sid)
                self._failed_watermarks.pop(sid, None)
                self._deferred_quit_watermarks.pop(sid, None)
                self._deferred_unchanged_large.pop(sid, None)
                synced_sids.add(sid)
            elif (
                current_digest is not None
                and sid not in self._dirty_sids
                and sid not in self._clean_watermarks
            ):
                synced_sids.add(sid)
            else:
                pending_sids.add(sid)
            if count < self._cooldown_polls:
                continue
            if watermark_clean:
                continue
            if (
                sid in self._deferred_quit_watermarks
                and self._deferred_quit_watermarks[sid] == updated
            ):
                deferred_quit = True
                synced_sids.discard(sid)
                pending_sids.add(sid)
                continue
            if (
                sid in self._deferred_unchanged_large
                and self._deferred_unchanged_large[sid] == updated
                and current_digest is not None
                and sid not in self._dirty_sids
            ):
                continue
            failed_info = self._failed_watermarks.get(sid)
            if (
                failed_info is not None
                and failed_info[0] == updated
                and now_mono < failed_info[2]
            ):
                backed_off_failed = True
                synced_sids.discard(sid)
                pending_sids.add(sid)
                continue
            priority = 0 if sid in pending_sids else 1
            candidates.append((priority, updated, sid))

        for stale in list(self._seen):
            if stale not in present:
                self._seen.pop(stale, None)
                self._clean_watermarks.pop(stale, None)
                self._failed_watermarks.pop(stale, None)
                self._deferred_quit_watermarks.pop(stale, None)
                self._deferred_unchanged_large.pop(stale, None)
                self._dirty_sids.discard(stale)
        for stale in list(self._clean_watermarks):
            if stale not in present:
                self._clean_watermarks.pop(stale, None)
        for stale in list(self._failed_watermarks):
            if stale not in present:
                self._failed_watermarks.pop(stale, None)
        for stale in list(self._deferred_quit_watermarks):
            if stale not in present:
                self._deferred_quit_watermarks.pop(stale, None)
        for stale in list(self._deferred_unchanged_large):
            if stale not in present:
                self._deferred_unchanged_large.pop(stale, None)
        for stale in list(self._dirty_sids):
            if stale not in present:
                self._dirty_sids.discard(stale)
        for stale in list(self._busy_updated):
            if stale not in present:
                self._busy_updated.pop(stale, None)

        if self._initial_present is None:
            self._initial_present = set(present)
        else:
            new_sids = present - self._initial_present
            if new_sids:
                self._mark_touched(*new_sids)
                self._initial_present.update(new_sids)

        total = len(present)

        def publish_counts(st, *, reason=None):
            self._publish_status(
                worker,
                st,
                reason=reason,
                synced=len(synced_sids),
                total=total,
                pending=len(pending_sids),
                busy=len(busy_sids),
            )

        def publish_summary(*, in_progress=False, no_candidates=False):
            if not pending_sids and not busy_sids:
                publish_counts("synced")
            elif backed_off_failed or cycle_had_error:
                publish_counts("error", reason="error")
            elif busy_sids and (no_candidates or not pending_sids):
                if no_candidates:
                    with self._lock:
                        self._skipped_busy += 1
                publish_counts("paused", reason="active")
            elif in_progress:
                publish_counts("syncing")
            elif (
                deferred_quit
                and pending_sids
                and not (pending_sids - set(self._deferred_quit_watermarks))
            ):
                publish_counts("deferred", reason="quit-sync")
            elif pending_sids:
                publish_counts("syncing")

        if not candidates:
            publish_summary(no_candidates=True)
            return

        candidates.sort(key=lambda item: (item[0], -item[1], item[2]))
        archives = self._path.parent / "history"
        archives.mkdir(parents=True, exist_ok=True, mode=0o700)
        needs_summary_publish = True
        bg_size_cap = self._effective_max_bg_archive_bytes()
        write_budget = 1 if active else self._max_sessions_per_cycle
        export_budget = max(
            write_budget, min(20, max(self._max_sessions_per_cycle * 10, 20))
        )
        writes_done = 0
        exports_done = 0

        for _priority, updated, sid in candidates:
            if writes_done >= write_budget or exports_done >= export_budget:
                break
            if self._stop_event.is_set() or not self._stop_unchanged():
                self._stop_event.set()
                return

            active_now, jobs_now = self._poll_activity(worker)
            if active_now:
                write_budget = min(write_budget, 1)
            active_now_excluded = busy_session_trees(sessions, active_now, [])
            busy_now = busy_session_trees(sessions, active_now, jobs_now)
            newly_busy = active_now_excluded | (busy_now - excluded)
            if newly_busy:
                self._mark_touched(*newly_busy)
            if sid in busy_now:
                with self._lock:
                    self._skipped_busy += 1
                self._seen.pop(sid, None)
                self._clean_watermarks.pop(sid, None)
                self._failed_watermarks.pop(sid, None)
                self._deferred_quit_watermarks.pop(sid, None)
                self._deferred_unchanged_large.pop(sid, None)
                self._dirty_sids.add(sid)
                self._mark_touched(sid)
                synced_sids.discard(sid)
                pending_sids.discard(sid)
                busy_sids.add(sid)
                needs_summary_publish = True
                if writes_done >= write_budget:
                    break
                continue
            if writes_done >= write_budget:
                break

            state_pre = self._box.session_state(self._path)
            known_size = self._known_archive_size(state_pre, sid, archives)
            if known_size is not None and known_size > bg_size_cap:
                if (
                    sid not in pending_sids
                    and sid not in self._dirty_sids
                    and state_pre.get("synced", {}).get(sid) is not None
                ):
                    # Unmodified large session without a cold-start DB seed: leave
                    # Quit's db_session_hashes fastpath to verify it without paying
                    # a giant background HTTP export.
                    self._deferred_unchanged_large[sid] = updated
                    needs_summary_publish = True
                    continue
                self._deferred_quit_watermarks[sid] = updated
                self._dirty_sids.add(sid)
                self._mark_touched(sid)
                synced_sids.discard(sid)
                pending_sids.add(sid)
                deferred_quit = True
                with self._lock:
                    self._deferred_large += 1
                needs_summary_publish = True
                continue

            if sid in pending_sids:
                publish_counts("syncing")

            exports_done += 1
            eligible_fn = getattr(self._box, "_eligible_export_digest", None)
            export_checked_fn = getattr(worker, "export_checked", None)
            if_not_match = None
            if (
                sid not in self._host_uncertain_sids
                and callable(eligible_fn)
                and callable(export_checked_fn)
            ):
                try:
                    if_not_match = eligible_fn(
                        self._data,
                        state_pre,
                        sid,
                        archives,
                        allow_background=True,
                    )
                except TypeError:
                    if_not_match = None
            try:
                if if_not_match is not None:
                    (
                        exported,
                        export_sha256,
                        unchanged,
                        _interrupted,
                    ) = export_checked_fn(sid, if_not_match=if_not_match, timeout=30.0)
                else:
                    exported = worker.export(sid, timeout=30.0)
                    export_sha256 = getattr(worker, "last_export_sha256", None)
                    unchanged = False
            except LiveWorkerError as exc:
                if exc.category == "pending":
                    self._mark_touched(sid)
                    self._seen.pop(sid, None)
                    if sid in synced_sids:
                        synced_sids.discard(sid)
                        pending_sids.add(sid)
                    needs_summary_publish = True
                    continue
                raise

            if unchanged:
                checkpoint = state_pre.get("synced", {}).get(sid)
                self._clean_watermarks[sid] = (updated, checkpoint)
                self._failed_watermarks.pop(sid, None)
                self._deferred_quit_watermarks.pop(sid, None)
                self._deferred_unchanged_large.pop(sid, None)
                self._dirty_sids.discard(sid)
                pending_sids.discard(sid)
                synced_sids.add(sid)
                needs_summary_publish = True
                continue

            self._box.validate_session_export(exported, sid)
            if opencode_compat.directory(exported) != self._box.container_project(
                self._data
            ):
                needs_summary_publish = True
                continue

            archived = self._box.archive_session(
                exported, self._data, copy_payload=False
            )
            del exported
            archive_id = archived["info"]["id"]
            target = archives / (archive_id + ".json")

            digest, size = _archive_digest_and_size(self._box, archived)
            state_now = self._box.session_state(self._path)
            checkpoint = state_now.get("synced", {}).get(sid)
            matcher = getattr(self._box, "_archive_matches_checkpoint", None)
            file_matches = (
                bool(matcher(target, digest, size))
                if callable(matcher)
                else target.is_file()
            )
            if (
                sid not in self._host_uncertain_sids
                and checkpoint == digest
                and file_matches
            ):
                self._seed_export_digest_unchanged(
                    sid,
                    archive_id,
                    digest,
                    size,
                    export_sha256,
                    target,
                    state_now,
                    matcher,
                    already_locked=False,
                )
                self._clean_watermarks[sid] = (updated, digest)
                self._failed_watermarks.pop(sid, None)
                self._deferred_quit_watermarks.pop(sid, None)
                self._deferred_unchanged_large.pop(sid, None)
                self._dirty_sids.discard(sid)
                pending_sids.discard(sid)
                synced_sids.add(sid)
                needs_summary_publish = True
                continue

            if size > bg_size_cap:
                # Session archive exceeds the bounded background write budget;
                # leave the existing private/host archive untouched and defer
                # the up-to-300s import cleanly to foreground Quit/manual sync.
                self._deferred_quit_watermarks[sid] = updated
                self._dirty_sids.add(sid)
                self._mark_touched(sid)
                synced_sids.discard(sid)
                pending_sids.add(sid)
                deferred_quit = True
                with self._lock:
                    self._deferred_large += 1
                needs_summary_publish = True
                continue

            if sid not in pending_sids:
                synced_sids.discard(sid)
                pending_sids.add(sid)
                publish_counts("syncing")

            if self._stop_event.is_set() or not self._stop_unchanged():
                self._stop_event.set()
                return

            with try_host_archive_lock(self._state_root) as locked:
                if not locked:
                    with self._lock:
                        self._skipped_busy += 1
                    publish_counts("deferred", reason="lock-busy")
                    return

                executable, host_env, cwd = self._resolve_host_target()
                try:
                    _check_host_service(self._host_env, time.monotonic() + 1.0)
                except history_reader.Refusal:
                    with self._lock:
                        self._deferred_host_service += 1
                    publish_counts("deferred", reason="host-service")
                    return

                self._box._require_resolved_history_write(self._path, self._data)
                if not self._stop_unchanged():
                    self._stop_event.set()
                    return
                if self._stop_event.is_set():
                    return

                # Once past this point, allow this single host write to drain
                # cooperatively unless external stop intent changes.
                latest_state = self._box.session_state(self._path)
                latest_checkpoint = latest_state.get("synced", {}).get(sid)
                file_matches_now = (
                    bool(matcher(target, digest, size))
                    if callable(matcher)
                    else target.is_file()
                )
                if (
                    sid not in self._host_uncertain_sids
                    and latest_checkpoint == digest
                    and file_matches_now
                ):
                    self._seed_export_digest_unchanged(
                        sid,
                        archive_id,
                        digest,
                        size,
                        export_sha256,
                        target,
                        latest_state,
                        matcher,
                        already_locked=True,
                    )
                    self._clean_watermarks[sid] = (updated, digest)
                    self._failed_watermarks.pop(sid, None)
                    self._deferred_quit_watermarks.pop(sid, None)
                    self._deferred_unchanged_large.pop(sid, None)
                    self._dirty_sids.discard(sid)
                    pending_sids.discard(sid)
                    synced_sids.add(sid)
                    needs_summary_publish = True
                    continue
                replace = (
                    sid in latest_state.get("host_sessions", {})
                    or sid in self._host_uncertain_sids
                )
                self._last_quota_delta = (0, 0)
                if not self._within_history_quota(archives, target, size):
                    prev_fail = self._failed_watermarks.get(sid)
                    fail_count = (
                        prev_fail[1] + 1
                        if prev_fail is not None and prev_fail[0] == updated
                        else 1
                    )
                    delay = min(
                        300.0,
                        self._poll_interval * (2 ** min(fail_count, 6)),
                    )
                    self._failed_watermarks[sid] = (
                        updated,
                        fail_count,
                        time.monotonic() + delay,
                    )
                    synced_sids.discard(sid)
                    pending_sids.add(sid)
                    cycle_had_error = True
                    with self._lock:
                        self._errors += 1
                    publish_counts("error", reason="error")
                    needs_summary_publish = False
                    continue
                quota_delta_files, quota_delta_bytes = self._last_quota_delta
                self._mark_touched(sid)

                try:
                    written_digest = self._box._write_history_archive(
                        target, archived, latest_checkpoint
                    )
                except BaseException:
                    with self._lock:
                        self._write_clean = False
                    raise
                self._bg_added_files += quota_delta_files
                self._bg_added_bytes += quota_delta_bytes
                direct_limit = host_archive_service.direct_archive_limit()
                direct_cap = max(0, direct_limit - 8192)
                try:
                    target_size = target.stat().st_size
                except OSError:
                    target_size = None
                use_cli_fallback = target_size is not None and target_size > int(
                    direct_cap * 1.5
                )
                direct_fn = host_archive_service.archive_session_direct
                use_dict_fastpath = (
                    not use_cli_fallback
                    and getattr(direct_fn, "__module__", "")
                    == host_archive_service.__name__
                )
                payload_bytes = None
                if not use_cli_fallback:
                    if use_dict_fastpath:
                        payload_len = target_size if target_size is not None else 0
                    else:
                        payload_bytes = json.dumps(
                            archived, separators=(",", ":")
                        ).encode("utf-8")
                        payload_len = len(payload_bytes)
                        if payload_len > direct_cap:
                            use_cli_fallback = True
                            payload_bytes = None
                else:
                    payload_len = target_size
                # Keep background writes strictly within Quit's 35s stop window so
                # shutdown never times out waiting for an in-flight daemon write;
                # foreground Quit/manual sync owns longer up-to-300s imports.
                bg_cap = max(self._write_timeout, _MAX_BG_WRITE_TIMEOUT)
                effective_timeout = host_archive_service.scaled_archive_timeout(
                    payload_len, base=self._write_timeout, maximum=bg_cap
                )
                write_deadline = time.monotonic() + effective_timeout

                @contextlib.contextmanager
                def write_gate():
                    if not self._stop_unchanged():
                        raise host_archive_service.DirectArchiveError("admission")
                    yield

                mutated_state_persisted = True
                try:
                    if not use_cli_fallback:
                        try:
                            if use_dict_fastpath:
                                readback = direct_fn(
                                    executable,
                                    host_env,
                                    cwd,
                                    archive_id,
                                    payload_bytes=None,
                                    archive_dict=archived,
                                    replace=replace,
                                    expected_version=self._expected_version,
                                    gate=write_gate,
                                    deadline=write_deadline,
                                )
                            else:
                                readback = direct_fn(
                                    executable,
                                    host_env,
                                    cwd,
                                    archive_id,
                                    payload_bytes,
                                    replace=replace,
                                    expected_version=self._expected_version,
                                    gate=write_gate,
                                    deadline=write_deadline,
                                )
                        except host_archive_service.DirectArchiveError as exc:
                            if (
                                exc.category in ("oversize", "unsupported")
                                and not exc.mutated
                                and not exc.history_destination_cleanup_failed
                            ):
                                use_cli_fallback = True
                            else:
                                if exc.mutated:
                                    # Durably record host ownership and clear stale
                                    # checkpoints for both replace=True and replace=False
                                    # so Quit, recovery, and manual sync always re-import
                                    # cleanly even across process crashes.
                                    mutated_state_persisted = (
                                        self._invalidate_mutated_session_state(
                                            latest_state, sid, archive_id
                                        )
                                    )
                                    if not mutated_state_persisted:
                                        with self._lock:
                                            self._write_clean = False
                                raise
                        finally:
                            payload_bytes = None

                    if use_cli_fallback:
                        self._archive_via_cli_fallback(
                            executable,
                            host_env,
                            cwd,
                            target,
                            archived,
                            archive_id,
                            replace=replace,
                            latest_state=latest_state,
                            sid=sid,
                            deadline=write_deadline,
                        )
                        with self._lock:
                            self._cli_fallback_count += 1
                    else:
                        try:
                            self._box._verify_host_projection(
                                self._path, archived, readback
                            )
                        except BaseException:
                            mutated_state_persisted = (
                                self._invalidate_mutated_session_state(
                                    latest_state, sid, archive_id
                                )
                            )
                            if not mutated_state_persisted:
                                with self._lock:
                                    self._write_clean = False
                            raise
                except Exception as exc:
                    clean_deadline_timeout = (
                        isinstance(exc, host_archive_service.DirectArchiveError)
                        and exc.category == "deadline"
                        and not exc.history_destination_cleanup_failed
                        and not use_cli_fallback
                        and (not exc.mutated or mutated_state_persisted)
                    )
                    if clean_deadline_timeout:
                        # Direct-archive child retirement was positively verified
                        # (waitid + stdout EOF + killpg ESRCH), only this session's
                        # host archive was touched, and any mutated checkpoint was
                        # durably invalidated in sessions.json. Keep workspace-wide
                        # write_clean intact so Quit preserves db_session_hashes
                        # for untouched sessions, while forcing a full re-import
                        # and readback verification of this session on Quit and
                        # stopping repeated 25s background retries for this
                        # unchanged watermark.
                        if exc.mutated:
                            self._mark_host_uncertain(sid)
                        else:
                            self._mark_touched(sid)
                        self._deferred_quit_watermarks[sid] = updated
                        self._failed_watermarks.pop(sid, None)
                        self._dirty_sids.add(sid)
                        synced_sids.discard(sid)
                        pending_sids.add(sid)
                        deferred_quit = True
                        with self._lock:
                            self._errors += 1
                        if self._stop_event.is_set() or not self._stop_unchanged():
                            self._stop_event.set()
                            return
                        publish_summary()
                        needs_summary_publish = False
                        continue
                    uncertain = (
                        not isinstance(exc, host_archive_service.DirectArchiveError)
                        or exc.mutated
                        or exc.history_destination_cleanup_failed
                    )
                    if uncertain:
                        self._mark_host_uncertain(sid)
                        with self._lock:
                            self._write_clean = False
                    if self._stop_event.is_set() or not self._stop_unchanged():
                        self._stop_event.set()
                        return
                    prev_fail = self._failed_watermarks.get(sid)
                    fail_count = (
                        prev_fail[1] + 1
                        if prev_fail is not None and prev_fail[0] == updated
                        else 1
                    )
                    delay = (
                        0.0
                        if fail_count == 1
                        else min(
                            300.0,
                            self._poll_interval * (2 ** min(fail_count - 1, 6)),
                        )
                    )
                    self._failed_watermarks[sid] = (
                        updated,
                        fail_count,
                        time.monotonic() + delay,
                    )
                    self._dirty_sids.add(sid)
                    self._mark_touched(sid)
                    synced_sids.discard(sid)
                    pending_sids.add(sid)
                    cycle_had_error = True
                    with self._lock:
                        self._errors += 1
                    publish_counts("error", reason="error")
                    needs_summary_publish = False
                    continue

                latest_state.setdefault("sessions", [])
                if sid not in latest_state["sessions"]:
                    latest_state["sessions"].append(sid)
                latest_state.setdefault("synced", {})[sid] = written_digest
                latest_state.setdefault("host_sessions", {})[sid] = archive_id
                digest_builder = getattr(self._box, "_export_digest_entry", None)
                entry = None
                if (
                    callable(digest_builder)
                    and isinstance(export_sha256, str)
                    and _SHA256_HEX_RE.fullmatch(export_sha256) is not None
                ):
                    entry = digest_builder(
                        self._data,
                        sid,
                        archive_id,
                        written_digest,
                        export_sha256,
                        target,
                    )
                if entry is not None:
                    if not isinstance(latest_state.get("export_digests"), dict):
                        latest_state["export_digests"] = {}
                    latest_state["export_digests"][sid] = entry
                elif isinstance(latest_state.get("export_digests"), dict):
                    latest_state["export_digests"].pop(sid, None)
                if isinstance(latest_state.get("db_hashes"), dict):
                    latest_state["db_hashes"].pop(sid, None)
                latest_state.pop("db_snapshot_stamp", None)
                try:
                    self._box.atomic_json(
                        self._box.session_file(self._path), latest_state
                    )
                except BaseException:
                    with self._lock:
                        self._write_clean = False
                    raise

                self._clean_watermarks[sid] = (updated, written_digest)
                self._failed_watermarks.pop(sid, None)
                self._deferred_quit_watermarks.pop(sid, None)
                self._deferred_unchanged_large.pop(sid, None)
                self._dirty_sids.discard(sid)
                self._mark_touched(sid)
                pending_sids.discard(sid)
                synced_sids.add(sid)
                with self._lock:
                    self._host_uncertain_sids.discard(sid)
                    self._synced_count += 1
                writes_done += 1
                publish_summary(in_progress=(writes_done < write_budget))
                needs_summary_publish = bool(
                    pending_sids and writes_done < write_budget
                )

        if needs_summary_publish and not self._stop_event.is_set():
            publish_summary()

    def _run(self):
        try:
            while not self._stop_event.is_set():
                try:
                    self._cycle()
                except LiveWorkerError as exc:
                    if exc.category == "aborted" or self._stop_event.is_set():
                        break
                    with self._lock:
                        self._errors += 1
                    if (
                        self._worker is not None
                        and not getattr(self._worker, "_failed", False)
                        and self._worker._alive()
                    ):
                        self._publish_status(self._worker, "error", reason="error")
                    self._close_worker()
                except Exception:
                    if self._stop_event.is_set():
                        break
                    with self._lock:
                        self._errors += 1
                    if (
                        self._worker is not None
                        and self._worker._alive()
                        and not getattr(self._worker, "_failed", False)
                    ):
                        self._publish_status(self._worker, "error", reason="error")
                    elif self._worker is not None and not self._worker._alive():
                        self._close_worker()
                if self._stop_event.wait(self._poll_interval):
                    break
        finally:
            self._close_worker()

    def start(self):
        with self._lock:
            if self._started:
                return self
            self._started = True
            self._thread = threading.Thread(
                target=self._run, name="oc-box-live-sync", daemon=True
            )
            contextvars.Context().run(self._thread.start)
        return self

    def is_alive(self):
        with self._lock:
            return bool(self._thread is not None and self._thread.is_alive())

    def metrics(self):
        with self._lock:
            alive = self._thread.is_alive() if self._thread is not None else False
            return {
                "synced_count": self._synced_count,
                "cli_fallback_count": self._cli_fallback_count,
                "skipped_busy": self._skipped_busy,
                "deferred_host_service": self._deferred_host_service,
                "deferred_large": self._deferred_large,
                "errors": self._errors,
                "clean_stop": (not alive) and self._worker_cleanup_clean,
                "write_clean": self._write_clean,
            }

    def stop(self, timeout=15.0):
        self._stop_event.set()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=max(0.0, float(timeout)))
        with self._lock:
            self._stopped = True
            alive = thread.is_alive() if thread is not None else False
            if alive:
                self._write_clean = False
            clean_stop = (not alive) and self._worker_cleanup_clean
            write_clean = (not alive) and self._write_clean
            return {
                "synced_count": self._synced_count,
                "cli_fallback_count": self._cli_fallback_count,
                "skipped_busy": self._skipped_busy,
                "deferred_host_service": self._deferred_host_service,
                "deferred_large": self._deferred_large,
                "errors": self._errors,
                "clean_stop": clean_stop,
                "write_clean": write_clean,
                "touched_sessions": sorted(self._touched_sids),
                "host_uncertain_sessions": sorted(self._host_uncertain_sids),
            }

    def __enter__(self):
        return self.start()

    def __exit__(self, exc_type, exc, tb):
        self.stop()
        return False


def probe_activity_worker(
    box,
    data,
    connection,
    *,
    timeout=30,
    interval=0.2,
    engine_env=None,
    worker_factory=None,
    after_exit_cancel=False,
):
    """Run ``wait_history``'s 2 quiet pairs via 1 lightweight loopback worker.

    Preserves the exact validation, timeout diagnostics, recovery-hint, and
    compatibility-category contract of ``workspace_service.wait_history``
    without cold native CLI boots.
    """
    phase = "foreground-query"
    observation = "unavailable"
    kind_observation = "unavailable"
    last_counts = {}
    profile = history_reader.snapshot_profile(data.get("opencode_version"))
    kinds = history_reader.SNAPSHOT_JOB_KINDS.get(profile, frozenset(("shell",)))
    recognized_kinds = ("shell", "subagent", "image")
    if profile in history_reader.SNAPSHOT_24_PLUS:
        recognized_kinds += ("video", "codemode")
    insufficient = (
        "insufficient-job-observations"
        if "subagent" in kinds
        else "insufficient-shell-observations"
    )
    job_pairs = 0
    foreground_pairs = 0
    foreground_observed = False
    compatibility_reason = None
    recovery_reason = insufficient
    complete_pairs = 0
    last_complete = None
    last_query = "unavailable"
    last_query_budget = None
    last_query_outcome = "unavailable"
    queries = {
        name: {"count": 0, "total": 0.0, "max": 0.0}
        for name in ("foreground-query", "background-query")
    }

    def timing_diagnostic():
        def count(value):
            return str(value) if value < 10000 else "9999+"

        def duration(value):
            if value is None:
                return "unavailable"
            return f"{max(0, value):.3f}s" if value < 10000 else "9999+s"

        summary = "; ".join(
            f"{name}-queries={count(query['count'])}, "
            f"total={duration(query['total'])}, max={duration(query['max'])}"
            for name in ("foreground", "background")
            for query in (queries[name + "-query"],)
        )
        age = None if last_complete is None else time.monotonic() - last_complete
        metrics = {
            "complete_pairs": min(complete_pairs, 9999),
            **last_counts,
        }
        for name in ("foreground", "background"):
            query = queries[name + "-query"]
            metrics[name + "_queries"] = min(query["count"], 9999)
            for aggregate in ("total", "max"):
                metrics[name + "_" + aggregate + "_ms"] = int(
                    max(0, min(query[aggregate], 9999)) * 1000
                )
        for name, value in (
            ("remaining_ms", last_query_budget),
            ("last_complete_age_ms", age),
        ):
            if value is not None:
                metrics[name] = int(max(0, min(value, 9999)) * 1000)
        lifecycle_output.record(
            "history.wait",
            level="debug",
            stage=phase,
            reason="timeout",
            outcome="failure",
            metrics=metrics,
        )
        return (
            f"History wait timing: complete-pairs={count(complete_pairs)}; {summary}; "
            f"last-query={last_query}, remaining-at-start={duration(last_query_budget)}, "
            f"outcome={last_query_outcome}; last-complete-age={duration(age)}."
        )

    def record_query(query_name, elapsed, outcome):
        nonlocal last_query, last_query_outcome
        elapsed = max(0.0, float(elapsed))
        last_query = query_name
        query = queries[query_name]
        query["count"] += 1
        query["total"] += elapsed
        query["max"] = max(query["max"], elapsed)
        last_query_outcome = outcome

    def fail(category):
        if category == "activity-timeout":
            diagnostic = (
                f"History wait timeout: phase={phase}; "
                f"last complete job kinds: {kind_observation}; "
                f"last complete observation: {observation}."
            )
            timing = timing_diagnostic()
            lifecycle_output.fixed_detail("debug", diagnostic)
            lifecycle_output.fixed_detail("debug", timing)
            error = box.HistoryWaitTimeout(
                diagnostic,
                recovery_eligible=job_pairs >= 2 or foreground_pairs >= 2,
                recovery_reason=recovery_reason,
                timing_diagnostic=timing,
                interrupted_foreground=foreground_observed,
            )
            if compatibility_reason is not None:
                error.history_compatibility_category = compatibility_reason
            raise error from None
        error = box.BoxError(f"OpenCode 2.x history wait failed ({category}).")
        error.interrupted_foreground = foreground_observed
        error.history_retryable = (
            category == "activity-api-failed" and compatibility_reason is None
        )
        if category in ("invalid-active-response", "invalid-jobs-response"):
            error.history_compatibility_category = category
        elif compatibility_reason is not None:
            error.history_compatibility_category = compatibility_reason
        lifecycle_output.record(
            "history.wait",
            level="debug",
            stage=phase,
            reason=(
                "schema"
                if getattr(error, "history_compatibility_category", None) is not None
                else "transport"
                if category == "activity-api-failed"
                else "refused"
            ),
            outcome="failure",
        )
        raise error from None

    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout < 0
        or isinstance(interval, bool)
        or not isinstance(interval, (int, float))
        or not math.isfinite(interval)
        or interval <= 0
    ):
        fail("invalid-wait-options")

    deadline = time.monotonic() + timeout

    def remaining():
        budget = deadline - time.monotonic()
        if budget <= 0:
            fail("activity-timeout")
        return budget

    def active_items(response):
        value = response.get("data") if isinstance(response, dict) else None
        if not isinstance(value, dict) or any(
            not box.valid_session_id(ident)
            or not isinstance(state, dict)
            or state.get("type") != "running"
            for ident, state in value.items()
        ):
            return None
        return value

    def job_items(response):
        value = response.get("data") if isinstance(response, dict) else None
        if not isinstance(value, list) or any(
            not isinstance(job, dict)
            or not isinstance(job.get("id"), str)
            or not job["id"]
            or not box.valid_session_id(job.get("sessionID"))
            or job.get("kind") not in recognized_kinds
            or job.get("status") not in ("running", "completed", "error", "cancelled")
            for job in value
        ):
            return None
        return value

    def validate_active(response):
        nonlocal foreground_observed, foreground_pairs, job_pairs, recovery_reason
        value = active_items(response)
        if value is not None:
            foreground_observed = bool(value)
        if value is None or not value:
            foreground_pairs = 0
        if value is None or bool(value):
            job_pairs = 0
            recovery_reason = (
                "invalid-active-response" if value is None else "foreground-active"
            )
        return value

    def validate_jobs(response):
        nonlocal foreground_pairs, job_pairs, recovery_reason
        value = job_items(response)
        if value is None or any(job["kind"] not in kinds for job in value):
            foreground_pairs = 0
        if value is None or not value or any(job["kind"] not in kinds for job in value):
            job_pairs = 0
            if value is None:
                recovery_reason = "invalid-jobs-response"
            else:
                recovery_reason = "jobs-empty" if not value else "non-shell-jobs"
        return value

    worker = None
    if callable(worker_factory):
        worker = worker_factory()
    else:
        worker = LiveExportWorker(
            {key: connection[key] for key in ("url", "password")},
            box.container_project(data),
            box=box,
            data=data,
            connection=connection,
            engine_env=engine_env,
            worker_timeout=min(max(timeout + 15.0, 30.0), DEFAULT_WORKER_TIMEOUT),
            action_timeout=min(max(timeout, 1.0), 60.0),
            startup_timeout=min(max(timeout, 1.0), 45.0),
            version=data.get("opencode_version"),
        )

    caught = None
    try:
        budget = remaining()
        phase = "foreground-query"
        last_query, last_query_budget = phase, budget
        started_start = time.monotonic()
        try:
            worker.start()
        except (
            LiveWorkerError,
            OSError,
            ValueError,
            RecursionError,
            subprocess.SubprocessError,
        ) as err:
            timed_out = getattr(err, "category", None) == "timeout"
            record_query(
                "foreground-query",
                time.monotonic() - started_start,
                "subprocess-timeout" if timed_out else "failed",
            )
            if not timed_out:
                job_pairs = 0
                foreground_pairs = 0
                recovery_reason = "activity-api-failed"
            remaining()
            fail("activity-api-failed")

        quiet = 0
        last_static_sig = None
        static_pairs = 0
        static_since = None
        while True:
            budget = remaining()
            phase = "foreground-query"
            last_query, last_query_budget = phase, budget
            started = time.monotonic()
            try:
                reply = worker.activity(timeout=min(60.0, budget))
            except (
                LiveWorkerError,
                OSError,
                ValueError,
                RecursionError,
                subprocess.SubprocessError,
            ) as err:
                timed_out = getattr(err, "category", None) == "timeout"
                record_query(
                    "foreground-query",
                    time.monotonic() - started,
                    "subprocess-timeout" if timed_out else "failed",
                )
                if not timed_out:
                    job_pairs = 0
                    foreground_pairs = 0
                    recovery_reason = "activity-api-failed"
                remaining()
                fail("activity-api-failed")

            if "activity_error" in reply:
                err_info = reply["activity_error"]
                err_phase = err_info.get("phase")
                err_kind = err_info.get("kind")
                timed_out = err_kind == "timeout"
                if err_phase == "background":
                    record_query(
                        "foreground-query",
                        err_info.get("foreground_s", 0.0),
                        "returned",
                    )
                    active = validate_active(err_info.get("active"))
                    if active is None:
                        remaining()
                        fail("invalid-active-response")
                    phase = "background-query"
                    last_query_budget = max(0.0, deadline - time.monotonic())
                    record_query(
                        "background-query",
                        err_info.get("elapsed_s", 0.0),
                        "subprocess-timeout" if timed_out else "failed",
                    )
                    if err_kind == "json":
                        compatibility_reason = "invalid-jobs-response"
                else:
                    record_query(
                        "foreground-query",
                        err_info.get("elapsed_s", 0.0),
                        "subprocess-timeout" if timed_out else "failed",
                    )
                    if err_kind == "json":
                        compatibility_reason = "invalid-active-response"
                if not timed_out:
                    job_pairs = 0
                    foreground_pairs = 0
                    recovery_reason = "activity-api-failed"
                remaining()
                fail("activity-api-failed")

            record_query("foreground-query", reply.get("foreground_s", 0.0), "returned")
            active = validate_active(reply.get("active"))
            if active is None:
                remaining()
                fail("invalid-active-response")

            phase = "background-query"
            last_query_budget = max(0.0, deadline - time.monotonic())
            record_query("background-query", reply.get("background_s", 0.0), "returned")
            jobs = validate_jobs(reply.get("jobs"))
            remaining()
            if jobs is None:
                fail("invalid-jobs-response")

            counts = {"foreground": len(active)}
            for status in ("running", "completed", "error", "cancelled"):
                counts["jobs-" + status] = sum(job["status"] == status for job in jobs)
            observation = ", ".join(
                f"{name}={value if value < 10000 else '9999+'}"
                for name, value in counts.items()
            )
            kind_counts = {
                kind: sum(job["kind"] == kind for job in jobs)
                for kind in recognized_kinds
            }
            kind_observation = ", ".join(
                f"{kind}={count if count < 10000 else '9999+'}"
                for kind, count in kind_counts.items()
            )
            last_counts = {
                name.replace("-", "_"): min(count, 9999)
                for name, count in (counts | kind_counts).items()
            }
            complete_pairs += 1
            last_complete = time.monotonic()
            job_pairs = (
                job_pairs + 1
                if not active and jobs and all(job["kind"] in kinds for job in jobs)
                else 0
            )
            foreground_pairs = (
                foreground_pairs + 1
                if profile in history_reader.SUBAGENT_SNAPSHOT_PROFILES
                and active
                and all(job["kind"] in kinds for job in jobs)
                else 0
            )
            if job_pairs:
                recovery_reason = insufficient
            quiet = quiet + 1 if not active and not jobs else 0
            if quiet == 2:
                return
            if after_exit_cancel and (active or jobs):
                sig = (
                    frozenset(active.keys()),
                    frozenset((job["id"], job["kind"], job["status"]) for job in jobs),
                )
                if sig == last_static_sig:
                    static_pairs += 1
                else:
                    last_static_sig = sig
                    static_pairs = 1
                    static_since = last_complete
                static_elapsed = last_complete - static_since
                if (
                    not active
                    and job_pairs >= 10
                    and static_pairs >= 10
                    and static_elapsed >= 2.0
                ) or (
                    active
                    and foreground_pairs >= 15
                    and static_pairs >= 15
                    and static_elapsed >= 3.0
                ):
                    phase = "poll-delay"
                    fail("activity-timeout")
            elif after_exit_cancel:
                last_static_sig = None
                static_pairs = 0
                static_since = None
            phase = "poll-delay"
            time.sleep(min(interval, remaining()))
    except BaseException as exc:
        caught = exc
        raise
    finally:
        try:
            worker.close()
        except LiveWorkerError:
            if caught is not None:
                caught.history_source_cleanup_failed = True
            else:
                cleanup_err = box.BoxError("OpenCode 2.x history wait cleanup failed.")
                cleanup_err.history_source_cleanup_failed = True
                raise cleanup_err from None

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
MAX_PAYLOAD = opencode_v2_io.HISTORY_WORKER_PAYLOAD
DEFAULT_WORKER_TIMEOUT = 600.0
DEFAULT_ACTION_TIMEOUT = 180.0
DEFAULT_STARTUP_TIMEOUT = 45.0
_MAX_WORKER_TIMEOUT = 86400.0
_EOF_GRACE = 5.0
_KILL_GRACE = 2.0
_MAX_BG_WRITE_TIMEOUT = 25.0
_LOCK_NAME = ".host-archive.lock"

_SESSION_ID_RE = re.compile(r"ses[A-Za-z0-9_-]{1,253}")
_SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")

STATUS_DEFAULT_DIR = "/dev/shm/oc-box-history-sync"
STATUS_STATES = frozenset(
    ("starting", "syncing", "synced", "paused", "deferred", "error")
)
STATUS_REASONS = frozenset(("active", "host-service", "lock-busy", "error"))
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


# Compact stdlib-only worker executed via ``python3 -I -S -B -c``.
# Never receives provider secrets; only the ephemeral loopback endpoint travels
# over the private stdin pipe, and os.environ is cleared immediately.
WORKER_SCRIPT = r"""import base64, hashlib, http.client, json, math, os, re, select, socket, stat, sys, time
from urllib.parse import quote, urlparse

os.environ.clear()
os.environ.update({"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})
os.umask(0o077)

PROTOCOL = "oc-box.live-history/1"
MAX_CONTROL = 65536
MAX_PAYLOAD = 1073741824
MAX_ACTION = 180.0
QUIET_WIRE_LIMIT = 16 * 1024 * 1024
KEEPALIVE_IDLE_MAX = 3.5

TMPFS_MAGIC = 0x01021994
PROC_SUPER_MAGIC = 0x9FA0
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
READ_FLAGS = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
STATUS_STATES = frozenset(("starting", "syncing", "synced", "paused", "deferred", "error"))
STATUS_REASONS = frozenset(("active", "host-service", "lock-busy", "error"))
STATUS_FIELDS = frozenset(("version", "state", "reason", "synced", "total", "pending", "busy", "percent", "updated_at"))
STATUS_MAX_COUNT = 99999
STATUS_MAX_BYTES = 4096
STATUS_FILE = "status.json"

ENDPOINT = "Invalid private OpenCode 2.x endpoint."
NOT_READY = "Private OpenCode 2.x server did not become ready."
INVENTORY = "Invalid OpenCode 2.x session inventory."
INVENTORY_ENTRY = "Invalid OpenCode 2.x session inventory entry."
INVENTORY_INCONSISTENT = "Inconsistent OpenCode 2.x session inventory."
INVENTORY_CURSOR = "Invalid OpenCode 2.x session inventory cursor."
HISTORY = "Invalid OpenCode 2.x projected history."
HISTORY_MESSAGE = "Invalid OpenCode 2.x projected message."
HISTORY_INCONSISTENT = "Inconsistent OpenCode 2.x projected history."
HISTORY_CURSOR = "Invalid OpenCode 2.x projected history cursor."
EXPORT = "Invalid OpenCode 2.x history export."
ACTIVITY = "Invalid OpenCode 2.x activity response."
HISTORY_TRANSPORT = "Private OpenCode 2.x history source connection was interrupted."
UNSETTLED = "OpenCode 2.x history is unsettled; retry sync after completion."
CHANGED = "OpenCode 2.x history changed or omitted messages; retry sync."
WORKER = "OpenCode 2.x history worker failed."
PENDING = frozenset((UNSETTLED, CHANGED))
INTERRUPTED = "ocBoxInterrupted"


class FixedError(ValueError):
    def __init__(self, message, pending_reason=None):
        super().__init__(message)
        self.pending_reason = pending_reason


class _HTTPStatus(Exception):
    def __init__(self, code):
        self.code = code


def _remaining(deadline, maximum=MAX_ACTION):
    if deadline is None:
        return maximum
    left = deadline - time.monotonic()
    if not math.isfinite(left) or left <= 0:
        raise FixedError(NOT_READY)
    return min(maximum, left)


def _read_quiet_wire(body):
    if not body or len(body) > QUIET_WIRE_LIMIT or not body.startswith(b'{"data":'):
        return (json.loads(body) if body else None), b""
    try:
        text = body.decode("utf-8")
    except UnicodeError:
        return json.loads(body), b""
    dup = False

    def pairs(items):
        nonlocal dup
        obj = dict(items)
        dup |= len(obj) != len(items)
        return obj

    val = json.loads(text, object_pairs_hook=pairs)
    if not isinstance(val, dict) or set(val) != {"data"}:
        return val, b""
    return val, b"" if dup else body


class _KeepAlive:
    def __init__(self, port, password):
        self.port = port
        self.auth = "Basic " + base64.b64encode(("opencode:" + password).encode("utf-8")).decode("ascii")
        self.conn = None
        self.last_used = 0.0

    def close(self):
        if self.conn is not None:
            try:
                self.conn.close()
            except Exception:
                pass
            self.conn = None

    def _prepare(self, timeout):
        if self.conn is not None:
            sock = self.conn.sock
            stale = sock is None or (time.monotonic() - self.last_used >= KEEPALIVE_IDLE_MAX)
            if not stale:
                try:
                    stale = bool(select.select([sock], [], [], 0)[0])
                except OSError:
                    stale = True
            if stale:
                self.close()
        if self.conn is None:
            self.conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
            self.conn.connect()
            try:
                self.conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass

    def get(self, path, deadline, *, raw=False, with_bytes=False, activity=False):
        headers = {
            "Authorization": self.auth,
            "Content-Type": "application/json",
            "Connection": "keep-alive",
        }
        try:
            timeout = _remaining(deadline, 60.0)
            self._prepare(timeout)
            self.conn.sock.settimeout(_remaining(deadline, 60.0))
            self.conn.request("GET", path, headers=headers)
            self.conn.sock.settimeout(_remaining(deadline, 60.0))
            resp = self.conn.getresponse()
            if 300 <= resp.status < 400:
                self.close()
                raise FixedError(ENDPOINT)
            if resp.status >= 400:
                self.close()
                raise _HTTPStatus(resp.status)
            chunks = []
            while not resp.isclosed():
                self.conn.sock.settimeout(_remaining(deadline, 60.0))
                chunk = resp.read(65536)
                if not chunk:
                    if resp.length:
                        raise http.client.IncompleteRead(b"".join(chunks), resp.length)
                    break
                chunks.append(chunk)
            body = b"".join(chunks)
            self.last_used = time.monotonic()
            if resp.will_close or (resp.getheader("connection") or "").lower() == "close":
                self.close()
        except FixedError:
            self.close()
            raise
        except _HTTPStatus:
            raise
        except (TimeoutError, socket.timeout):
            self.close()
            if activity:
                raise
            raise FixedError(HISTORY_TRANSPORT) from None
        except (ConnectionError, http.client.HTTPException, OSError):
            self.close()
            if activity:
                raise ConnectionError("transport") from None
            raise FixedError(HISTORY_TRANSPORT) from None
        if raw:
            parsed, wire = _read_quiet_wire(body)
            return parsed, wire, body
        if with_bytes:
            return (json.loads(body) if body else None), body
        return json.loads(body) if body else None


def _session_inventory(client, directory, deadline):
    query = "/api/session?directory=" + quote(directory, safe="") + "&order=asc&limit=100"
    values, ids, cursors = [], set(), set()
    cursor = None
    while True:
        page = client.get(query + ("&cursor=" + quote(cursor, safe="") if cursor else ""), deadline)
        if not isinstance(page, dict) or not isinstance(page.get("data"), list) or not isinstance(page.get("cursor"), dict):
            raise FixedError(INVENTORY)
        for item in page["data"]:
            if not isinstance(item, dict):
                raise FixedError(INVENTORY_ENTRY)
            ident = item.get("id")
            if (
                not isinstance(ident, str)
                or ident in ids
                or not isinstance(item.get("location"), dict)
                or item.get("location", {}).get("directory") != directory
            ):
                raise FixedError(INVENTORY_INCONSISTENT)
            ids.add(ident)
            values.append(item)
        cursor = page["cursor"].get("next")
        if cursor is None:
            return values
        if not isinstance(cursor, str) or not cursor or cursor in cursors:
            raise FixedError(INVENTORY_CURSOR)
        cursors.add(cursor)


def _checked_export(client, ident, deadline, *, want_wire=False, if_not_match=None):
    route = "/api/session/" + quote(ident, safe="") + "/message?limit=100"
    expected, ids, cursors = [], set(), set()
    omitted, trailing = 0, False
    cursor = None
    while True:
        page = client.get(
            route + ("&cursor=" + quote(cursor, safe="") if cursor else "&order=asc"),
            deadline,
        )
        if not isinstance(page, dict) or not isinstance(page.get("data"), list) or not isinstance(page.get("cursor"), dict):
            raise FixedError(HISTORY)
        for msg in page["data"]:
            if not isinstance(msg, dict) or not isinstance(msg.get("id"), str):
                raise FixedError(HISTORY_MESSAGE)
            if msg["id"] in ids:
                raise FixedError(HISTORY_INCONSISTENT)
            kind = msg.get("type")
            if kind in ("shell", "compaction") and msg.get("status") == "running":
                raise FixedError(UNSETTLED, "running-shell" if kind == "shell" else "running-compaction")
            trailing = kind == "assistant" and msg.get("time", {}).get("completed") is None
            ids.add(msg["id"])
            if trailing:
                omitted += 1
            else:
                expected.append(msg)
        cursor = page["cursor"].get("next")
        if cursor is not None and (not isinstance(cursor, str) or not cursor):
            raise FixedError(HISTORY_CURSOR)
        if not page["data"] or cursor is None:
            break
        if cursor in cursors:
            raise FixedError(HISTORY_CURSOR)
        cursors.add(cursor)
    if trailing:
        raise FixedError(UNSETTLED, "assistant-tail")
    exp_path = "/api/experimental/session/" + quote(ident, safe="") + "/export"
    wire = b""
    if want_wire:
        resp, wire, raw_bytes = client.get(exp_path, deadline, raw=True)
    else:
        resp, raw_bytes = client.get(exp_path, deadline, with_bytes=True)
    if not isinstance(resp, dict) or not isinstance(resp.get("data"), dict):
        raise FixedError(EXPORT)
    exported = resp["data"]
    if exported.get("messages") != expected:
        raise FixedError(CHANGED, "source-changed")
    if omitted:
        act = client.get("/api/session/active", deadline)
        if not isinstance(act, dict) or not isinstance(act.get("data"), dict):
            raise FixedError(ACTIVITY)
        if ident in act["data"]:
            raise FixedError(UNSETTLED, "active-session")
    hasher = hashlib.sha256(f"v1:{omitted}:".encode("ascii"))
    hasher.update(raw_bytes)
    export_sha256 = hasher.hexdigest()
    del raw_bytes
    if if_not_match is not None and export_sha256 == if_not_match:
        return None, export_sha256, bool(omitted)
    if omitted:
        exported = {**exported, INTERRUPTED: {"assistant": omitted}}
        wire = b""
    if want_wire:
        if wire:
            return wire, export_sha256, bool(omitted)
        return json.dumps({"data": exported}, separators=(",", ":")).encode("utf-8"), export_sha256, bool(omitted)
    return json.dumps(exported, separators=(",", ":")).encode("utf-8"), export_sha256, bool(omitted)


def _activity_probe(client, deadline):
    t0 = time.monotonic()
    try:
        active = client.get("/api/session/active", deadline, activity=True)
    except (TimeoutError, socket.timeout):
        return None, {"phase": "foreground", "kind": "timeout", "elapsed_s": max(0.0, time.monotonic() - t0)}
    except FixedError as exc:
        kind = "timeout" if str(exc) == NOT_READY else "transport"
        return None, {"phase": "foreground", "kind": kind, "elapsed_s": max(0.0, time.monotonic() - t0)}
    except _HTTPStatus:
        return None, {"phase": "foreground", "kind": "http", "elapsed_s": max(0.0, time.monotonic() - t0)}
    except ValueError:
        return None, {"phase": "foreground", "kind": "json", "elapsed_s": max(0.0, time.monotonic() - t0)}
    except Exception:
        return None, {"phase": "foreground", "kind": "transport", "elapsed_s": max(0.0, time.monotonic() - t0)}
    fg_s = max(0.0, time.monotonic() - t0)
    t1 = time.monotonic()
    try:
        jobs = client.get("/api/experimental/job", deadline, activity=True)
    except (TimeoutError, socket.timeout):
        return None, {"phase": "background", "kind": "timeout", "elapsed_s": max(0.0, time.monotonic() - t1), "foreground_s": fg_s, "active": active}
    except FixedError as exc:
        kind = "timeout" if str(exc) == NOT_READY else "transport"
        return None, {"phase": "background", "kind": kind, "elapsed_s": max(0.0, time.monotonic() - t1), "foreground_s": fg_s, "active": active}
    except _HTTPStatus:
        return None, {"phase": "background", "kind": "http", "elapsed_s": max(0.0, time.monotonic() - t1), "foreground_s": fg_s, "active": active}
    except ValueError:
        return None, {"phase": "background", "kind": "json", "elapsed_s": max(0.0, time.monotonic() - t1), "foreground_s": fg_s, "active": active}
    except Exception:
        return None, {"phase": "background", "kind": "transport", "elapsed_s": max(0.0, time.monotonic() - t1), "foreground_s": fg_s, "active": active}
    bg_s = max(0.0, time.monotonic() - t1)
    return {"active": active, "jobs": jobs, "foreground_s": fg_s, "background_s": bg_s}, None


def _on_fs(fd, magic):
    import ctypes
    result = (ctypes.c_long * 32)()
    libc = ctypes.CDLL(None)
    return libc.fstatfs(ctypes.c_int(fd), ctypes.byref(result)) == 0 and result[0] == magic


def _self_writer():
    pid = os.getpid()
    proc = os.open("/proc", DIR_FLAGS)
    try:
        if not _on_fs(proc, PROC_SUPER_MAGIC):
            raise ValueError("procfs")
        pdir = os.open(str(pid), DIR_FLAGS, dir_fd=proc)
        try:
            sfd = os.open("stat", READ_FLAGS, dir_fd=pdir)
            try:
                info = os.fstat(sfd)
                if not stat.S_ISREG(info.st_mode) or info.st_dev != os.fstat(pdir).st_dev:
                    raise ValueError("stat")
                raw = os.read(sfd, 4096)
            finally:
                os.close(sfd)
        finally:
            os.close(pdir)
    finally:
        os.close(proc)
    prefix, end, tail = raw.rpartition(b") ")
    fields = tail.split()
    if not end or not prefix.startswith(f"{pid} (".encode("ascii")) or len(fields) <= 19:
        raise ValueError("stat-parse")
    token = fields[19]
    if not re.fullmatch(rb"[0-9]{1,16}", token):
        raise ValueError("ticks")
    ticks = int(token)
    if ticks <= 0 or ticks > (2**53 - 1):
        raise ValueError("ticks")
    return {"pid": pid, "start_ticks": ticks}


def _validate_status(snap):
    if not isinstance(snap, dict) or set(snap) != STATUS_FIELDS:
        return None
    if type(snap["version"]) is not int or snap["version"] != 1:
        return None
    if not isinstance(snap["state"], str) or snap["state"] not in STATUS_STATES:
        return None
    reason = snap["reason"]
    if reason is not None and (not isinstance(reason, str) or reason not in STATUS_REASONS):
        return None
    for key in ("synced", "total", "pending", "busy"):
        val = snap[key]
        if type(val) is not int or not 0 <= val <= STATUS_MAX_COUNT:
            return None
    pct = snap["percent"]
    if type(pct) is not int or not 0 <= pct <= 100:
        return None
    ts = snap["updated_at"]
    if type(ts) not in (int, float) or not math.isfinite(ts) or not 0 < ts <= (2**53 - 1):
        return None
    return {
        "version": 1,
        "state": snap["state"],
        "reason": reason,
        "synced": snap["synced"],
        "total": snap["total"],
        "pending": snap["pending"],
        "busy": snap["busy"],
        "percent": pct,
        "updated_at": float(ts),
    }


def _private_reg(info, uid):
    return (
        stat.S_ISREG(info.st_mode)
        and info.st_uid == uid
        and stat.S_IMODE(info.st_mode) == 0o600
        and info.st_nlink == 1
    )


class _StatusStore:
    def __init__(self, status_dir):
        parts = [p for p in status_dir.rstrip("/").split("/") if p]
        if not parts or any(p in (".", "..") for p in parts):
            raise ValueError("status-dir")
        self.parent_parts = parts[:-1]
        self.leaf = parts[-1]
        self.under_shm = len(parts) >= 2 and parts[0] == "dev" and parts[1] == "shm"
        self.uid = os.geteuid()
        self.generation = os.urandom(16).hex()
        self.writer = _self_writer()
        self.parent_fd = None
        self.dir_fd = None
        self.published = None
        self._counter = 0

        fd = os.open("/", DIR_FLAGS)
        try:
            for idx, part in enumerate(self.parent_parts):
                nxt = os.open(part, DIR_FLAGS, dir_fd=fd)
                os.close(fd)
                fd = nxt
                if self.under_shm and idx == 1:
                    mode = os.fstat(fd).st_mode
                    if not _on_fs(fd, TMPFS_MAGIC) or ((mode & 0o022) and not (mode & stat.S_ISVTX)):
                        raise ValueError("shm")
            self.parent_fd = fd
            fd = None
            try:
                os.mkdir(self.leaf, 0o700, dir_fd=self.parent_fd)
            except FileExistsError:
                pass
            self.dir_fd = os.open(self.leaf, DIR_FLAGS, dir_fd=self.parent_fd)
            self._check()
        except Exception:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            self.close()
            raise

    def _check(self):
        pinfo = os.fstat(self.parent_fd)
        dinfo = os.fstat(self.dir_fd)
        linfo = os.stat(self.leaf, dir_fd=self.parent_fd, follow_symlinks=False)
        if (
            (linfo.st_dev, linfo.st_ino) != (dinfo.st_dev, dinfo.st_ino)
            or dinfo.st_dev != pinfo.st_dev
            or not stat.S_ISDIR(dinfo.st_mode)
            or dinfo.st_uid != self.uid
            or stat.S_IMODE(dinfo.st_mode) != 0o700
            or (self.under_shm and not _on_fs(self.dir_fd, TMPFS_MAGIC))
        ):
            raise ValueError("dir-check")

    def write(self, snap):
        clean = _validate_status(snap)
        if clean is None:
            return False
        self._check()
        record = {
            **clean,
            "generation": self.generation,
            "writer": self.writer,
        }
        payload = (json.dumps(record, separators=(",", ":")) + "\n").encode("utf-8")
        if len(payload) > STATUS_MAX_BYTES:
            return False
        try:
            cur = os.stat(STATUS_FILE, dir_fd=self.dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            cur = None
        if cur is not None and not _private_reg(cur, self.uid):
            return False
        self._counter += 1
        tmp = f".status-{self.writer['pid']}-{self.generation[:8]}-{self._counter}.tmp"
        created = False
        try:
            tfd = os.open(
                tmp,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o600,
                dir_fd=self.dir_fd,
            )
            created = True
            try:
                os.fchmod(tfd, 0o600)
                view = memoryview(payload)
                while view:
                    n = os.write(tfd, view)
                    if n <= 0:
                        raise OSError("short-write")
                    view = view[n:]
                tinfo = os.fstat(tfd)
                stamp = (tinfo.st_dev, tinfo.st_ino)
            finally:
                os.close(tfd)
            self._check()
            os.replace(tmp, STATUS_FILE, src_dir_fd=self.dir_fd, dst_dir_fd=self.dir_fd)
            created = False
            self.published = stamp
            return True
        finally:
            if created:
                try:
                    os.unlink(tmp, dir_fd=self.dir_fd)
                except OSError:
                    pass

    def close(self):
        try:
            if self.published is not None and self.dir_fd is not None and self.parent_fd is not None:
                try:
                    self._check()
                    info = os.stat(STATUS_FILE, dir_fd=self.dir_fd, follow_symlinks=False)
                    if _private_reg(info, self.uid) and (info.st_dev, info.st_ino) == self.published:
                        os.unlink(STATUS_FILE, dir_fd=self.dir_fd)
                except (OSError, ValueError):
                    pass
        finally:
            self.published = None
            if self.dir_fd is not None:
                try:
                    os.close(self.dir_fd)
                except OSError:
                    pass
                self.dir_fd = None
            if self.parent_fd is not None:
                try:
                    os.close(self.parent_fd)
                except OSError:
                    pass
                self.parent_fd = None


def main():
    incoming, outgoing = sys.stdin.fileno(), sys.stdout.fileno()
    os.set_blocking(incoming, False)
    os.set_blocking(outgoing, False)
    pending, eof = bytearray(), object()
    worker_deadline = time.monotonic() + 45.0
    client = None
    status_store = None

    def read_control(deadline):
        while b"\n" not in pending:
            if len(pending) >= MAX_CONTROL:
                raise FixedError(WORKER)
            wait = None if deadline is None else _remaining(deadline, MAX_ACTION)
            if not select.select([incoming], [], [], wait)[0]:
                raise FixedError(NOT_READY)
            try:
                chunk = os.read(incoming, min(4096, MAX_CONTROL - len(pending)))
            except BlockingIOError:
                continue
            if not chunk:
                if pending:
                    raise FixedError(WORKER)
                return eof
            pending.extend(chunk)
        end = pending.index(b"\n")
        line = bytes(pending[:end])
        del pending[: end + 1]
        return json.loads(line.decode("utf-8"))

    def write_reply(header, body=b"", *, end=None):
        for content in ((json.dumps(header, separators=(",", ":")) + "\n").encode("utf-8"), body):
            view = memoryview(content)
            while view:
                wait = _remaining(end, MAX_ACTION)
                if not select.select([], [outgoing], [], wait)[1]:
                    raise FixedError(NOT_READY)
                try:
                    written = os.write(outgoing, view[:65536])
                except BlockingIOError:
                    continue
                if written <= 0:
                    raise FixedError(WORKER)
                view = view[written:]

    try:
        init = read_control(worker_deadline)
        if init is eof:
            return
        if (
            not isinstance(init, dict)
            or not {"endpoint", "directory", "timeout"} <= set(init) <= {"endpoint", "directory", "timeout", "status_dir"}
        ):
            raise FixedError(WORKER)
        directory, timeout = init["directory"], init["timeout"]
        status_dir = init.get("status_dir")
        if (
            not isinstance(directory, str)
            or not directory.startswith("/")
            or len(directory) > 4096
            or any(c in directory for c in "\0\r\n")
            or (
                status_dir is not None
                and (
                    not isinstance(status_dir, str)
                    or not status_dir.startswith("/")
                    or len(status_dir) > 4096
                    or any(c in status_dir for c in "\0\r\n")
                )
            )
            or (
                timeout is not None
                and (
                    type(timeout) not in (int, float)
                    or not math.isfinite(timeout)
                    or not 0 < timeout <= 86400.0
                )
            )
        ):
            raise FixedError(WORKER)
        worker_deadline = None if timeout is None else time.monotonic() + timeout
        ep = init["endpoint"]
        if not isinstance(ep, dict) or set(ep) != {"url", "password"}:
            raise FixedError(ENDPOINT)
        url, password = ep["url"], ep["password"]
        if not isinstance(url, str) or not isinstance(password, str) or not password:
            raise FixedError(ENDPOINT)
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
            raise FixedError(ENDPOINT)
        client = _KeepAlive(parsed.port, password)
        if status_dir is not None:
            try:
                status_store = _StatusStore(status_dir)
            except Exception:
                status_store = None
        del init, ep, password, status_dir
        write_reply({"protocol": PROTOCOL}, end=worker_deadline)

        seq = 1
        while True:
            act_deadline = worker_deadline
            try:
                msg = read_control(worker_deadline)
                if msg is eof:
                    return
                if not isinstance(msg, dict) or type(msg.get("id")) is not int or msg["id"] != seq:
                    raise FixedError(WORKER)
                action = msg.get("action")
                if action not in ("sessions", "export", "export-wire", "activity", "status"):
                    raise FixedError(WORKER)
                allowed = {"id", "action", "timeout"}
                if action in ("export", "export-wire"):
                    allowed.add("session")
                    allowed.add("if_not_match")
                if action == "export":
                    allowed.add("wire")
                if action == "status":
                    allowed.add("status")
                if not set(msg) <= allowed:
                    raise FixedError(WORKER)
                req_timeout = msg.get("timeout", MAX_ACTION)
                if (
                    type(req_timeout) not in (int, float)
                    or not math.isfinite(req_timeout)
                    or not 0 < req_timeout <= MAX_ACTION
                ):
                    raise FixedError(WORKER)
                act_deadline = time.monotonic() + req_timeout
                if worker_deadline is not None:
                    act_deadline = min(act_deadline, worker_deadline)

                def reply_deadline():
                    grace = time.monotonic() + 2.0
                    return min(grace, worker_deadline) if worker_deadline is not None else grace

                if action == "status":
                    ok = False
                    if status_store is not None:
                        try:
                            ok = bool(status_store.write(msg.get("status")))
                        except Exception:
                            ok = False
                    write_reply({"id": seq, "status_ok": ok}, end=reply_deadline())
                    seq += 1
                    continue
                elif action == "sessions":
                    val = _session_inventory(client, directory, act_deadline)
                    body = json.dumps(val, separators=(",", ":")).encode("utf-8")
                    header = {"id": seq, "size": len(body)}
                elif action in ("export", "export-wire"):
                    sid = msg.get("session")
                    if not isinstance(sid, str) or len(sid) > 256 or re.fullmatch(r"ses[A-Za-z0-9_-]+", sid) is None:
                        raise FixedError(WORKER)
                    want_wire = action == "export-wire" or msg.get("wire") is True
                    if "wire" in msg and type(msg["wire"]) is not bool:
                        raise FixedError(WORKER)
                    if_not_match = msg.get("if_not_match")
                    if if_not_match is not None and (
                        not isinstance(if_not_match, str)
                        or re.fullmatch(r"[0-9a-f]{64}", if_not_match) is None
                    ):
                        raise FixedError(WORKER)
                    body, export_sha256, interrupted = _checked_export(
                        client,
                        sid,
                        act_deadline,
                        want_wire=want_wire,
                        if_not_match=if_not_match,
                    )
                    if body is None:
                        write_reply(
                            {
                                "id": seq,
                                "unchanged": True,
                                "export_sha256": export_sha256,
                                "interrupted": interrupted,
                            },
                            end=reply_deadline(),
                        )
                        seq += 1
                        continue
                    header = {
                        "id": seq,
                        "size": len(body),
                        "export_sha256": export_sha256,
                        "interrupted": interrupted,
                    }
                    if want_wire:
                        header["wire"] = True
                else:
                    result, act_err = _activity_probe(client, act_deadline)
                    if act_err is not None:
                        write_reply({"id": seq, "activity_error": act_err}, end=reply_deadline())
                        seq += 1
                        continue
                    body = json.dumps(result, separators=(",", ":")).encode("utf-8")
                    header = {"id": seq, "size": len(body)}

                if len(body) > MAX_PAYLOAD:
                    raise FixedError(WORKER)
                write_reply(header, body, end=max(act_deadline, reply_deadline()))
                del body
            except _HTTPStatus as err:
                write_reply({"id": seq, "http_status": err.code}, end=reply_deadline())
                sys.exit(2)
            except FixedError as err:
                reason = str(err)
                reply = {"id": seq, "error": reason}
                if err.pending_reason is not None:
                    reply["pending_reason"] = err.pending_reason
                write_reply(reply, end=reply_deadline())
                if reason not in PENDING:
                    sys.exit(2)
            except Exception:
                write_reply({"id": seq, "error": WORKER}, end=reply_deadline())
                sys.exit(2)
            seq += 1
    except FixedError:
        sys.exit(2)
    except SystemExit:
        raise
    except Exception:
        sys.exit(1)
    finally:
        if status_store is not None:
            try:
                status_store.close()
            except Exception:
                pass
        if client is not None:
            client.close()


if __name__ == "__main__":
    main()
"""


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
    ):
        self._endpoint = _validate_endpoint(endpoint)
        self._directory = _validate_directory(directory)
        self._status_dir = (
            _validate_status_dir(status_dir) if status_dir is not None else None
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
        self._explicit_command = list(command) if command is not None else None
        self._explicit_env = dict(command_env) if command_env is not None else None
        self._local = bool(local)
        self._worker_timeout = worker_timeout
        self._action_timeout = float(action_timeout)
        self._startup_timeout = float(startup_timeout)
        self._abort_event = abort_event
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
            return self._explicit_command, env
        if self._local:
            return (
                [sys.executable, "-I", "-S", "-B", "-c", WORKER_SCRIPT],
                {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
            )
        if self._box is None or self._data is None or self._connection is None:
            raise LiveWorkerError("binding")
        cmd = workspace_service.history_worker_command(
            self._box,
            self._data,
            self._connection,
            WORKER_SCRIPT,
            **(
                {"engine_env": self._engine_env} if self._engine_env is not None else {}
            ),
        )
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
            self._child = subprocess.Popen(
                cmd,
                env=env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                bufsize=0,
                start_new_session=True,
            )
            if hasattr(os, "pidfd_open") and hasattr(os, "P_PIDFD"):
                self._pidfd = os.pidfd_open(self._child.pid)
            os.set_blocking(self._child.stdin.fileno(), False)
            os.set_blocking(self._child.stdout.fileno(), False)
        except Exception:
            self._failed = True
            raise LiveWorkerError("startup") from None

        init_msg = {
            "endpoint": self._endpoint,
            "directory": self._directory,
            "timeout": self._worker_timeout,
        }
        if self._status_dir is not None:
            init_msg["status_dir"] = self._status_dir
        init_payload = (json.dumps(init_msg, separators=(",", ":")) + "\n").encode(
            "utf-8"
        )
        if len(init_payload) > MAX_CONTROL:
            self._failed = True
            raise LiveWorkerError("binding")
        self._write_all(init_payload, min(deadline, time.monotonic() + 5.0))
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

    def run(self, action, *, session=None, wire=False, if_not_match=None, timeout=None):
        """Send one framed action and return a ``CompletedProcess``-compatible result.

        Never restarts a failed/closed worker or replays a request.
        """
        self.last_export_sha256 = None
        if self._closed or self._failed:
            raise LiveWorkerError("closed")
        if action not in ("sessions", "export", "export-wire", "activity"):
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
        payload = (json.dumps(packet, separators=(",", ":")) + "\n").encode("utf-8")
        if len(payload) > MAX_CONTROL:
            self._failed = True
            raise LiveWorkerError("binding")

        deadline = time.monotonic() + eff_timeout + 0.5
        self._write_all(payload, min(deadline, time.monotonic() + 5.0))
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
        allowed_keys = {"id", "size", "wire"} | (
            {"export_sha256", "interrupted"} if is_export else set()
        )
        export_sha256 = header.get("export_sha256") if is_export else None
        export_interrupted = header.get("interrupted") if is_export else None
        if (
            not set(header) <= allowed_keys
            or type(size) is not int
            or not 0 < size <= MAX_PAYLOAD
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
        data = json.loads(result.stdout)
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
        data = json.loads(result.stdout)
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
        data = json.loads(result.stdout)
        if not isinstance(data, dict):
            self._failed = True
            raise LiveWorkerError("protocol")
        return data, sha256, False, interrupted

    def activity(self, *, timeout=None):
        result = self.run("activity", timeout=timeout)
        if result.returncode != 0:
            self._raise_for_completed(result)
        data = json.loads(result.stdout)
        if not isinstance(data, dict):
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
        self._write_all(payload, min(deadline, time.monotonic() + 5.0))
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
                    ok_status = (
                        p.returncode in (0, 2) if self._timed_out else p.returncode == 0
                    )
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
        finally:
            with contextlib.suppress(OSError):
                p.stdin.close()
            with contextlib.suppress(OSError):
                p.stdout.close()
            if pidfd is not None:
                with contextlib.suppress(OSError):
                    os.close(pidfd)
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
def host_archive_lock(state_root, *, blocking=True):
    """Exclusive flock on ``<state_root>/.host-archive.lock`` without symlink following.

    When ``blocking=False``, yields ``True`` if acquired or ``False`` immediately
    if held by another process. When ``blocking=True``, retries on unlink/replace
    races and yields ``True`` once held.
    """
    root = Path(state_root)
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    lock_path = root / _LOCK_NAME
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    while True:
        fd = os.open(lock_path, flags, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
                raise OSError("Unsafe host archive lock file.")
            if stat.S_IMODE(info.st_mode) & 0o077:
                os.fchmod(fd, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))
            except BlockingIOError:
                yield False
                return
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

    Runs in daemon thread ``oc-box-live-sync``, emits ZERO stdout/stderr
    (debug ``lifecycle_output.record`` only), and holds 1 ``LiveExportWorker``.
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
        expected_version=None,
        status_dir=None,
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
        self._expected_version = (
            expected_version
            if expected_version is not None
            else self._data.get("opencode_version")
        )
        self._status_dir = (
            _validate_status_dir(status_dir) if status_dir is not None else None
        )

        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._thread = None
        self._worker = None
        self._started = False
        self._stopped = False

        self._seen = {}  # sid -> (updated_ts, consecutive_count)
        self._clean_watermarks = {}  # sid -> (updated_ts, digest)
        self._failed_watermarks = {}  # sid -> (updated_ts, fail_count, retry_after)
        self._dirty_sids = set()
        self._last_counts = (0, 0, 0, 0, 0)  # synced, total, pending, busy, percent
        self._last_status = None
        self._synced_count = 0
        self._cli_fallback_count = 0
        self._skipped_busy = 0
        self._deferred_host_service = 0
        self._errors = 0
        self._worker_cleanup_clean = True

    def _resolve_state_root(self, state_root):
        if state_root is not None:
            return Path(state_root)
        if self._path.parent.parent.name == "workspaces":
            return self._path.parents[2]
        getter = getattr(self._box, "state_root", None)
        if callable(getter):
            return Path(getter())
        return self._path.parent

    def _record_debug(self, *, outcome="success", reason=None, metrics=None):
        with contextlib.suppress(Exception):
            lifecycle_output.record(
                "history.pass",
                level="debug",
                stage="private-endpoint",
                reason=reason,
                outcome=outcome,
                metrics=metrics,
            )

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

        def run_cli(*arguments, check=True):
            if self._stop_event.is_set() or not self._stop_unchanged():
                raise host_archive_service.DirectArchiveError("admission")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise host_archive_service.DirectArchiveError(
                    "deadline", operation="write"
                )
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

        if replace:
            quoted_id = quote(archive_id, safe="")
            child_res = run_cli(
                "api",
                "get",
                "/api/session?parentID=" + quoted_id + "&limit=1",
            )
            response = json.loads(child_res.stdout)
            if (
                not isinstance(response, dict)
                or not isinstance(response.get("data"), list)
                or not isinstance(response.get("cursor"), dict)
                or (not response["data"] and response["cursor"].get("next") is not None)
            ):
                raise host_archive_service.DirectArchiveError("request")
            if response["data"]:
                raise host_archive_service.DirectArchiveError("child-sessions")
            run_cli("--pure", "session", "delete", archive_id, check=False)

        mutated = False
        try:
            mutated = True
            run_cli("--pure", "import", str(target))
            export_res = run_cli("--pure", "export", archive_id)
            imported = json.loads(export_res.stdout)
            self._box._verify_host_projection(self._path, archived, imported)
        except BaseException:
            if mutated and not replace:
                latest_state.setdefault("host_sessions", {})[sid] = archive_id
                with contextlib.suppress(OSError):
                    self._box.atomic_json(
                        self._box.session_file(self._path), latest_state
                    )
            raise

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

    def _cycle(self):
        if self._stop_event.is_set() or not self._stop_unchanged():
            self._stop_event.set()
            return

        worker = self._ensure_worker()
        active, jobs = self._poll_activity(worker)
        sessions = worker.sessions(timeout=15.0)
        excluded = busy_session_trees(sessions, active, jobs)
        present = set()
        busy_sids = set()
        synced_sids = set()
        pending_sids = set()
        candidates = []
        backed_off_failed = False
        now_mono = time.monotonic()

        state = self._box.session_state(self._path)
        synced_map = state.get("synced", {}) if isinstance(state, dict) else {}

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
                self._seen.pop(sid, None)
                self._clean_watermarks.pop(sid, None)
                self._failed_watermarks.pop(sid, None)
                self._dirty_sids.add(sid)
                continue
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
                self._failed_watermarks.pop(sid, None)
                count = 1
            self._seen[sid] = (updated, count)
            watermark_clean = current_digest is not None and self._clean_watermarks.get(
                sid
            ) == (updated, current_digest)
            if watermark_clean:
                self._dirty_sids.discard(sid)
                self._failed_watermarks.pop(sid, None)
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
                self._dirty_sids.discard(stale)
        for stale in list(self._clean_watermarks):
            if stale not in present:
                self._clean_watermarks.pop(stale, None)
        for stale in list(self._failed_watermarks):
            if stale not in present:
                self._failed_watermarks.pop(stale, None)
        for stale in list(self._dirty_sids):
            if stale not in present:
                self._dirty_sids.discard(stale)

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

        if not candidates:
            if not pending_sids and not busy_sids:
                publish_counts("synced")
            elif backed_off_failed:
                publish_counts("error", reason="error")
            elif busy_sids:
                with self._lock:
                    self._skipped_busy += 1
                publish_counts("paused", reason="active")
                self._record_debug(
                    outcome="success",
                    reason="holder-active",
                    metrics={"foreground": min(len(active), 9999)},
                )
            else:
                publish_counts("syncing")
            return

        candidates.sort(key=lambda item: (item[0], -item[1], item[2]))
        archives = self._path.parent / "history"
        archives.mkdir(parents=True, exist_ok=True, mode=0o700)
        needs_summary_publish = True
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
            if sid in busy_session_trees(sessions, active_now, jobs_now):
                with self._lock:
                    self._skipped_busy += 1
                self._seen.pop(sid, None)
                self._clean_watermarks.pop(sid, None)
                self._failed_watermarks.pop(sid, None)
                self._dirty_sids.add(sid)
                synced_sids.discard(sid)
                pending_sids.discard(sid)
                busy_sids.add(sid)
                needs_summary_publish = True
                if writes_done >= write_budget:
                    break
                continue
            if writes_done >= write_budget:
                break

            if sid in pending_sids:
                publish_counts("syncing")

            exports_done += 1
            try:
                exported = worker.export(sid, timeout=30.0)
            except LiveWorkerError as exc:
                if exc.category == "pending":
                    self._seen.pop(sid, None)
                    if sid in synced_sids:
                        synced_sids.discard(sid)
                        pending_sids.add(sid)
                    needs_summary_publish = True
                    continue
                raise
            export_sha256 = getattr(worker, "last_export_sha256", None)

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
            if checkpoint == digest and file_matches:
                self._clean_watermarks[sid] = (updated, digest)
                self._failed_watermarks.pop(sid, None)
                self._dirty_sids.discard(sid)
                pending_sids.discard(sid)
                synced_sids.add(sid)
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
                    self._record_debug(outcome="success", reason="holder-active")
                    return

                executable, host_env, cwd = self._resolve_host_target()
                try:
                    _check_host_service(self._host_env, time.monotonic() + 1.0)
                except history_reader.Refusal:
                    with self._lock:
                        self._deferred_host_service += 1
                    publish_counts("deferred", reason="host-service")
                    self._record_debug(outcome="success", reason="host-service-state")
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
                if latest_checkpoint == digest and file_matches_now:
                    self._clean_watermarks[sid] = (updated, digest)
                    self._failed_watermarks.pop(sid, None)
                    self._dirty_sids.discard(sid)
                    pending_sids.discard(sid)
                    synced_sids.add(sid)
                    needs_summary_publish = True
                    continue
                replace = sid in latest_state.get("host_sessions", {})

                written_digest = self._box._write_history_archive(
                    target, archived, latest_checkpoint
                )
                direct_limit = host_archive_service.direct_archive_limit()
                direct_cap = max(0, direct_limit - 8192)
                try:
                    target_size = target.stat().st_size
                except OSError:
                    target_size = None
                use_cli_fallback = target_size is not None and target_size > direct_cap
                payload_bytes = None
                if not use_cli_fallback:
                    payload_bytes = json.dumps(archived, separators=(",", ":")).encode(
                        "utf-8"
                    )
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

                try:
                    if not use_cli_fallback:
                        try:
                            readback = host_archive_service.archive_session_direct(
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
                                if exc.mutated and not replace:
                                    # Record only our own namespaced archive association
                                    # (never synced[sid]) so Quit guards children and
                                    # replaces cleanly instead of hitting HTTP 409.
                                    latest_state.setdefault("host_sessions", {})[
                                        sid
                                    ] = archive_id
                                    with contextlib.suppress(OSError):
                                        self._box.atomic_json(
                                            self._box.session_file(self._path),
                                            latest_state,
                                        )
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
                            if not replace:
                                latest_state.setdefault("host_sessions", {})[sid] = (
                                    archive_id
                                )
                                with contextlib.suppress(OSError):
                                    self._box.atomic_json(
                                        self._box.session_file(self._path),
                                        latest_state,
                                    )
                            raise
                except Exception:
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
                    synced_sids.discard(sid)
                    pending_sids.add(sid)
                    with self._lock:
                        self._errors += 1
                    self._record_debug(outcome="failure", reason="sync-failed")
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
                self._box.atomic_json(self._box.session_file(self._path), latest_state)

                self._clean_watermarks[sid] = (updated, written_digest)
                self._failed_watermarks.pop(sid, None)
                self._dirty_sids.discard(sid)
                pending_sids.discard(sid)
                synced_sids.add(sid)
                with self._lock:
                    self._synced_count += 1
                writes_done += 1
                if not pending_sids and not busy_sids:
                    publish_counts("synced")
                elif not pending_sids and busy_sids:
                    publish_counts("paused", reason="active")
                else:
                    publish_counts("syncing")
                needs_summary_publish = False
                self._record_debug(
                    outcome="success",
                    metrics={"updated": 1, "sessions": min(len(sessions), 9999)},
                )

        if needs_summary_publish and not self._stop_event.is_set():
            if not pending_sids and not busy_sids:
                publish_counts("synced")
            elif not pending_sids and busy_sids:
                publish_counts("paused", reason="active")
            elif pending_sids:
                publish_counts("syncing")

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
                    self._record_debug(
                        outcome="failure",
                        reason="transport"
                        if exc.category == "transport"
                        else "sync-failed",
                    )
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
                    self._record_debug(outcome="failure", reason="sync-failed")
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
                "errors": self._errors,
                "clean_stop": (not alive) and self._worker_cleanup_clean,
            }

    def stop(self, timeout=15.0):
        self._stop_event.set()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=max(0.0, float(timeout)))
        with self._lock:
            self._stopped = True
            alive = thread.is_alive() if thread is not None else False
            clean_stop = (not alive) and self._worker_cleanup_clean
            return {
                "synced_count": self._synced_count,
                "cli_fallback_count": self._cli_fallback_count,
                "skipped_busy": self._skipped_busy,
                "deferred_host_service": self._deferred_host_service,
                "errors": self._errors,
                "clean_stop": clean_stop,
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

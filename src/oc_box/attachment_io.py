"""Providerless container-side image admission through the existing private API.

The host sends image bytes only on stdin. Stdout contains a fixed result and,
on verified admission, a native message ID. No host paths or native errors are
printed. This helper never discovers/starts a service or follows redirects.
"""

import base64
import contextlib
import hashlib
from http.client import HTTPConnection
import json
import math
import os
from pathlib import Path
import re
import secrets
import select
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlparse

MAX_BODY = 12 * 1024 * 1024
MAX_REPLY = 12 * 1024 * 1024
BUDGET = 30
# Only direct admission depends on demonstrated scheduler behavior. A matching
# OpenAPI declaration is not evidence that a new runtime honors resume:false.
DIRECT_RELEASES = frozenset(("2.2.6", "2.2.7", "2.3.0", "2.3.2", "2.4.0", "2.4.1"))
_MAX_PROBE_EXECUTABLE = 512 * 1024 * 1024
_MAX_PROBE_READY = 8192
_MAX_PROBE_REPLY = 1024 * 1024
_MAX_PROBE_CACHE = 64
_PROC_SELF_FD_RE = re.compile(r"^/proc/(self|[1-9][0-9]*)/fd/(0|[1-9][0-9]*)$")
_PROBE_PNG_B64 = (
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk"
    "+A8AAQUBAScY42YAAAAASUVORK5CYII="
)
_PROBE_FLAGS = (
    "-schedules,-machines,-sqlite_fts,-full_codemode,-codemode_repl,"
    "-artifacts,-console_watches,-home_memory,-project_overlay,-env_secrets"
)
_DIRECT_QUEUE_PROBE_LOCK = threading.Lock()
_DIRECT_QUEUE_PROBE_CACHE = {}
CATEGORIES = frozenset(
    (
        "invalid-request",
        "session-unavailable",
        "session-scope",
        "session-revert",
        "session-archived",
        "private-auth",
        "native-version",
        "direct-unverified",
        "delivery-unverified",
    )
)


class Refused(ValueError):
    pass


def canonical_v2(version):
    return (
        isinstance(version, str)
        and len(version) <= 64
        and re.fullmatch(r"2\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", version)
        is not None
    )


def target(request, session, directory):
    response = request("GET", "/api/session/" + session)
    info = response.get("data") if isinstance(response, dict) else None
    if not isinstance(info, dict) or info.get("id") != session:
        raise Refused("session-unavailable")
    if (
        not isinstance(info.get("location"), dict)
        or info["location"].get("directory") != directory
    ):
        raise Refused("session-scope")
    if info.get("revert") is not None:
        raise Refused("session-revert")
    if (
        not isinstance(info.get("time"), dict)
        or info["time"].get("archived") is not None
    ):
        raise Refused("session-archived")


def deliver(request, value, *, executable=None):
    """Validate a fixed operation; only `send` can admit one native input."""
    if not isinstance(value, dict) or set(value) - {
        "operation",
        "session",
        "directory",
        "version",
        "prompt",
    }:
        raise Refused("invalid-request")
    session, directory, version = (
        value.get(k) for k in ("session", "directory", "version")
    )
    operation = value.get("operation")
    if (
        not isinstance(session, str)
        or not re.fullmatch(r"ses[A-Za-z0-9_-]{1,125}", session)
        or not isinstance(directory, str)
        or not directory.startswith("/")
        or "\0" in directory
        or len(directory.encode()) > 4096
        or not canonical_v2(version)
        or operation not in ("check", "send", "broker-check")
        or (
            operation != "broker-check"
            and version not in DIRECT_RELEASES
            and executable is None
        )
        or (operation != "send" and "prompt" in value)
    ):
        raise Refused("invalid-request")
    info = request("GET", "/api/info")
    # Unlike session routes, server.info returns bare ServerInfo on the
    # supported native releases, not a {"data": ...} envelope.
    if not isinstance(info, dict) or info.get("version") != version:
        raise Refused("native-version")
    if operation != "broker-check" and version not in DIRECT_RELEASES:
        if not probe_direct_queue_capability(executable, version=version):
            raise Refused("direct-unverified")
    target(request, session, directory)
    if operation != "send":
        return {"ok": True}
    prompt = value.get("prompt")
    if not isinstance(prompt, dict) or set(prompt) != {
        "id",
        "text",
        "files",
        "delivery",
        "resume",
    }:
        raise Refused("invalid-request")
    ident = prompt.get("id")
    files = prompt.get("files")
    if (
        not isinstance(ident, str)
        or not re.fullmatch(r"msg_[A-Za-z0-9_-]{1,125}", ident)
        or not isinstance(prompt.get("text"), str)
        or len(prompt["text"].encode()) > 16384
        or prompt["delivery"] != "queue"
        or type(prompt["resume"]) is not bool
        or not isinstance(files, list)
        or len(files) != 1
        or not isinstance(files[0], dict)
        or set(files[0]) != {"uri", "name", "source"}
        or files[0]["source"] != {"type": "inline"}
        or not isinstance(files[0]["uri"], str)
        or not re.fullmatch(r"host-image\.(png|jpeg|gif|webp)", str(files[0]["name"]))
    ):
        raise Refused("invalid-request")
    uri = files[0]["uri"]
    prefix, separator, encoded = uri.partition(";base64,")
    if not separator or prefix not in {
        "data:image/png",
        "data:image/jpeg",
        "data:image/gif",
        "data:image/webp",
    }:
        raise Refused("invalid-request")
    try:
        content = base64.b64decode(encoded, validate=True)
    except (ValueError, UnicodeError):
        raise Refused("invalid-request") from None
    if not 0 < len(content) <= 8 * 1024 * 1024:
        raise Refused("invalid-request")
    # Native prompt admission can commit an existing staged revert. Recheck
    # immediately before mutation; the API has no compare-and-swap precondition.
    target(request, session, directory)
    try:
        reply = request("POST", "/api/session/" + session + "/prompt", prompt)
        admitted = reply.get("data") if isinstance(reply, dict) else None
        if (
            not isinstance(admitted, dict)
            or admitted.get("id") != ident
            or admitted.get("sessionID") != session
            or admitted.get("type") != "user"
            or admitted.get("delivery") != "queue"
            or not isinstance(admitted.get("payload"), dict)
            or not isinstance(admitted["payload"].get("files"), list)
            or len(admitted["payload"]["files"]) != 1
        ):
            raise Refused("delivery-unverified")
    except Exception:
        # A timeout/malformed acknowledgement can follow successful admission.
        # Never retry automatically or claim that nothing reached the session.
        raise Refused("delivery-unverified") from None
    return {"ok": True, "message": ident}


def connection(address, password):
    parsed = urlparse(address)
    if (
        parsed.scheme != "http"
        or parsed.hostname != "127.0.0.1"
        or not parsed.port
        or parsed.username
        or parsed.password
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
        or not password
    ):
        raise Refused("invalid-request")
    auth = "Basic " + base64.b64encode(("opencode:" + password).encode()).decode()
    deadline = time.monotonic() + BUDGET

    def remaining():
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError
        return left

    def request(method, path, value=None):
        stream = HTTPConnection(parsed.hostname, parsed.port, timeout=remaining())
        try:
            stream.connect()
            sock = stream.sock
            sock.settimeout(remaining())
            body = json.dumps(value).encode() if value is not None else None
            stream.request(
                method,
                path,
                body=body,
                headers={
                    "Authorization": auth,
                    "Content-Type": "application/json",
                },
            )
            sock.settimeout(remaining())
            with stream.getresponse() as response:
                if response.status in (401, 403):
                    raise Refused("private-auth")
                if response.status != 200:
                    raise Refused("session-unavailable")
                chunks, size = [], 0
                # HTTP/1.0 peers may close the socket as soon as the declared
                # body is consumed. Do not touch that closed socket on another
                # iteration; HTTPResponse still owns framing/completeness.
                while not response.isclosed():
                    sock.settimeout(remaining())
                    chunk = response.read1(min(65536, MAX_REPLY + 1 - size))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    size += len(chunk)
                    if size > MAX_REPLY:
                        raise Refused("session-unavailable")
                remaining()
                return json.loads(b"".join(chunks))
        finally:
            stream.close()

    return request


def _probe_executable_identity(executable, deadline):
    """Pin an explicit executable path or inherited /proc/<self>/fd/<n>."""
    try:
        raw = os.fspath(executable)
    except TypeError:
        return None
    if (
        type(raw) is not str
        or not raw
        or "\0" in raw
        or os.sep not in raw
        or len(os.fsencode(raw)) > 4096
    ):
        return None
    fd_match = _PROC_SELF_FD_RE.fullmatch(raw)
    fd_num = None
    if fd_match is not None:
        pid_part, fd_part = fd_match.groups()
        if pid_part != "self" and int(pid_part) != os.getpid():
            return None
        fd_num = int(fd_part)
        resolved = f"/proc/self/fd/{fd_num}"
    else:
        resolved = os.path.realpath(raw)
        if not os.path.isabs(resolved):
            return None
    fd = None
    try:
        if fd_num is not None:
            pinned_stat = os.fstat(fd_num)
            if (
                not stat.S_ISREG(pinned_stat.st_mode)
                or not (pinned_stat.st_mode & 0o111)
                or not os.access(raw, os.X_OK)
                or not 0 < pinned_stat.st_size <= _MAX_PROBE_EXECUTABLE
            ):
                return None
            fd = os.open(raw, os.O_RDONLY | os.O_CLOEXEC)
            before = os.fstat(fd)
            if (
                before.st_dev,
                before.st_ino,
                before.st_size,
                before.st_mtime_ns,
            ) != (
                pinned_stat.st_dev,
                pinned_stat.st_ino,
                pinned_stat.st_size,
                pinned_stat.st_mtime_ns,
            ):
                return None
        else:
            fd = os.open(resolved, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            before = os.fstat(fd)
            if (
                not stat.S_ISREG(before.st_mode)
                or not (before.st_mode & 0o111)
                or not os.access(resolved, os.X_OK)
                or not 0 < before.st_size <= _MAX_PROBE_EXECUTABLE
            ):
                return None
        digest = hashlib.sha256()
        remaining = before.st_size
        magic = b""
        while remaining > 0:
            if time.monotonic() >= deadline:
                return None
            chunk = os.read(fd, min(1024 * 1024, remaining))
            if not chunk:
                return None
            if len(magic) < 4:
                magic += chunk[: 4 - len(magic)]
            remaining -= len(chunk)
            digest.update(chunk)
        after = os.fstat(fd)
        stamp = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
        if (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) != stamp:
            return None
        return resolved, (*stamp, digest.hexdigest()), magic == b"\x7fELF", fd_num
    except OSError:
        return None
    finally:
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)


def _probe_http(parsed, password, deadline):
    auth = "Basic " + base64.b64encode(("opencode:" + password).encode("utf-8")).decode(
        "ascii"
    )

    def remaining():
        left = deadline - time.monotonic()
        if not math.isfinite(left) or left <= 0:
            raise TimeoutError
        return left

    def request(method, path, value=None):
        stream = HTTPConnection(parsed.hostname, parsed.port, timeout=remaining())
        try:
            stream.connect()
            sock = stream.sock
            sock.settimeout(remaining())
            body = json.dumps(value).encode("utf-8") if value is not None else None
            stream.request(
                method,
                path,
                body=body,
                headers={
                    "Authorization": auth,
                    "Content-Type": "application/json",
                },
            )
            sock.settimeout(remaining())
            with stream.getresponse() as response:
                if response.status != 200:
                    raise Refused("session-unavailable")
                if response.getheader("Location") is not None:
                    raise Refused("session-unavailable")
                chunks, size = [], 0
                while not response.isclosed():
                    sock.settimeout(remaining())
                    chunk = response.read1(min(65536, _MAX_PROBE_REPLY + 1 - size))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    size += len(chunk)
                    if size > _MAX_PROBE_REPLY:
                        raise Refused("session-unavailable")
                remaining()
                return json.loads(b"".join(chunks))
        finally:
            stream.close()

    return request


def _probe_read_ready(child, deadline):
    """Read one bounded JSON readiness line from serve --stdio stdout."""
    fd = child.stdout.fileno()
    buf = bytearray()
    while b"\n" not in buf:
        left = deadline - time.monotonic()
        if left <= 0 or child.poll() is not None:
            return None
        if select.select([fd], [], [], min(0.1, left))[0]:
            chunk = os.read(fd, _MAX_PROBE_READY + 1 - len(buf))
            if not chunk:
                return None
            buf.extend(chunk)
            if len(buf) > _MAX_PROBE_READY:
                return None
    line, trailing = buf.split(b"\n", 1)
    if trailing:
        return None
    try:
        record = json.loads(line.decode("utf-8"))
    except (UnicodeError, ValueError):
        return None
    if not isinstance(record, dict) or not isinstance(record.get("url"), str):
        return None
    parsed = urlparse(record["url"])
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
        return None
    return parsed


def _retire_probe_child(child, deadline):
    """Positively retire an isolated probe server via stdin EOF + killpg fallback."""
    if child is None:
        return False
    retired = False
    try:
        was_alive = child.poll() is None
        if child.stdin is not None:
            with contextlib.suppress(OSError):
                child.stdin.close()
        grace = min(5.0, max(1.0, deadline - time.monotonic()))
        forced = False
        try:
            code = child.wait(timeout=grace)
        except subprocess.TimeoutExpired:
            forced = True
            with contextlib.suppress(ProcessLookupError, OSError):
                os.killpg(child.pid, signal.SIGTERM)
            try:
                child.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError, OSError):
                    os.killpg(child.pid, signal.SIGKILL)
                with contextlib.suppress(subprocess.TimeoutExpired):
                    child.wait(timeout=2.0)
            code = None
        if was_alive and not forced and code == 0 and child.stdout is not None:
            stdout_fd = child.stdout.fileno()
            eof = False
            try:
                eof_wait = min(0.5, max(0.05, deadline - time.monotonic()))
                if hasattr(select, "poll"):
                    poller = select.poll()
                    poller.register(stdout_fd, select.POLLIN | select.POLLHUP)
                    ready = bool(poller.poll(int(eof_wait * 1000)))
                else:
                    ready = bool(select.select([stdout_fd], [], [], eof_wait)[0])
                if ready:
                    eof = os.read(stdout_fd, 1) == b""
            except (OSError, ValueError):
                eof = False
            if eof:
                try:
                    os.killpg(child.pid, 0)
                except ProcessLookupError:
                    retired = True
                except OSError:
                    retired = False
        if not retired:
            # Always clean up any surviving process-group members on forced,
            # nonzero, or incomplete-EOF shutdown.
            with contextlib.suppress(ProcessLookupError, OSError):
                os.killpg(child.pid, signal.SIGKILL)
    finally:
        if child.stdin is not None:
            with contextlib.suppress(OSError):
                child.stdin.close()
        if child.stdout is not None:
            with contextlib.suppress(OSError):
                child.stdout.close()
    return retired


def _probe_verify_behavior(request, project_dir, version, deadline):
    """Verify /api/info, migration readiness, and actual resume:false queue behavior."""
    info = request("GET", "/api/info")
    if not isinstance(info, dict):
        return False
    reported = info.get("version")
    if not canonical_v2(reported):
        return False
    if version is not None and reported != version:
        return False

    # Wait for V1 migration readiness on the fresh store.
    while True:
        if time.monotonic() >= deadline:
            return False
        mig = request("GET", "/api/experimental/migration/v1")
        if not isinstance(mig, dict):
            return False
        status = mig.get("data", mig)
        if not isinstance(status, dict):
            return False
        state = status.get("status")
        if state == "completed":
            break
        if state == "error":
            return False
        time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))

    created = request(
        "POST",
        "/api/session",
        {
            "title": "oc-box direct queue probe",
            "location": {"directory": project_dir},
        },
    )
    sess = created.get("data") if isinstance(created, dict) else None
    session_id = sess.get("id") if isinstance(sess, dict) else None
    if (
        not isinstance(session_id, str)
        or re.fullmatch(r"ses[A-Za-z0-9_-]{1,125}", session_id) is None
        or not isinstance(sess.get("location"), dict)
        or sess["location"].get("directory") != project_dir
    ):
        return False

    active_before = request("GET", "/api/session/active")
    if (
        not isinstance(active_before, dict)
        or not isinstance(active_before.get("data"), dict)
        or session_id in active_before["data"]
    ):
        return False

    msg_id = "msg_probe_" + secrets.token_hex(8)
    prompt_payload = {
        "id": msg_id,
        "text": "oc-box direct queue probe",
        "files": [
            {
                "uri": "data:image/png;base64," + _PROBE_PNG_B64,
                "source": {"type": "inline"},
                "name": "host-image.png",
            }
        ],
        "delivery": "queue",
        "resume": False,
    }
    reply = request("POST", "/api/session/" + session_id + "/prompt", prompt_payload)
    admitted = reply.get("data") if isinstance(reply, dict) else None
    if (
        not isinstance(admitted, dict)
        or admitted.get("id") != msg_id
        or admitted.get("sessionID") != session_id
        or admitted.get("type") != "user"
        or admitted.get("delivery") != "queue"
        or not isinstance(admitted.get("payload"), dict)
        or not isinstance(admitted["payload"].get("files"), list)
        or len(admitted["payload"]["files"]) != 1
    ):
        return False

    inbox_reply = request("GET", "/api/session/" + session_id + "/inbox")
    inbox = inbox_reply.get("data") if isinstance(inbox_reply, dict) else None
    if not isinstance(inbox, list) or len(inbox) != 1:
        return False
    queued = inbox[0]
    if (
        not isinstance(queued, dict)
        or queued.get("id") != msg_id
        or queued.get("sessionID") != session_id
        or queued.get("type") != "user"
        or queued.get("delivery") != "queue"
        or not isinstance(queued.get("payload"), dict)
        or not isinstance(queued["payload"].get("files"), list)
        or len(queued["payload"]["files"]) != 1
    ):
        return False
    queued_file = queued["payload"]["files"][0]
    if (
        not isinstance(queued_file, dict)
        or queued_file.get("mime") != "image/png"
        or queued_file.get("name") != "host-image.png"
        or queued_file.get("source") != {"type": "inline"}
        or not isinstance(queued_file.get("data"), str)
    ):
        return False
    try:
        decoded = base64.b64decode(queued_file["data"], validate=True)
    except (ValueError, UnicodeError):
        return False
    if not decoded.startswith(b"\x89PNG\r\n\x1a\n"):
        return False

    context_reply = request("GET", "/api/session/" + session_id + "/context")
    ctx = context_reply.get("data") if isinstance(context_reply, dict) else None
    if not isinstance(ctx, list) or any(
        isinstance(item, dict) and item.get("id") == msg_id for item in ctx
    ):
        return False

    active_after = request("GET", "/api/session/active")
    if (
        not isinstance(active_after, dict)
        or not isinstance(active_after.get("data"), dict)
        or session_id in active_after["data"]
    ):
        return False

    return True


def probe_direct_queue_capability(
    executable, *, version=None, timeout=15.0, cache=None
):
    """Behaviorally verify direct image queue (resume:false) in an isolated temp server.

    Never touches real user HOME/XDG state or credentials. Only positive results
    with clean retirement are cached, keyed by exact executable file identity
    and SHA-256 digest plus version. Never caches a PATH lookup.
    """
    if version is not None and not canonical_v2(version):
        return False
    if type(timeout) not in (int, float) or not math.isfinite(timeout) or timeout <= 0:
        return False
    if cache is not None and not isinstance(cache, (dict, set)):
        return False

    deadline = time.monotonic() + float(timeout)
    pinned = _probe_executable_identity(executable, deadline)
    if pinned is None:
        return False
    resolved, identity, is_elf, fd_num = pinned
    cache_key = (*identity, version)

    if cache is None:
        with _DIRECT_QUEUE_PROBE_LOCK:
            if _DIRECT_QUEUE_PROBE_CACHE.get(cache_key) is True:
                return True
    elif isinstance(cache, dict):
        if cache.get(cache_key) is True:
            return True
    elif cache_key in cache:
        return True

    probed_ok = False
    retired_ok = False
    try:
        with tempfile.TemporaryDirectory(prefix="oc-box-attach-probe-") as temporary:
            root = Path(temporary)
            home = root / "home"
            project = root / "project"
            config = root / "config"
            data = root / "data"
            state = root / "state"
            cache_dir = root / "cache"
            for folder in (home, project, config, data, state, cache_dir):
                folder.mkdir(mode=0o700)
            password = secrets.token_urlsafe(32)
            probe_config = json.dumps(
                {
                    "$schema": "https://opencode.ai/config.json",
                    "snapshots": False,
                    "formatter": False,
                    "lsp": False,
                    "update": "disable",
                    "warming": False,
                    "automations": False,
                    "experimental": {"all_flags": False},
                    "policies": [
                        {"action": action, "resource": "*", "effect": "deny"}
                        for action in ("plugin.use", "provider.use", "tool.use")
                    ],
                }
            )
            # Refuse if host /etc/opencode exists or cannot be confirmed absent
            # because system config outranks inline OPENCODE_CONFIG_CONTENT policies.
            try:
                os.lstat("/etc/opencode")
                return False
            except FileNotFoundError:
                pass
            except OSError:
                return False
            probe_env = {
                "HOME": str(home),
                "OPENCODE_TEST_HOME": str(home),
                "PATH": "/usr/local/bin:/usr/bin:/bin",
                "LANG": "C.UTF-8",
                "TMPDIR": str(root),
                "XDG_CONFIG_HOME": str(config),
                "OPENCODE_CONFIG_DIR": str(config / "opencode"),
                "XDG_DATA_HOME": str(data),
                "XDG_STATE_HOME": str(state),
                "XDG_CACHE_HOME": str(cache_dir),
                "OPENCODE_PASSWORD": password,
                "OPENCODE_CONFIG_PROJECT_DISABLE": "1",
                "OPENCODE_DISABLE_PROJECT_CONFIG": "1",
                "OPENCODE_DISABLE_CLAUDE_CODE": "1",
                "OPENCODE_DISABLE_AUTOUPDATE": "1",
                "OPENCODE_DISABLE_MODELS_FETCH": "1",
                "OPENCODE_FILEWATCHER_DISABLE": "1",
                "OPENCODE_FLAGS": _PROBE_FLAGS,
                "OPENCODE_CONFIG_CONTENT": probe_config,
            }
            child = None
            try:
                child = subprocess.Popen(
                    [
                        resolved,
                        "serve",
                        "--stdio",
                        "--hostname",
                        "127.0.0.1",
                        "--port",
                        "0",
                        "--log-level",
                        "none",
                    ],
                    cwd=str(project),
                    env=probe_env,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                    pass_fds=(fd_num,) if fd_num is not None else (),
                )
                parsed = _probe_read_ready(child, deadline)
                if parsed is not None:
                    exe_match = True
                    if is_elf:
                        try:
                            proc_exe = os.stat(f"/proc/{child.pid}/exe")
                            exe_match = (proc_exe.st_dev, proc_exe.st_ino) == identity[
                                :2
                            ]
                        except OSError:
                            exe_match = False
                    if exe_match:
                        request = _probe_http(parsed, password, deadline)
                        probed_ok = _probe_verify_behavior(
                            request, str(project), version, deadline
                        )
            finally:
                retired_ok = _retire_probe_child(child, deadline)
    except Exception:
        return False

    if not (probed_ok and retired_ok):
        return False

    # Re-verify executable metadata did not change mid-probe (without following
    # symlinks) before caching.
    try:
        after = os.fstat(fd_num) if fd_num is not None else os.lstat(resolved)
    except OSError:
        return False
    if (
        not stat.S_ISREG(after.st_mode)
        or (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
        )
        != identity[:4]
    ):
        return False

    if cache is None:
        if is_elf:
            with _DIRECT_QUEUE_PROBE_LOCK:
                if len(_DIRECT_QUEUE_PROBE_CACHE) >= _MAX_PROBE_CACHE:
                    _DIRECT_QUEUE_PROBE_CACHE.clear()
                _DIRECT_QUEUE_PROBE_CACHE[cache_key] = True
    elif isinstance(cache, dict):
        cache[cache_key] = True
    else:
        cache.add(cache_key)
    return True


def main():
    sending = False
    try:
        if len(sys.argv) not in (2, 3):
            raise Refused("invalid-request")
        executable = sys.argv[2] if len(sys.argv) == 3 else None
        raw = sys.stdin.buffer.read(MAX_BODY + 1)
        if len(raw) > MAX_BODY:
            raise Refused("invalid-request")
        value = json.loads(raw)
        sending = isinstance(value, dict) and value.get("operation") == "send"
        request = connection(sys.argv[1], os.environ.pop("OPENCODE_PASSWORD"))
        result = deliver(request, value, executable=executable)
    except Exception as error:
        category = (
            str(error)
            if isinstance(error, Refused) and str(error) in CATEGORIES
            else "delivery-unverified"
            if sending
            else "session-unavailable"
        )
        print(json.dumps({"ok": False, "category": category}), flush=True)
        return 1
    print(json.dumps(result), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

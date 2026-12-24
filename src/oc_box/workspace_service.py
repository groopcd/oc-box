"""Live V2 workspace leases, authenticated same-user attach and loopback relay.

The host controller holds only an ephemeral server password, never vault/provider
values. A private Unix socket lets same-user clients join without taking the
lifecycle lock. Browser bytes traverse ordinary Podman exec pipes; no container
port, host shared service, project bind, or external network listener is added.
"""

import argparse
import base64
import contextlib
import contextvars
from dataclasses import dataclass
import errno
import hashlib
import json
import math
import os
from pathlib import Path
import re
import select
import secrets
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlparse
from urllib.request import Request, build_opener, ProxyHandler

if __package__:
    from . import lifecycle_output, startup_output
else:
    import lifecycle_output
    import startup_output

CONNECTION = contextvars.ContextVar("oc_box_v2_connection")
_LIVE_WORKER_CONNECTION = contextvars.ContextVar(
    "oc_box_live_worker_connection", default=None
)
_DEVICE_LEASE = contextvars.ContextVar("oc_box_device_lease_engine", default=None)
_QUIET_HISTORY_SOURCE = contextvars.ContextVar(
    "oc_box_quiet_history_source", default=None
)
LIFECYCLE_LOCK = contextvars.ContextVar("oc_box_owner_lifecycle_lock", default=None)
_LIFECYCLE_ORIGIN = contextvars.ContextVar(
    "oc_box_owner_lifecycle_origin", default=None
)
_NAMED_ONLY = "named-only"
MAX_CONTROL = 16384
PROXY = """import os,select,socket,sys
s=socket.create_connection(('127.0.0.1',int(sys.argv[1])),timeout=10); s.settimeout(None)
readers=[s,sys.stdin.buffer]
while readers:
    ready,_,_=select.select(readers,[],[],1)
    for item in ready:
        if item is s:
            data=s.recv(65536)
            if not data: sys.exit(0)
            sys.stdout.buffer.write(data); sys.stdout.buffer.flush()
        else:
            data=os.read(0,65536)
            if not data:
                readers.remove(sys.stdin.buffer); s.shutdown(socket.SHUT_WR)
            else: s.sendall(data)
"""


_SYSTEM_PYTHON_HELPER = ("/usr/bin/python3", "-I", "-S", "-B")
_SOCKET_PATH_STATE_LIMIT = 104


def _system_python_helper(safeguard=None):
    if safeguard is not None and hasattr(safeguard, "SYSTEM_HELPER"):
        return tuple(safeguard.SYSTEM_HELPER)
    return _SYSTEM_PYTHON_HELPER


def _normalize_private_python(arguments, safeguard=None):
    if safeguard is not None and hasattr(safeguard, "private_python"):
        return safeguard.private_python(arguments)
    if not arguments or arguments[0] != "python3":
        return arguments
    index = 1
    while index < len(arguments) and arguments[index] in ("-I", "-S", "-B"):
        index += 1
    if index < len(arguments) and arguments[index] == "-c":
        return [*_SYSTEM_PYTHON_HELPER, *arguments[index:]]
    return arguments


def _standalone_verified_digest(box, data):
    if not (
        getattr(box, "is_standalone", lambda _d: False)(data)
        and data.get("verify_runtime") is True
    ):
        return None
    helper = getattr(box, "_verified_standalone_digest", None)
    if callable(helper):
        return helper(data)
    digest = data.get("runtime_digest")
    if isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest):
        return digest
    return None


def socket_path(box, data, *, create=True):
    digest = hashlib.sha256(
        (str(box.state_root()) + ":" + data["id"]).encode()
    ).hexdigest()[:24]
    runtime_dir = os.environ.get("XDG_RUNTIME_DIR", "")
    if runtime_dir and os.path.isabs(runtime_dir):
        root = Path(runtime_dir) / ("oc-box-live-" + str(os.getuid()))
        if create:
            root.mkdir(mode=0o700, exist_ok=True)
    else:
        state_dir = Path(box.state_root())
        root = state_dir / "live"
        candidate = root / (digest + ".sock")
        if len(os.fsencode(candidate)) > _SOCKET_PATH_STATE_LIMIT:
            raise box.BoxError(
                "XDG_RUNTIME_DIR is unset and the private oc-box state directory path "
                "is too long for a Unix socket; set a private XDG_RUNTIME_DIR."
            )
        if create:
            state_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        state_info = state_dir.lstat()
        if (
            not stat.S_ISDIR(state_info.st_mode)
            or state_info.st_uid != os.getuid()
            or (state_info.st_mode & 0o022)
        ):
            raise box.BoxError(
                "Private oc-box live-client runtime directory has unsafe ownership or mode."
            )
        if create:
            root.mkdir(mode=0o700, exist_ok=True)
    info = root.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
    ):
        raise box.BoxError(
            "Private oc-box live-client runtime directory has unsafe ownership or mode."
        )
    address = root / (digest + ".sock")
    if len(os.fsencode(address)) >= 108:
        raise box.BoxError(
            "The private runtime directory path is too long for a Unix socket; set a shorter XDG_RUNTIME_DIR."
        )
    return address


def live_connection():
    return CONNECTION.get(None)


@contextlib.contextmanager
def _hold_lifecycle_scope(path, stream):
    held = (path, stream)
    lock_token = LIFECYCLE_LOCK.set(held)

    def original():
        nonlocal origin_token
        if LIFECYCLE_LOCK.get() is not held or _LIFECYCLE_ORIGIN.get() is not original:
            return False
        # A copied Context can see both values, but cannot reset a token
        # created in the original Context. No lock or connection is replaced.
        try:
            _LIFECYCLE_ORIGIN.reset(origin_token)
        except (ValueError, RuntimeError):
            return False
        origin_token = _LIFECYCLE_ORIGIN.set(original)
        return True

    restore_origin = _LIFECYCLE_ORIGIN.set(original)
    try:
        origin_token = _LIFECYCLE_ORIGIN.set(original)
        yield
    finally:
        # Restoration is independent of the observation token, including an
        # interruption between its reset and renewal.
        try:
            _LIFECYCLE_ORIGIN.reset(restore_origin)
        finally:
            LIFECYCLE_LOCK.reset(lock_token)


def _original_lifecycle_context():
    original = _LIFECYCLE_ORIGIN.get()
    return original is not None and original()


class HistorySource:
    """Pass-local unregistered quiet source, never the post-stop Reader.

    The caller must retain its normal exclusive workspace lifecycle lock.
    2.4 additionally requires a verified stopped origin. Only positively
    identified, clean preflight opt-outs can return to ordinary sync.
    """

    def __init__(self, box, data, *, stopped_source=False):
        if __package__:
            from .opencode_v2_io import history_source_2x
        else:
            from opencode_v2_io import history_source_2x

        self.box, self.data = box, dict(data)
        release = self.data.get("opencode_version")
        self.exact = history_source_2x(release)
        self.stopped_source = stopped_source
        self.child = self.errors = self.error_file = self.token = None
        self.connection = None
        self._source_code = None
        self._lifecycle_lock = None
        self.started = False
        self.fallback = False
        self.copied = None

    def fail(self, category):
        error = self.box.BoxError(
            "Private history source lease failed (" + category + ")."
        )
        if self.exact:
            error.history_source_category = category
            if category == "cleanup-failed":
                error.history_source_cleanup_failed = True
        return error

    def _wait(self, timeout):
        if not self.exact:
            return self.child.wait(timeout=timeout)
        if __package__:
            from .opencode_v2_io import _wait_exact_child
        else:
            from opencode_v2_io import _wait_exact_child

        # Refuse a synthetic Popen zero (e.g. ECHILD). A previously observed
        # exit is already a startup/protocol failure, never live lease proof.
        if self.child.returncode is None:
            _wait_exact_child(self.child, timeout)
        return self.child.returncode

    def _poll(self):
        return self.child.poll()

    def command(self):
        if __package__:
            from . import history_reader
        else:
            import history_reader

        source = (self.box.PACKAGE / "opencode_v2_io.py").read_text()
        if self.exact:
            if __package__:
                from .web_named_native_profile import named_native_worker_source
            else:
                from web_named_native_profile import named_native_worker_source
            self._source_code = source
            source = named_native_worker_source(source)
        return self.box.ContainerCommand(
            [
                "podman",
                "exec",
                "-i",
                "--workdir",
                "/",
                self.data["container"],
                "/usr/bin/env",
                "-i",
                "PATH=" + history_reader.PATH,
                "LANG=C.UTF-8",
                *_SYSTEM_PYTHON_HELPER,
                "-c",
                source,
                "history-source",
                self.box.CONTAINER_OPENCODE,
            ],
            self.box.maintenance_host_env(),
        )

    def read_command(self, data, action):
        """One short-lived read client, never a new service or reused transport."""
        if __package__:
            from .history_reader import PATH
        else:
            from history_reader import PATH
        if (
            not self.exact
            or self.stopped_source is not True
            or self._lifecycle_lock is None
            or LIFECYCLE_LOCK.get() is not self._lifecycle_lock
            or not self._source_code
            or self.connection is None
            or self.connection is not live_connection()
            or action not in ("sessions", "export")
            or any(
                data.get(key) != self.data.get(key)
                for key in ("id", "container", "home", "opencode_version")
            )
            or self.box.container_project(data) != self.box.container_project(self.data)
        ):
            raise self.fail("source")
        if self.child is None or self._poll() is not None:
            raise self.fail("lease-ended")
        # An authenticated endpoint request needs no discovery roots or forwarded
        # settings. Do not launch an environment trampoline or pass credentials as
        # exec environment/argv. The endpoint still arrives only via private stdin.
        return self.box.ContainerCommand(
            [
                "podman",
                "exec",
                "-i",
                "--workdir",
                "/",
                self.data["container"],
                "/usr/bin/env",
                "-i",
                "PATH=" + PATH,
                "LANG=C.UTF-8",
                "/usr/bin/python3",
                "-I",
                "-S",
                "-B",
                "-c",
                self._source_code,
                "quiet-history-" + action,
                self.box.CONTAINER_OPENCODE,
            ],
            self.box.maintenance_host_env(),
        )

    def worker_command(self, data, script):
        """One pass-local credential-free worker bound to this verified quiet lease."""
        if __package__:
            from .history_reader import PATH
        else:
            from history_reader import PATH
        if (
            not self.exact
            or self.stopped_source is not True
            or self._lifecycle_lock is None
            or LIFECYCLE_LOCK.get() is not self._lifecycle_lock
            or self.connection is None
            or self.connection is not live_connection()
            or not isinstance(script, str)
            or not script
            or not isinstance(data, dict)
            or any(
                data.get(key) != self.data.get(key)
                for key in ("id", "container", "home", "opencode_version")
            )
            or self.box.container_project(data) != self.box.container_project(self.data)
        ):
            raise self.fail("source")
        if self.child is None or self._poll() is not None:
            raise self.fail("lease-ended")
        return self.box.ContainerCommand(
            [
                "podman",
                "exec",
                "-i",
                "--workdir",
                "/",
                self.data["container"],
                "/usr/bin/env",
                "-i",
                "PATH=" + PATH,
                "LANG=C.UTF-8",
                "/usr/bin/python3",
                "-I",
                "-S",
                "-B",
                "-c",
                script,
            ],
            self.box.maintenance_host_env(),
        )

    def _write(self, payload, deadline):
        descriptor = self.child.stdin.fileno()
        os.set_blocking(descriptor, False)
        offset = 0
        while offset < len(payload):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise self.fail("startup-timeout")
            if not select.select([], [descriptor], [], min(0.1, remaining))[1]:
                continue
            try:
                count = os.write(descriptor, payload[offset : offset + 4096])
            except BlockingIOError:
                continue
            if count <= 0:
                raise self.fail("startup-failed")
            offset += count

    def _category(self):
        if __package__:
            from . import opencode_v2_io as bridge
        else:
            import opencode_v2_io as bridge

        self.error_file.seek(0)
        lines = self.error_file.read(MAX_CONTROL).decode("utf-8", errors="replace")
        for line in reversed(lines.splitlines()):
            if line.startswith(bridge.HISTORY_SOURCE_MARKER):
                category = line[len(bridge.HISTORY_SOURCE_MARKER) :]
                if category in bridge.HISTORY_SOURCE_ERRORS:
                    return category
        return "startup-failed"

    def _exact_exit(self, code, *, startup_failed, preflight):
        if __package__:
            from . import opencode_v2_io as bridge
        else:
            import opencode_v2_io as bridge

        # A reaped wrapper alone is not acknowledgement: require strict EOF,
        # with neither extra control bytes nor an inherited open pipe.
        if (
            code not in (0, 2)
            or not self.child.stdout
            or not select.select([self.child.stdout], [], [], 0)[0]
            or os.read(self.child.stdout.fileno(), 1)
        ):
            raise self.fail("cleanup-failed")
        self.error_file.seek(0)
        report = self.error_file.read(MAX_CONTROL + 1)
        marker = bridge.HISTORY_SOURCE_MARKER.encode()
        if code == 0:
            if marker + b"cleanup-failed" in report.splitlines():
                raise self.fail("cleanup-failed")
            return None
        if startup_failed and preflight:
            # The trusted guest emits this terminal status and fixed refusal
            # only after unwinding its local context.
            for category in bridge.HISTORY_SOURCE_ERRORS - {
                "cleanup-failed",
                "control",
                "lease-ended",
                "lease-timeout",
            }:
                if report == marker + category.encode() + b"\n":
                    return category
        raise self.fail("cleanup-failed")

    def __enter__(self):
        if __package__:
            from . import history_reader, opencode_v2_io as bridge
        else:
            import history_reader
            import opencode_v2_io as bridge

        if self.started:
            raise self.fail("reuse")
        self.started = True
        output = bytearray()
        ready = False
        try:
            self._lifecycle_lock = LIFECYCLE_LOCK.get()
            if self.exact and (
                self.stopped_source is not True or self._lifecycle_lock is None
            ):
                raise self.fail("source-not-stopped")
            if self.exact and signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
                raise self.fail("startup-failed")
            if (
                not isinstance(self.data.get("id"), str)
                or not re.fullmatch(r"[a-f0-9]{32}", self.data["id"])
                or not isinstance(self.data.get("container"), str)
                or not re.fullmatch(
                    r"[a-f0-9]{64}"
                    if self.exact
                    else r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}",
                    self.data["container"],
                )
                or not isinstance(self.data.get("home"), str)
                or not self.data["home"].startswith("/")
                or os.path.normpath(self.data["home"]) != self.data["home"]
                or "\0" in self.data["home"]
            ):
                raise self.fail("source")
            settings = {
                "guards": (self.box.PACKAGE / "history_reader.py").read_text(),
                "version": self.data["opencode_version"],
                "home": self.data["home"],
            }
            if self.exact:
                settings["project"] = self.box.container_project(self.data)
            payload = json.dumps(settings).encode() + b"\n"
            if len(payload) > bridge.HISTORY_SOURCE_MAX_PAYLOAD:
                raise self.fail("payload")
            command = self.command()
            self.errors = self.box.captured_output(private=True)
            self.error_file = self.errors.__enter__()
            self.child = subprocess.Popen(
                command,
                env=command.environment,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=self.error_file,
                start_new_session=True,
            )
            # Child startup alarm is 45s, leaving time for its native cleanup
            # before this wrapper's independent hard deadline.
            # A source that has to be copied first takes longer than 45s.
            deadline = time.monotonic() + (200 if self.exact else 60)
            self._write(payload, deadline)
            while b"\n" not in output:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise self.fail("startup-timeout")
                if select.select([self.child.stdout], [], [], min(0.1, remaining))[0]:
                    chunk = os.read(
                        self.child.stdout.fileno(), MAX_CONTROL + 1 - len(output)
                    )
                    if not chunk:
                        self._wait(min(1, remaining))
                        raise self.fail(
                            "startup-failed" if self.exact else self._category()
                        )
                    output.extend(chunk)
                elif self._poll() is not None:
                    raise self.fail(
                        "startup-failed" if self.exact else self._category()
                    )
                if len(output) > MAX_CONTROL:
                    raise self.fail("startup-response")
            line, trailing = output.split(b"\n", 1)
            response = (
                bridge.named_native_json(line) if self.exact else json.loads(line)
            )
            if trailing or not isinstance(response, dict):
                raise self.fail("startup-response")
            if set(response) == {"fallback"}:
                fallbacks = (
                    bridge.HISTORY_SOURCE_24_FALLBACKS
                    if self.exact
                    else bridge.HISTORY_SOURCE_FALLBACKS
                )
                if (
                    type(response["fallback"]) is not str
                    or response["fallback"] not in fallbacks
                ):
                    raise self.fail("startup-response")
                self.shutdown()
                self.fallback = True
                return None
            copied = response.pop("copied", None) if self.exact else None
            if copied is not None and (
                type(copied) is not str or copied not in bridge.HISTORY_SOURCE_ERRORS
            ):
                raise self.fail("startup-response")
            if set(response) != {"endpoint"} or set(response["endpoint"]) != {
                "url",
                "password",
            }:
                raise self.fail("startup-response")
            self.copied = copied
            endpoint = validate_endpoint(response["endpoint"])
            ready = True
            if self._poll() is not None:
                raise self.fail("startup-failed" if self.exact else self._category())
            self.connection = {**endpoint, "workspace": self.data["id"]}
            self.token = CONNECTION.set(self.connection)
            return self.connection
        except BaseException as error:
            interrupted = isinstance(error, (KeyboardInterrupt, SystemExit))
            refusal = self._shutdown_preserving(
                error,
                startup_failed=not ready if self.exact else not interrupted,
                preflight=not output,
            )
            if interrupted:
                raise
            if (
                refusal is not None
                and getattr(error, "history_source_category", "startup-failed")
                == "startup-failed"
            ):
                raise self.fail(refusal) from None
            if isinstance(error, self.box.BoxError):
                raise
            raise self.fail("startup-failed") from None

    def _shutdown_preserving(self, original, *, startup_failed=False, preflight=False):
        try:
            return self.shutdown(startup_failed=startup_failed, preflight=preflight)
        except BaseException:
            if isinstance(original, (KeyboardInterrupt, SystemExit)):
                # The original interruption remains authoritative, including
                # during startup. The fixed marker records uncertain cleanup
                # without replacing it with a different exception or success.
                self._mark_cleanup_interruption(original)
                raise original from None
            raise

    @staticmethod
    def _mark_cleanup_interruption(error):
        error.history_source_cleanup_failed = True
        if isinstance(error, SystemExit) and (error.code is None or error.code == 0):
            # Preserve identity, never let uncertain cleanup become exit zero.
            error.code = 1

    def shutdown(self, *, startup_failed=False, preflight=False):
        failed = False
        interruption = None
        refusal = None

        def caught(error):
            nonlocal failed, interruption
            failed = True
            if interruption is None and isinstance(
                error, (KeyboardInterrupt, SystemExit)
            ):
                interruption = error

        try:
            if self.child is not None:
                try:
                    if self.child.stdin:
                        try:
                            self.child.stdin.close()
                        except OSError:
                            pass  # A remote refusal can close its input first.
                        except BaseException as error:
                            caught(error)
                    try:
                        code = self._wait(20)
                    except BaseException as error:
                        caught(error)
                        try:
                            os.killpg(self.child.pid, signal.SIGKILL)
                        except OSError:
                            pass
                        except BaseException as error:
                            caught(error)
                        try:
                            self._wait(5)
                        except BaseException as error:
                            caught(error)
                        code = None
                    if self.exact and not failed:
                        try:
                            refusal = self._exact_exit(
                                code, startup_failed=startup_failed, preflight=preflight
                            )
                        except BaseException as error:
                            caught(error)
                    elif not self.exact:
                        failed = failed or (code != 0 and not startup_failed)
                finally:
                    if self.child.stdout:
                        try:
                            self.child.stdout.close()
                        except BaseException as error:
                            caught(error)
                    self.child = None
        finally:
            if self.token is not None:
                try:
                    CONNECTION.reset(self.token)
                except BaseException as error:
                    caught(error)
                self.token = None
            self.connection = None
            self._source_code = self._lifecycle_lock = None
            if self.error_file is not None:
                try:
                    self.errors.__exit__(None, None, None)
                except BaseException as error:
                    caught(error)
                self.error_file = None
        if interruption is not None:
            self._mark_cleanup_interruption(interruption)
            raise interruption
        if failed:
            raise self.fail("cleanup-failed")
        return refusal

    def __exit__(self, kind, value, traceback):
        if self.fallback:
            return
        try:
            ended = kind is None and (
                self.child is None
                or self._poll() is not None
                or bool(select.select([self.child.stdout], [], [], 0)[0])
            )
        except BaseException as error:
            self._shutdown_preserving(error)
            raise
        self._shutdown_preserving(value)
        if ended:
            raise self.fail("lease-ended")


@contextlib.contextmanager
def history_source(box, data, *, stopped_source=False):
    """Lease an ordinary source; 2.4 requires the caller's verified pre-start stop."""
    if __package__:
        from . import history_reader, history_recovery, opencode_v2_io
    else:
        import history_reader
        import history_recovery
        import opencode_v2_io

    live = live_connection()
    version = data.get("opencode_version")
    if (
        live is not None
        or history_reader.current() is not None
        or history_recovery.FENCE.get() is not None
        or not opencode_v2_io.history_source_supported(version)
    ):
        yield live
        return
    if opencode_v2_io.history_source_2x(version):
        safeguard = getattr(box, "runtime_safeguard", None)
        if stopped_source is not True or (
            safeguard is not None and safeguard.current() is not None
        ):
            yield None
            return
    source = HistorySource(box, data, stopped_source=stopped_source)
    with source as connection:
        if source.copied:
            startup_output.line(
                f"oc-box: Reading history from a private copy ({source.copied}); "
                "the workspace is left as it is.",
                flush=True,
            )
        token = _QUIET_HISTORY_SOURCE.set(
            source if source.exact and connection is not None else None
        )
        try:
            yield connection
        finally:
            _QUIET_HISTORY_SOURCE.reset(token)


def live_worker_eligible(connection):
    return connection is not None and _LIVE_WORKER_CONNECTION.get() is connection


def history_worker_command(
    box, data, connection, script, *, engine_env=None, home=None
):
    """Minimal credential-free exec command for a pass-local live history worker.

    Endpoint credentials travel only via private stdin, never in argv or
    container environment variables. If ``box.exec_command`` has been replaced
    (e.g., local native offline smokes without Podman), delegate cleanly to it.
    The environment is cleared, so a worker that needs HOME is given ``home``.
    """
    default_exec = getattr(box, "_DEFAULT_EXEC_COMMAND", None)
    if (
        default_exec is not None
        and getattr(box, "exec_command", None) is not default_exec
    ):
        helper = ["python3", "-I", "-S", "-B", "-c", script]
        if home is not None:
            helper = ["/usr/bin/env", f"HOME={home}", *helper]
        return box.exec_command(data, helper)
    safeguard = getattr(box, "runtime_safeguard", None)
    guarded = safeguard.current() if safeguard else None
    guarded_container = (
        guarded.record.container if guarded else connection.get("_runtime_container")
    )
    guarded_digest = (
        guarded.record.digest if guarded else connection.get("_runtime_digest")
    )
    active_engine = getattr(guarded, "engine_env", None)
    if active_engine is None:
        active_engine = _borrowed_device_engine(data, guarded_container)
    if engine_env is not None and (
        not guarded_container
        or not guarded_digest
        or (active_engine is not None and engine_env != active_engine)
    ):
        raise box.BoxError("Private workspace worker lost its local engine binding.")
    pinned = active_engine if active_engine is not None else engine_env
    if data.get("devices") and guarded_container and pinned is None:
        raise box.BoxError(
            "Private workspace worker lost its local device engine binding."
        )
    verified_standalone = (
        getattr(box, "is_standalone", lambda _d: False)(data)
        and data.get("verify_runtime") is True
    )
    standalone_container = None
    if verified_standalone and not guarded_container:
        scoped_cid = getattr(box, "_STANDALONE_RUNTIME_CONTAINER", None)
        if scoped_cid is not None:
            cid = scoped_cid.get()
            if isinstance(cid, str) and re.fullmatch(r"[0-9a-f]{64}", cid):
                standalone_container = cid
    env = pinned.copy() if pinned is not None else box.maintenance_host_env()
    return box.ContainerCommand(
        [
            "podman",
            *(("--remote=false",) if pinned is not None or verified_standalone else ()),
            "exec",
            "-i",
            "--workdir",
            "/",
            guarded_container or standalone_container or data["container"],
            "/usr/bin/env",
            "-i",
            "PATH=/usr/bin:/bin",
            "LANG=C.UTF-8",
            *(() if home is None else (f"HOME={home}",)),
            *_system_python_helper(safeguard),
            "-c",
            script,
        ],
        env,
    )


def quiet_history_source():
    return _QUIET_HISTORY_SOURCE.get()


def controller_running(box, data, *, create_runtime=True):
    try:
        address = socket_path(box, data, create=create_runtime)
    except FileNotFoundError:
        if not create_runtime:
            return False
        raise
    with socket.socket(socket.AF_UNIX) as stream:
        stream.settimeout(0.5)
        try:
            stream.connect(str(address))
        except (FileNotFoundError, ConnectionRefusedError):
            return False
    return True


_FEATURES_SIDEBAR_ENV = "OC_BOX_FEATURES_SIDEBAR"
_FEATURES_SIDEBAR_MAX_BYTES = 1024
_FEATURES_SIDEBAR_ROLES = frozenset(("owner", "client"))
_FEATURES_SIDEBAR_ALLOWED = {
    "host_drop": frozenset(("active", "skipped", "off")),
    "host_clipboard": frozenset(("active", "active_strict", "skipped", "off")),
    "host_file_open": frozenset(("armed", "active", "skipped", "unavailable", "off")),
    "image_preview": frozenset(("active", "next_owner", "off")),
    "live_history_sync": frozenset(("active", "skipped", "off", "standalone")),
    "activity_timeline": frozenset(
        ("armed", "active", "unavailable", "owner_only", "off")
    ),
    "inline_timestamps": frozenset(
        ("armed", "active", "unavailable", "owner_only", "off")
    ),
}


_FEATURES_SIDEBAR_VERSION_RE = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$", re.ASCII
)


def _encode_features_sidebar(payload):
    if not isinstance(payload, dict):
        raise ValueError("Invalid features sidebar payload.")
    keys = set(payload)
    if (
        keys not in ({"v", "role", "features"}, {"v", "role", "version", "features"})
        or type(payload["v"]) is not int
        or payload["v"] != 1
        or payload["role"] not in _FEATURES_SIDEBAR_ROLES
        or not isinstance(payload["features"], dict)
        or set(payload["features"]) != set(_FEATURES_SIDEBAR_ALLOWED)
    ):
        raise ValueError("Invalid features sidebar payload.")
    version = None
    if "version" in payload:
        ver = payload["version"]
        if (
            not isinstance(ver, str)
            or _FEATURES_SIDEBAR_VERSION_RE.fullmatch(ver) is None
        ):
            raise ValueError("Invalid features sidebar version.")
        version = ver
    features = {}
    for key, allowed in _FEATURES_SIDEBAR_ALLOWED.items():
        val = payload["features"][key]
        if not isinstance(val, str) or val not in allowed:
            raise ValueError("Invalid features sidebar state.")
        features[key] = val
    encoded_obj = {"v": 1, "role": payload["role"], "features": features}
    if version is not None:
        encoded_obj["version"] = version
    encoded = json.dumps(encoded_obj, separators=(",", ":"))
    if len(encoded.encode("utf-8")) > _FEATURES_SIDEBAR_MAX_BYTES:
        raise ValueError("Features sidebar payload exceeds byte limit.")
    return encoded


def downgrade_features_sidebar_host_drop(command):
    """Mark host_drop as skipped in a built TUI ContainerCommand on non-required Relay fallback."""
    if not isinstance(command, list):
        return
    try:
        idx = command.index("-c")
    except ValueError:
        return
    env_idx = idx + 2
    if env_idx >= len(command) or not isinstance(command[env_idx], str):
        return
    try:
        names = json.loads(command[env_idx])
    except ValueError:
        return
    if not isinstance(names, dict):
        return
    raw = names.get(_FEATURES_SIDEBAR_ENV)
    if not isinstance(raw, str):
        return
    try:
        payload = json.loads(raw)
        if (
            isinstance(payload, dict)
            and isinstance(payload.get("features"), dict)
            and payload["features"].get("host_drop") == "active"
        ):
            payload["features"]["host_drop"] = "skipped"
            names[_FEATURES_SIDEBAR_ENV] = _encode_features_sidebar(payload)
            command[env_idx] = json.dumps(names)
    except ValueError:
        return


def validate_endpoint(value):
    if not isinstance(value, dict):
        raise ValueError("Invalid private workspace service response.")
    if type(value.get("image_preview", False)) is not bool:
        raise ValueError("Invalid private workspace image-preview setting.")
    if "live_history_sync" in value and type(value["live_history_sync"]) is not bool:
        raise ValueError("Invalid private workspace live-history-sync setting.")
    if "ui_state" in value:
        if __package__:
            from . import ui_state
        else:
            import ui_state
        ui_state._metadata(value)
    parsed = urlparse(value.get("url", ""))
    if (
        parsed.scheme != "http"
        or parsed.hostname != "127.0.0.1"
        or not parsed.port
        or parsed.path not in ("", "/")
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("Invalid private workspace service endpoint.")
    if (
        not isinstance(value.get("password"), str)
        or not 32 <= len(value["password"]) <= 256
        or not re.fullmatch(r"[A-Za-z0-9_-]+", value["password"])
    ):
        raise ValueError("Invalid private workspace service credential.")
    return value


def require_session(box, connection):
    """Session-bound clients must not invent a target for a native home view."""
    ident = connection.get("session")
    if not box.valid_session_id(ident):
        raise box.BoxError(
            "No open native session could be verified. Open a workspace session in "
            "OpenCode, or select one with 'oc-box terminal --session ID'."
        )
    return ident


def read_control(stream):
    content = bytearray()
    while b"\n" not in content:
        chunk = stream.recv(min(4096, MAX_CONTROL - len(content)))
        if not chunk or len(content) + len(chunk) >= MAX_CONTROL:
            raise ValueError("Incomplete or oversized workspace control response.")
        content.extend(chunk)
    value = json.loads(content.split(b"\n", 1)[0])
    if not isinstance(value, dict):
        raise ValueError("Invalid workspace control response.")
    return value


def _validate_workspace_identity(box, path, data):
    project = box.validate_project(data["project"])
    selected, _ = box.find_workspace(project)
    if (
        selected != path
        or not box.workspace_identity.same_project(data, project)
        or data.get("restore_incomplete")
    ):
        raise box.BoxError("Workspace identity changed; refusing live session access.")


def validate_workspace(box, path, data, *, engine_env=None):
    _validate_workspace_identity(box, path, data)
    verified_standalone = (
        getattr(box, "is_standalone", lambda _d: False)(data)
        and data.get("verify_runtime") is True
    )
    info = box.inspect_owned(
        data,
        **(
            {"local_only": True, "env": engine_env}
            if engine_env is not None
            else {
                **({"local_only": True} if verified_standalone else {}),
                "env": box.maintenance_host_env(),
            }
        ),
    )
    if not info or not info["State"].get("Running") or info["State"].get("Paused"):
        raise box.BoxError(
            "Workspace is not running; start it before attaching a client."
        )
    if not any(
        mount.get("Source") == data["project"]
        and mount.get("Destination") == box.container_project(data)
        for mount in info.get("Mounts", [])
    ):
        raise box.BoxError(
            "Container workspace mount does not match the host registry."
        )
    return info


def _borrowed_device_engine(data, container):
    binding = _DEVICE_LEASE.get()
    if binding is not None and binding[:2] == (data["id"], container):
        return binding[2]
    return None


@contextlib.contextmanager
def _device_engine_scope(data, container, environment):
    if environment is None:
        yield
        return
    token = _DEVICE_LEASE.set((data["id"], container, environment.copy()))
    try:
        yield
    finally:
        _DEVICE_LEASE.reset(token)


def _saved_choices(box, data):
    """The workspace's saved preferences, or None when they cannot be read."""
    try:
        path = box.state_root() / "workspaces" / data["id"] / "workspace.json"
        return box.workspace_ui_preferences(path, data)
    except Exception:
        return None


def _custom_args_open_allowed(box, data):
    """Whether this --podman-arg workspace still allows host file opening."""
    if not data.get("podman_args"):
        return False
    saved = _saved_choices(box, data)
    return saved is not None and saved.get("host_file_open_podman_args", True) is True


def _strict_mounts_required(box, data):
    saved = _saved_choices(box, data)
    return saved is None or saved.get("host_file_open_strict", False) is not False


def client_command(
    box,
    data,
    connection,
    arguments,
    *,
    interactive=False,
    force_tty=False,
    ui_owner=False,
    file_preview=False,
    activity_timeline=False,
    inline_timestamps=False,
    live_history_sync_sidebar=False,
    features_sidebar=None,
    factory_open=None,
    engine_env=None,
):
    """No host pass_env, auth refresh, profiles, or vault unlock on attach.

    An explicit engine environment comes from this process's verified owner,
    not from a connection reply or a rendering worker's ambient environment.
    """
    safeguard = getattr(box, "runtime_safeguard", None)
    guarded = safeguard.current() if safeguard else None
    guarded_container = (
        guarded.record.container if guarded else connection.get("_runtime_container")
    )
    guarded_digest = (
        guarded.record.digest if guarded else connection.get("_runtime_digest")
    )
    guarded_layout = (
        getattr(guarded.record, "layout", "npm-global")
        if guarded
        else connection.get("_runtime_layout", "npm-global")
    )
    verified_standalone = (
        not guarded
        and getattr(box, "is_standalone", lambda _d: False)(data)
        and data.get("verify_runtime") is True
    )
    standalone_digest = (
        _standalone_verified_digest(box, data) if verified_standalone else None
    )
    if (
        verified_standalone
        and not guarded_digest
        and box.CONTAINER_OPENCODE in arguments
        and not standalone_digest
    ):
        raise box.BoxError(
            "Standalone workspace with --verify-runtime has no verified SHA-256 digest; refusing to launch."
        )
    effective_digest = guarded_digest or standalone_digest
    effective_layout = guarded_layout if guarded_digest else "npm-global"
    standalone_container = None
    if verified_standalone and not guarded_container:
        scoped_cid = getattr(box, "_STANDALONE_RUNTIME_CONTAINER", None)
        candidate_cid = scoped_cid.get() if scoped_cid is not None else None
        if isinstance(candidate_cid, str) and re.fullmatch(
            r"[0-9a-f]{64}", candidate_cid
        ):
            standalone_container = candidate_cid
    image_preview = connection.get("image_preview", False)
    if type(image_preview) is not bool:
        raise box.BoxError("Invalid private workspace image-preview setting.")
    active_engine = getattr(guarded, "engine_env", None)
    reviewed = getattr(guarded, "owning_engine", None)
    if active_engine is None:
        active_engine = _borrowed_device_engine(data, guarded_container)
    if engine_env is not None and (
        not guarded_container
        or not guarded_digest
        or (active_engine is not None and engine_env != active_engine)
    ):
        raise box.BoxError("Private workspace client lost its local engine binding.")
    pinned = active_engine if active_engine is not None else engine_env
    if data.get("devices") and guarded_container and pinned is None:
        raise box.BoxError(
            "Private workspace client lost its local device engine binding."
        )
    # Keep a providerless engine snapshot for worker calls; the client token
    # belongs only to the native subprocess, not to host mount inspection.
    pinned = pinned.copy() if pinned is not None else None
    env = pinned.copy() if pinned is not None else box.maintenance_host_env()
    env["OPENCODE_PASSWORD"] = connection["password"]
    command = [
        "podman",
        *(("--remote=false",) if pinned is not None or verified_standalone else ()),
        "exec",
        "-i",
    ]
    # An embedded client has its own local PTY even when the dashboard's
    # Python stdio isn't a TTY (e.g. headless terminal protocol fixtures).
    tty = force_tty or (interactive and sys.stdin.isatty() and sys.stdout.isatty())
    if tty:
        command.extend(["-t", "--detach-keys="])
    command.extend(
        [
            "--workdir",
            box.container_project(data),
            "--env",
            "OPENCODE_PASSWORD",
            guarded_container or standalone_container or data["container"],
        ]
    )
    names = {
        "HOME": data["home"],
        "PWD": box.container_project(data),
        "PATH": "/opt/oc-box/runtime/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "LANG": "C.UTF-8",
        "SHELL": "/bin/bash",
        "OC_BOX_CONTAINER": "1",
        "XDG_CONFIG_HOME": data["home"] + "/.config",
        "XDG_STATE_HOME": data["home"] + "/.local/state",
        "XDG_DATA_HOME": data["home"] + "/.local/share",
        "XDG_CACHE_HOME": data["home"] + "/.cache",
        "OPENCODE_DB": "oc-box-v2.db",
    }
    preview_host_open = None
    preview_alt_click = False
    native_tui = (
        interactive
        and len(arguments) >= 2
        and arguments[:2] == [box.CONTAINER_OPENCODE, box.container_project(data)]
        and "--server" in arguments
        and arguments[arguments.index("--server") + 1 :]
        and arguments[arguments.index("--server") + 1] == connection["url"]
    )
    if factory_open is not None and not (
        callable(factory_open)
        and native_tui
        and ui_owner
        and tty
        and not force_tty
        and live_connection() is connection
    ):
        raise box.BoxError("Factory requires the interactive private owner TUI.")
    if native_tui:
        if factory_open is not None:
            names["OC_BOX_FACTORY_TUI"] = "1"
        if __package__:
            from . import ui_state
        else:
            import ui_state
        try:
            binding = ui_state._metadata(connection)
        except ui_state.StateError:
            raise box.BoxError("Invalid private workspace UI-state setting.") from None
        if binding is not None:
            # NONSECRET labels, not native identity or caller attestation. Do
            # not overwrite cli.json plugins to supply per-client options.
            names["OC_BOX_UI_STATE_CLIENT"] = (
                binding["ownerClient"] if ui_owner else secrets.token_hex(16)
            )
            names["OC_BOX_UI_STATE_GENERATION"] = binding["generation"]
        if ui_owner and activity_timeline:
            # The panel only needs local TUI capabilities. UI-state reporting
            # may be unavailable even when the native client can load the panel.
            names["OC_BOX_ACTIVITY_TIMELINE"] = "1"
            startup_output.line(
                "oc-box: Activity timeline requested (look for Open activity timeline in Ctrl+P).",
                flush=True,
            )
        if ui_owner and inline_timestamps:
            names["OC_BOX_INLINE_TIMESTAMPS"] = "1"
            startup_output.line(
                "oc-box: Inline timestamps requested (matched transcript rows only).",
                flush=True,
            )
        if live_history_sync_sidebar:
            names["OC_BOX_LIVE_HISTORY_SYNC_SIDEBAR"] = "1"
        if file_preview:
            if __package__:
                from . import file_preview as preview, file_preview_host
            else:
                import file_preview as preview
                import file_preview_host
            release = data.get("opencode_version")
            gesture, reason = (
                (None, "native-version-unverified")
                if release is None
                else preview.client_gesture(release)
            )
            if reason is not None:
                preview.report_unavailable(reason)
            engine_options = {"engine_env": pinned} if pinned is not None else {}
            custom_args = _custom_args_open_allowed(box, data)
            strict = _strict_mounts_required(box, data)
            verified = (
                preview.client_binding(
                    box, data, connection, custom_args=custom_args, **engine_options
                )
                if reason is None
                else None
            )
            if verified is not None:
                # Use the inspected immutable container ID, not a mutable name.
                container, mounts = verified
                if guarded_container and container != guarded_container:
                    raise box.BoxError(
                        "The live file-open client no longer matches the guarded container."
                    )
                reason = file_preview_host.readiness_reason()
                if reason is None:
                    refusals = []
                    sources = preview.host_export_mounts(
                        box,
                        data,
                        container,
                        refusals=refusals,
                        custom_args=custom_args,
                        strict=strict,
                        **engine_options,
                    )
                    reason = (
                        (refusals[0] if refusals else "mount-inventory-unverified")
                        if sources is None
                        else file_preview_host.readiness_reason(host_mounts=sources)
                    )
                if reason is None:
                    command[-1] = container
                    names[preview.ROOTS] = json.dumps(mounts)
                    preview_alt_click = gesture == "alt"
                    if preview_alt_click:
                        names[preview.ALT_CLICK] = "1"

                    def preview_host_open(kind, candidate):
                        # Turning the choice off applies to this client at once.
                        if data.get("podman_args") and not _custom_args_open_allowed(
                            box, data
                        ):
                            raise file_preview_host.PreviewError(
                                "custom-args-off", reason="custom-args-off"
                            )
                        refusals = []
                        # Turning strictness on applies to this client at once.
                        required = strict or _strict_mounts_required(box, data)
                        with (
                            safeguard.reviewed_engine_scope(reviewed)
                            if reviewed is not None
                            else contextlib.nullcontext()
                        ):
                            sources = preview.host_export_mounts(
                                box,
                                data,
                                container,
                                refusals=refusals,
                                custom_args=custom_args,
                                strict=required,
                                **engine_options,
                            )
                        if sources is None:
                            raise file_preview_host.PreviewError(
                                "host-mounts-unverified",
                                reason=refusals[0]
                                if refusals
                                and refusals[0]
                                in (
                                    "container-mount-exposes-staging",
                                    "overlay-upper-unverified",
                                    "overlay-mount-unverified",
                                    "mount-could-be-redirected",
                                )
                                else "mount-recheck-unverified",
                            )
                        file_preview_host.open_artifact(
                            kind, candidate, host_mounts=sources
                        )

                if preview_host_open is None:
                    preview.report_unavailable(reason)
                elif custom_args:
                    startup_output.line(
                        "oc-box: Caution: this workspace uses --podman-arg. "
                        + (
                            "Only mounts are checked, so a program in it may still "
                            "change what your desktop opens."
                            if strict
                            else "A hostile program in a container could change what "
                            "your desktop opens. Stricter: oc-box preferences "
                            "--host-file-open-strict on."
                        )
                        + " Turn off: oc-box preferences --host-file-open-podman-args off",
                        flush=True,
                    )
        if features_sidebar is not None:
            try:
                if not isinstance(features_sidebar, dict) or not isinstance(
                    features_sidebar.get("features"), dict
                ):
                    raise ValueError("Invalid features sidebar payload.")
                resolved_features = dict(features_sidebar["features"])
                resolved_features["host_file_open"] = (
                    "armed"
                    if preview_host_open is not None
                    else "skipped"
                    if file_preview
                    else "off"
                )
                names[_FEATURES_SIDEBAR_ENV] = _encode_features_sidebar(
                    {**features_sidebar, "features": resolved_features}
                )
            except ValueError:
                raise box.BoxError(
                    "Invalid private workspace features sidebar setting."
                ) from None

    if (
        image_preview
        and interactive
        and arguments
        and arguments[0] == box.CONTAINER_OPENCODE
    ):
        # This is deliberately not the host CLI snapshot or saved cli.json.
        # Native UI writes to unrelated preferences must retain their base image
        # values. Additional TUI clients inherit only this owner's boolean.
        names["OPENCODE_CLI_CONFIG_CONTENT"] = json.dumps(
            {
                "prompt": {"image_preview": True},
                "session": {"image_preview": True},
            }
        )
    term = os.environ.get("TERM", "xterm-256color")
    names["TERM"] = (
        term
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9+_.-]{0,63}", term)
        else "xterm-256color"
    )
    bridge = "import os,sys,json; env=json.loads(sys.argv[1]); env['OPENCODE_PASSWORD']=os.environ['OPENCODE_PASSWORD']; os.execvpe(sys.argv[2],sys.argv[2:],env)"
    if effective_digest and safeguard:
        arguments = safeguard.bound_command(
            arguments, effective_digest, layout=effective_layout
        )
    else:
        arguments = _normalize_private_python(arguments, safeguard)
    interpreter = _system_python_helper(safeguard)
    command.extend([*interpreter, "-c", bridge, json.dumps(names), *arguments])
    result = box.ContainerCommand(command, env)
    if guarded:
        result.guarded_spawn = True
    if preview_host_open is not None:
        result.preview_host_open = preview_host_open
        result.preview_alt_click = preview_alt_click
    if factory_open is not None:
        result.factory_open = factory_open
    return result


def tab_inventory(box, data, connection, members, *, timeout=4, engine_env=None):
    """Check ordered admission candidates through the existing private service."""
    if connection.get("workspace") != data["id"]:
        raise box.BoxError("Native tab inventory does not match the workspace.")
    validate_endpoint(connection)
    command = client_command(
        box,
        data,
        connection,
        [
            *_SYSTEM_PYTHON_HELPER,
            "-c",
            (box.PACKAGE / "opencode_v2_io.py").read_text(),
            "open-tab-sessions",
            box.CONTAINER_OPENCODE,
        ],
        **({"engine_env": engine_env} if engine_env is not None else {}),
    )
    result = box.run(
        command,
        input=json.dumps(
            {
                "directory": box.container_project(data),
                "endpoint": {key: connection[key] for key in ("url", "password")},
                "members": list(members),
            }
        ),
        capture=True,
        private=True,
        timeout=timeout,
    )
    inventory = json.loads(result.stdout)
    if not isinstance(inventory, list) or len(inventory) > 1:
        raise box.BoxError("Invalid native tab inventory.")
    return inventory


def web_session_catalog(box, data, connection, members, *, timeout=4):
    """Explicit chooser only: same private service, membership + native GET.

    Unlike tab_inventory this permits already-open worktree/moved/archived/child
    IDs. It must not be used by automatic owner selection or history sync.
    """
    if connection.get("workspace") != data["id"]:
        raise box.BoxError("Web session catalog does not match the workspace.")
    validate_endpoint(connection)
    command = client_command(
        box,
        data,
        connection,
        [
            *_SYSTEM_PYTHON_HELPER,
            "-c",
            (box.PACKAGE / "opencode_v2_io.py").read_text(),
            "web-sessions",
            box.CONTAINER_OPENCODE,
        ],
    )
    result = box.run(
        command,
        input=json.dumps(
            {
                "members": list(members),
                "endpoint": {key: connection[key] for key in ("url", "password")},
            }
        ),
        capture=True,
        private=True,
        timeout=timeout,
    )
    inventory = json.loads(result.stdout)
    if not isinstance(inventory, list):
        raise box.BoxError("Invalid private web session catalog.")
    return inventory


def api(
    box, data, connection, method, target, value=None, *, timeout=60, no_stdin=False
):
    args = [
        box.CONTAINER_OPENCODE,
        "api",
        method.lower(),
        target,
        "--server",
        connection["url"],
    ]
    if value is not None:
        args.extend(["--data", json.dumps(value)])
    result = box.run(
        client_command(box, data, connection, args),
        capture=True,
        private=True,
        timeout=timeout,
        # `podman exec -i` would otherwise read what the user is typing.
        **({"input": ""} if no_stdin else {}),
    )
    # Native api prints nothing for successful HTTP 204 replies (permission
    # rejection, session deletion, reload, etc.). Match the private HTTP bridge's
    # None convention. run still checks command failure; nonempty malformed JSON
    # must remain an error rather than being mistaken for a no-content success.
    return json.loads(result.stdout) if result.stdout.strip() else None


def terminal_session_matches(box, data, connection, session):
    """Verify an explicitly selected session against the attached workspace."""
    reply = api(box, data, connection, "GET", "/api/session/" + session)
    info = reply.get("data", reply) if isinstance(reply, dict) else None
    location = info.get("location") if isinstance(info, dict) else None
    return (
        isinstance(location, dict)
        and info.get("id") == session
        and location.get("directory") == box.container_project(data)
    )


_DEFAULT_API = api

_API_POST_STDIN_MAX_BODY = 38 * 1024 * 1024

_API_POST_STDIN_WORKER = r"""import base64, http.client, json, math, os, sys, time
from urllib.parse import urlparse

os.environ.clear()
os.environ.update({"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})
os.umask(0o077)

MAX_STDIN = 38 * 1024 * 1024
MAX_REPLY = 48 * 1024 * 1024


def emit(ok, dispatched, status=0, data=None, *, full_data=False):
    out = {"ok": bool(ok), "dispatched": bool(dispatched), "status": int(status)}
    if isinstance(data, dict):
        if full_data:
            out["data"] = data
        else:
            out["data"] = {
                k: data.get(k)
                for k in ("id", "sessionID", "type", "delivery")
                if k in data
            }
    encoded_out = json.dumps(out, separators=(",", ":"), ensure_ascii=False)
    if full_data and len(encoded_out.encode("utf-8")) > 256 * 1024:
        out = {"ok": False, "dispatched": bool(dispatched), "status": int(status)}
        encoded_out = json.dumps(out, separators=(",", ":"))
    sys.stdout.write(encoded_out)
    sys.stdout.flush()


def main():
    raw = sys.stdin.buffer.read(MAX_STDIN + 1)
    if not raw or len(raw) > MAX_STDIN:
        emit(False, False)
        return
    try:
        cfg = json.loads(raw.decode("utf-8"))
    except Exception:
        emit(False, False)
        return
    if not isinstance(cfg, dict):
        emit(False, False)
        return
    url = cfg.get("url")
    password = cfg.get("password")
    path = cfg.get("path")
    body = cfg.get("body")
    timeout = cfg.get("timeout", 45.0)
    if (
        not isinstance(url, str)
        or not isinstance(password, str)
        or not password
        or not isinstance(path, str)
        or not path.startswith("/api/")
        or any(ord(c) <= 32 or ord(c) >= 127 for c in path)
        or not isinstance(body, dict)
        or isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        emit(False, False)
        return
    parsed = urlparse(url)
    if (
        parsed.scheme != "http"
        or parsed.hostname != "127.0.0.1"
        or not isinstance(parsed.port, int)
        or not 1 <= parsed.port <= 65535
        or parsed.username
        or parsed.password
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
    ):
        emit(False, False)
        return
    try:
        encoded = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    except Exception:
        emit(False, False)
        return
    auth = "Basic " + base64.b64encode(("opencode:" + password).encode("utf-8")).decode("ascii")
    deadline = time.monotonic() + min(float(timeout), 60.0)
    conn = None
    dispatched = False
    try:
        left = deadline - time.monotonic()
        if left <= 0:
            emit(False, False)
            return
        conn = http.client.HTTPConnection("127.0.0.1", parsed.port, timeout=min(10.0, left))
        conn.connect()
        left = deadline - time.monotonic()
        if left <= 0:
            emit(False, False)
            return
        if conn.sock is not None:
            conn.sock.settimeout(left)
        method = cfg.get("method", "POST")
        if method not in ("POST", "PATCH"):
            emit(False, False)
            return
        dispatched = True
        conn.request(
            method,
            path,
            body=encoded,
            headers={
                "Authorization": auth,
                "Content-Type": "application/json",
                "Accept": "application/json",
                "Accept-Encoding": "identity",
                "Connection": "close",
            },
        )
        resp = conn.getresponse()
        chunks = []
        total = 0
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                emit(False, dispatched, resp.status)
                return
            if conn.sock is not None:
                conn.sock.settimeout(min(10.0, left))
            chunk = resp.read(min(65536, MAX_REPLY + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_REPLY:
                emit(False, dispatched, resp.status)
                return
            chunks.append(chunk)
        if resp.status == 204:
            emit(True, dispatched, 204, None)
            return
        if resp.status != 200:
            emit(False, dispatched, resp.status)
            return
        parsed_reply = json.loads(b"".join(chunks).decode("utf-8"))
        admitted = parsed_reply.get("data") if isinstance(parsed_reply, dict) else None
        emit(
            isinstance(admitted, dict),
            dispatched,
            resp.status,
            admitted,
            full_data=bool(cfg.get("return_data")),
        )
    except Exception:
        emit(False, dispatched)
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


main()
"""


def api_post_stdin(
    box,
    data,
    connection,
    target,
    value,
    *,
    timeout=60,
    return_data=False,
    method="POST",
):
    """POST/PATCH JSON payloads over private stdin (never argv or container env)."""
    url = connection.get("url") if isinstance(connection, dict) else None
    password = connection.get("password") if isinstance(connection, dict) else None
    if (
        method not in ("POST", "PATCH")
        or not isinstance(url, str)
        or not isinstance(password, str)
        or not password
        or not isinstance(target, str)
        or not target.startswith("/api/")
        or not isinstance(value, dict)
    ):
        return {"ok": False, "dispatched": False, "status": 0}
    bounded_timeout = min(max(float(timeout), 5.0), 60.0)
    worker_timeout = max(2.0, bounded_timeout - 2.0)
    payload = json.dumps(
        {
            "url": url,
            "password": password,
            "path": target,
            "method": method,
            "body": value,
            "timeout": worker_timeout,
            "return_data": bool(return_data),
        },
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    if len(payload) > _API_POST_STDIN_MAX_BODY:
        return {"ok": False, "dispatched": False, "status": 0}
    cmd = history_worker_command(box, data, connection, _API_POST_STDIN_WORKER)
    try:
        result = subprocess.run(
            list(cmd),
            input=payload,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=cmd.environment,
            timeout=bounded_timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "dispatched": True, "status": 0}
    except OSError:
        return {"ok": False, "dispatched": False, "status": 0}
    max_stdout = 262144 if return_data else MAX_CONTROL
    if result.returncode != 0 or not result.stdout or len(result.stdout) > max_stdout:
        return {"ok": False, "dispatched": True, "status": 0}
    try:
        parsed = json.loads(result.stdout.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return {"ok": False, "dispatched": True, "status": 0}
    if not isinstance(parsed, dict):
        return {"ok": False, "dispatched": True, "status": 0}
    return parsed


_EXIT_JOB_CANCEL_WORKER = r"""import base64, http.client, json, math, os, re, socket, sys, time
from urllib.parse import quote, urlparse

os.environ.clear()
os.environ.update({"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})
os.umask(0o077)

MAX_STDIN = 16384
MAX_JOBS_BODY = 4 * 1024 * 1024
MAX_CANCEL_BODY = 65536
MAX_JOBS = 128
MAX_SESSIONS = 128
ID_RE = re.compile(r"[A-Za-z0-9_.-]{1,128}")
SESSION_ID_RE = re.compile(r"ses[A-Za-z0-9_-]{1,252}")


def emit(supported, cancelled, interrupted=0):
    sys.stdout.write(
        json.dumps(
            {
                "supported": bool(supported),
                "cancelled": int(cancelled),
                "interrupted": int(interrupted),
            },
            separators=(",", ":"),
        )
        + "\n"
    )
    sys.stdout.flush()


def read_bounded(resp, sock, limit, deadline):
    if resp.length is not None and resp.length > limit:
        raise ValueError("oversized")
    chunks = []
    total = 0
    while not resp.isclosed():
        left = deadline - time.monotonic()
        if not math.isfinite(left) or left <= 0:
            raise TimeoutError("deadline")
        if sock is not None:
            sock.settimeout(min(5.0, left))
        chunk = resp.read(min(65536, limit + 1 - total))
        if not chunk:
            if resp.length:
                raise http.client.IncompleteRead(b"".join(chunks), resp.length)
            break
        total += len(chunk)
        if total > limit:
            raise ValueError("oversized")
        chunks.append(chunk)
    return b"".join(chunks)


def _is_resource_404(body):
    if not body:
        return False
    try:
        parsed = json.loads(body.decode("utf-8"))
    except Exception:
        return False
    return isinstance(parsed, dict) and bool(parsed)


def main():
    raw = sys.stdin.buffer.read(MAX_STDIN + 1)
    if not raw or len(raw) > MAX_STDIN:
        emit(False, 0)
        return
    try:
        cfg = json.loads(raw.decode("utf-8"))
    except Exception:
        emit(False, 0)
        return
    if not isinstance(cfg, dict):
        emit(False, 0)
        return
    url = cfg.get("url")
    password = cfg.get("password")
    timeout = cfg.get("timeout", 8.0)
    if (
        not isinstance(url, str)
        or not isinstance(password, str)
        or not password
        or len(password) > 4096
        or "\0" in password
        or isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        emit(False, 0)
        return
    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError:
        emit(False, 0)
        return
    if (
        parsed.scheme != "http"
        or parsed.hostname != "127.0.0.1"
        or not port
        or not (1 <= port <= 65535)
        or parsed.netloc != f"127.0.0.1:{port}"
        or parsed.path not in ("", "/")
        or parsed.params
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        emit(False, 0)
        return

    auth = "Basic " + base64.b64encode(
        ("opencode:" + password).encode("utf-8")
    ).decode("ascii")
    del cfg, password, raw

    deadline = time.monotonic() + min(float(timeout), 30.0)
    conn = None

    def close_conn():
        nonlocal conn
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
            conn = None

    def request(method, path, limit):
        nonlocal conn
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("deadline")
        headers = {
            "Authorization": auth,
            "Content-Type": "application/json",
            "Connection": "keep-alive",
        }
        try:
            if conn is None:
                conn = http.client.HTTPConnection(
                    "127.0.0.1", port, timeout=min(5.0, left)
                )
                conn.connect()
                try:
                    conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except OSError:
                    pass
            elif conn.sock is not None:
                conn.sock.settimeout(min(5.0, left))
            body_out = b"" if method == "POST" else None
            conn.request(method, path, body=body_out, headers=headers)
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("deadline")
            if conn.sock is not None:
                conn.sock.settimeout(min(5.0, left))
            resp = conn.getresponse()
            status = resp.status
            if (method == "GET" and status != 200) or (
                method == "POST" and status not in (200, 204, 404)
            ):
                close_conn()
                return status, b""
            if method == "POST" and status == 404:
                try:
                    data = read_bounded(resp, conn.sock, limit, deadline)
                except TimeoutError:
                    raise
                except Exception:
                    close_conn()
                    return status, b""
            else:
                data = read_bounded(resp, conn.sock, limit, deadline)
            if (
                resp.will_close
                or (resp.getheader("connection") or "").lower() == "close"
            ):
                close_conn()
            return status, data
        except Exception:
            close_conn()
            raise

    def request_with_retry(method, path, limit):
        reused = conn is not None
        try:
            return request(method, path, limit)
        except (
            http.client.RemoteDisconnected,
            http.client.CannotSendRequest,
            BrokenPipeError,
            ConnectionResetError,
            ConnectionAbortedError,
        ):
            if not reused or time.monotonic() >= deadline:
                raise
            return request(method, path, limit)

    try:
        # 1. Best-effort capability-checked interrupt of active foreground sessions
        #    so in-flight turns stop cleanly before cancelling background jobs.
        interrupted = 0
        active_supported = False
        auth_failed = False
        seen_any_interrupt = False
        attempted_sids = set()

        def interrupt_active_sessions(*, skip_attempted=False):
            nonlocal interrupted, active_supported, auth_failed, seen_any_interrupt
            if (
                auth_failed
                or time.monotonic() >= deadline
                or len(attempted_sids) >= MAX_SESSIONS
            ):
                return
            try:
                act_status, act_body = request_with_retry(
                    "GET", "/api/session/active", MAX_JOBS_BODY
                )
            except Exception:
                act_status, act_body = None, b""
            if act_status in (401, 403):
                auth_failed = True
                return
            if act_status != 200:
                return
            try:
                act_payload = (
                    json.loads(act_body.decode("utf-8")) if act_body else None
                )
            except Exception:
                act_payload = None
            if not (
                isinstance(act_payload, dict)
                and isinstance(act_payload.get("data"), dict)
            ):
                return
            active_supported = True
            session_ids = []
            seen_sids = set()
            remaining_cap = MAX_SESSIONS - len(attempted_sids)
            for sid in act_payload["data"]:
                if len(session_ids) >= remaining_cap:
                    break
                if (
                    not isinstance(sid, str)
                    or sid in (".", "..")
                    or SESSION_ID_RE.fullmatch(sid) is None
                    or sid in seen_sids
                    or (skip_attempted and sid in attempted_sids)
                ):
                    continue
                seen_sids.add(sid)
                session_ids.append(sid)
            for sid in session_ids:
                if (
                    time.monotonic() >= deadline
                    or len(attempted_sids) >= MAX_SESSIONS
                ):
                    break
                attempted_sids.add(sid)
                path = "/api/session/" + quote(sid, safe="") + "/interrupt"
                try:
                    istatus, ibody = request_with_retry(
                        "POST", path, MAX_CANCEL_BODY
                    )
                except Exception:
                    break
                if istatus in (405, 501):
                    if not seen_any_interrupt:
                        active_supported = False
                    break
                if istatus == 404:
                    if seen_any_interrupt or _is_resource_404(ibody):
                        continue
                    active_supported = False
                    break
                if istatus in (401, 403):
                    auth_failed = True
                    break
                if istatus in (200, 204):
                    seen_any_interrupt = True
                    did_interrupt = True
                    if istatus == 200 and ibody:
                        try:
                            ireply = json.loads(ibody.decode("utf-8"))
                            if (
                                isinstance(ireply, dict)
                                and ireply.get("interrupted") is False
                            ):
                                did_interrupt = False
                        except Exception:
                            pass
                    if did_interrupt:
                        interrupted += 1

        interrupt_active_sessions()

        # 2. Best-effort capability-checked cancellation of running background jobs.
        cancelled = 0
        jobs_supported = False
        seen_any_cancel = False
        if not auth_failed and time.monotonic() < deadline:
            try:
                status, body = request_with_retry(
                    "GET", "/api/experimental/job", MAX_JOBS_BODY
                )
            except Exception:
                status, body = None, b""
            if status in (401, 403):
                auth_failed = True
            elif status == 200:
                try:
                    payload = json.loads(body.decode("utf-8")) if body else None
                except Exception:
                    payload = None
                if isinstance(payload, dict) and isinstance(payload.get("data"), list):
                    jobs_supported = True
                    job_ids = []
                    seen = set()
                    for item in payload["data"]:
                        if len(job_ids) >= MAX_JOBS:
                            break
                        if not isinstance(item, dict):
                            continue
                        if item.get("status") != "running":
                            continue
                        jid = item.get("id")
                        if (
                            not isinstance(jid, str)
                            or jid in (".", "..")
                            or ID_RE.fullmatch(jid) is None
                            or jid in seen
                        ):
                            continue
                        seen.add(jid)
                        job_ids.append(jid)

                    for jid in job_ids:
                        if time.monotonic() >= deadline:
                            break
                        path = "/api/experimental/job/" + quote(jid, safe="") + "/cancel"
                        try:
                            status, cbody = request_with_retry(
                                "POST", path, MAX_CANCEL_BODY
                            )
                        except Exception:
                            break
                        if status in (405, 501):
                            if not seen_any_cancel:
                                jobs_supported = False
                            break
                        if status == 404:
                            if seen_any_cancel or _is_resource_404(cbody):
                                continue
                            jobs_supported = False
                            break
                        if status in (401, 403):
                            auth_failed = True
                            break
                        if status in (200, 204):
                            seen_any_cancel = True
                            did_cancel = True
                            if status == 200 and cbody:
                                try:
                                    creply = json.loads(cbody.decode("utf-8"))
                                    if isinstance(creply, dict) and (
                                        creply.get("cancelled") is False
                                        or creply.get("ok") is False
                                        or (
                                            isinstance(creply.get("error"), str)
                                            and bool(creply.get("error").strip())
                                        )
                                        or creply.get("error") is True
                                    ):
                                        did_cancel = False
                                except Exception:
                                    pass
                            if did_cancel:
                                cancelled += 1

        # A cancelled child can wake its parent, whose interruption can wake
        # the root of a depth-two tree. Later sweeps skip previously attempted IDs.
        woke_parent = cancelled > 0
        for _ in range(2):
            left = deadline - time.monotonic()
            if not woke_parent or not active_supported or auth_failed or left <= 0.35:
                break
            before = interrupted
            time.sleep(min(0.15, left * 0.25))
            interrupt_active_sessions(skip_attempted=True)
            woke_parent = interrupted > before

        emit(
            jobs_supported or active_supported,
            cancelled if jobs_supported else 0,
            interrupted if active_supported else 0,
        )
    finally:
        close_conn()


if __name__ == "__main__":
    main()
"""


_WORK_LABELS = {
    "shell": "background command",
    "subagent": "background subagent",
    "image": "image generation",
    "video": "video generation",
    "codemode": "background script",
}


def _quit_work(box, data, connection):
    """``(running, settling)`` for this private server, or None if unreadable.

    ``running`` describes live turns and jobs. ``settling`` is true while a
    finished job's notice can still wake its conversation.
    """
    try:
        # The user may be typing an answer while these run.
        active = api(
            box,
            data,
            connection,
            "GET",
            "/api/session/active",
            timeout=10,
            no_stdin=True,
        )["data"]
        jobs = api(
            box,
            data,
            connection,
            "GET",
            "/api/experimental/job",
            timeout=10,
            no_stdin=True,
        )["data"]
        running = [job for job in jobs if job["status"] == "running"]
        live = [job.get("kind") for job in running]
        settling = any(job["status"] in ("completed", "error") for job in jobs)
        # A running subagent's session is also active; report it only once.
        turns = set(active) - {job.get("childSessionID") for job in running}
        counts = [(len(turns), "conversation turn")]
        for kind, label in _WORK_LABELS.items():
            counts.append((live.count(kind), label))
        other = sum(kind not in _WORK_LABELS for kind in live)
        counts.append((other, "background task"))
    except (
        box.BoxError,
        OSError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        RecursionError,
        subprocess.SubprocessError,
    ):
        return None
    running = ", ".join(
        f"{count} {label}{'' if count == 1 else 's'}"
        for count, label in counts
        if count
    )
    return running, settling


def offer_to_wait(box, data, connection, *, interrupted, interval=2.0):
    """Ask before quitting stops running work.

    Returning always leads to the ordinary stop, so this only ever delays it.
    ``interrupted`` reports an explicit workspace stop or a lost server.
    """
    import termios

    def say(text):
        startup_output.line(f"oc-box: {text}", flush=True)

    try:
        work = _quit_work(box, data, connection)
        if work is None or not work[0]:
            return
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            say(f"No terminal to ask on; stopping {work[0]}.")
            return
        # Keys typed into the closed TUI must not answer the question.
        termios.tcflush(sys.stdin.fileno(), termios.TCIFLUSH)
        say(f"Still running: {work[0]}.")
        say("  Enter  wait for it to finish, then sync history")
        say("  s      stop it now, then sync history")
        # input() writes its own prompt to stderr, which may be redirected.
        say("Wait or stop? [Enter/s]")
        if input().strip().lower().startswith("s"):
            return
        say("Waiting. Type s and press Enter to stop now.")
        shown, quiet, settled, unreadable = work[0], 0, 0, 0
        while not interrupted():
            if select.select([sys.stdin], [], [], interval)[0]:
                reply = sys.stdin.readline()
                if not reply or reply.strip().lower().startswith("s"):
                    return
                continue
            work = _quit_work(box, data, connection)
            if work is None:
                # One failed query must not stop work the user chose to keep.
                unreadable += 1
                if unreadable >= 10:
                    say("Running work can no longer be checked; stopping it.")
                    return
                continue
            running, settling = work
            unreadable = 0
            quiet = 0 if running or settling else quiet + 1
            settled = settled + 1 if settling and not running else 0
            if quiet >= 2 or settled >= 15:
                return
            if running and running != shown:
                shown = running
                say(f"Still running: {running}.")
    except (EOFError, KeyboardInterrupt):
        print()
    except (OSError, termios.error):
        return


def cancel_background_jobs_on_exit(
    box, data, connection, *, timeout=8.0, status_out=None
):
    """Best-effort capability-checked cancellation of live V2 background jobs on exit.

    Only called by the owning shutdown path after all attached clients have
    detached and right before ``wait_history``. Never raises or blocks shutdown.
    """
    if __package__:
        from . import opencode_compat
    else:
        import opencode_compat

    try:
        if not isinstance(data, dict) or not isinstance(connection, dict):
            return 0
        release = data.get("opencode_version")
        if not isinstance(release, str) or opencode_compat.major(release) != 2:
            return 0
        container = data.get("container")
        if not isinstance(container, str) or not container:
            return 0
        url = connection.get("url")
        password = connection.get("password")
        if (
            not isinstance(url, str)
            or not isinstance(password, str)
            or not password
            or len(password) > 4096
            or "\0" in password
        ):
            return 0
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout)
            or timeout <= 0
        ):
            return 0
        parsed = urlparse(url)
        port = parsed.port
        if (
            parsed.scheme != "http"
            or parsed.hostname != "127.0.0.1"
            or not port
            or not (1 <= port <= 65535)
            or parsed.netloc != f"127.0.0.1:{port}"
            or parsed.path not in ("", "/")
            or parsed.params
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            return 0

        safeguard = getattr(box, "runtime_safeguard", None)
        guarded = safeguard.current() if safeguard else None
        guarded_container = (
            guarded.record.container
            if guarded and getattr(guarded, "record", None) is not None
            else connection.get("_runtime_container")
        )
        pinned = getattr(guarded, "engine_env", None)
        if pinned is None and "id" in data:
            pinned = _borrowed_device_engine(data, guarded_container)
        if data.get("devices") and guarded_container and pinned is None:
            return 0
        verified_standalone = (
            getattr(box, "is_standalone", lambda _d: False)(data)
            and data.get("verify_runtime") is True
        )
        if verified_standalone and not guarded_container:
            scoped_cid = getattr(box, "_STANDALONE_RUNTIME_CONTAINER", None)
            if scoped_cid is not None:
                cid = scoped_cid.get()
                if isinstance(cid, str) and re.fullmatch(r"[0-9a-f]{64}", cid):
                    guarded_container = cid
        target_container = (
            guarded_container
            if isinstance(guarded_container, str) and guarded_container
            else container
        )
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", target_container):
            return 0
        env = dict(pinned) if pinned is not None else box.maintenance_host_env()
        command = [
            "podman",
            *(("--remote=false",) if pinned is not None or verified_standalone else ()),
            "exec",
            "-i",
            "--workdir",
            "/",
            target_container,
            "/usr/bin/env",
            "-i",
            "PATH=/usr/bin:/bin",
            "LANG=C.UTF-8",
            *_SYSTEM_PYTHON_HELPER,
            "-c",
            _EXIT_JOB_CANCEL_WORKER,
        ]
        bounded_timeout = min(float(timeout), 30.0)
        worker_timeout = max(0.05, bounded_timeout - min(1.0, bounded_timeout * 0.15))
        payload = json.dumps(
            {"url": url, "password": password, "timeout": worker_timeout},
            separators=(",", ":"),
        ).encode("utf-8")
        if len(payload) > MAX_CONTROL:
            return 0
        started = time.monotonic()
        try:
            result = subprocess.run(
                command,
                input=payload,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=env,
                timeout=bounded_timeout,
                check=False,
            )
        except Exception:
            duration_ms = int(max(0.0, time.monotonic() - started) * 1000)
            with contextlib.suppress(Exception):
                lifecycle_output.record(
                    "history.cancel",
                    level="debug",
                    stage="history-cancel",
                    outcome="failure",
                    duration_ms=duration_ms,
                )
            return 0
        duration_ms = int(max(0.0, time.monotonic() - started) * 1000)
        if (
            result.returncode != 0
            or not result.stdout
            or len(result.stdout) > MAX_CONTROL
        ):
            lifecycle_output.record(
                "history.cancel",
                level="debug",
                stage="history-cancel",
                outcome="failure",
                duration_ms=duration_ms,
            )
            return 0
        try:
            parsed_reply = json.loads(result.stdout.decode("utf-8", errors="strict"))
        except Exception:
            lifecycle_output.record(
                "history.cancel",
                level="debug",
                stage="history-cancel",
                outcome="failure",
                duration_ms=duration_ms,
            )
            return 0
        if (
            not isinstance(parsed_reply, dict)
            or set(parsed_reply) != {"supported", "cancelled", "interrupted"}
            or type(parsed_reply["supported"]) is not bool
            or type(parsed_reply["cancelled"]) is not int
            or type(parsed_reply["interrupted"]) is not int
            or not 0 <= parsed_reply["cancelled"] <= 128
            or not 0 <= parsed_reply["interrupted"] <= 128
        ):
            lifecycle_output.record(
                "history.cancel",
                level="debug",
                stage="history-cancel",
                outcome="failure",
                duration_ms=duration_ms,
            )
            return 0
        if isinstance(status_out, dict):
            status_out["supported"] = parsed_reply["supported"]
            status_out["cancelled"] = parsed_reply["cancelled"]
            status_out["interrupted"] = parsed_reply["interrupted"]
        lifecycle_output.record(
            "history.cancel",
            level="debug",
            stage="history-cancel",
            outcome="success" if parsed_reply["supported"] else "unavailable",
            duration_ms=duration_ms,
            metrics={
                "jobs_cancelled": parsed_reply["cancelled"],
                "interrupted": parsed_reply["interrupted"],
            },
        )
        if not parsed_reply["supported"]:
            return 0
        return parsed_reply["cancelled"] + parsed_reply["interrupted"]
    except Exception:
        return 0


def confirm_guarded_owner(box, data, connection, expected, deadline):
    """A fresh lease frame carries credentials, not the native release."""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise box.BoxError("Guarded OpenCode owner readiness expired.")
    info = api(box, data, connection, "GET", "/api/info", timeout=min(remaining, 10))
    if time.monotonic() >= deadline:
        raise box.BoxError("Guarded OpenCode owner readiness expired.")
    if not isinstance(info, dict) or info.get("version") != expected:
        raise box.BoxError(
            "Private owner readiness did not match the guarded OpenCode release."
        )


def wait_history(
    box, data, connection, *, timeout=30, interval=0.2, after_exit_cancel=False
):
    """Boundedly wait for this private server's drains and job notices to settle.

    Native active sessions cover foreground drains, not background tools. The
    job inventory also retains finished jobs until their completion notices are
    admitted, which can wake foreground execution again. Two quiet pairs avoid
    accepting a single observation across that handoff. This does not certify
    transcript completeness: user shell fibers and unsettled projected messages
    need a separate check in the export path. Persistent PTYs are not activity.
    Timeout diagnostics contain the phase, the last fully validated status/kind
    counts and aggregate timings of existing queries, never native identifiers,
    commands, responses or errors. Timings include native CLI transport overhead;
    they do not distinguish live jobs from retained native records.
    Audited native subagent profiles may route retained shell/subagent jobs to
    a guarded unregistered reader; older/unknown versions retain shell-only hints.
    """
    default_run = getattr(box, "_DEFAULT_RUN", None)
    if (
        live_worker_eligible(connection)
        and api is _DEFAULT_API
        and (default_run is None or getattr(box, "run", None) is default_run)
    ):
        if __package__:
            from . import live_history_sync
        else:
            import live_history_sync
        live_history_sync.probe_activity_worker(
            box,
            data,
            connection,
            timeout=timeout,
            interval=interval,
            **({"after_exit_cancel": True} if after_exit_cancel else {}),
        )
        return

    if __package__:
        from . import history_activity_wait
    else:
        import history_activity_wait

    waiter = history_activity_wait.ActivityWaiter(
        box,
        data.get("opencode_version"),
        timeout=timeout,
        interval=interval,
        after_exit_cancel=after_exit_cancel,
        monotonic=time.monotonic,
        sleep=time.sleep,
    )

    def request(target):
        is_active = target == "/api/session/active"
        query_name = "foreground-query" if is_active else "background-query"
        budget, started = waiter.begin_query(query_name)
        try:
            result = api(
                box,
                data,
                connection,
                "GET",
                target,
                timeout=min(60, budget),
            )
        except (
            box.BoxError,
            OSError,
            ValueError,
            RecursionError,
            subprocess.SubprocessError,
        ) as error:
            # Never include native errors: they can contain commands, provider
            # values, or private response bodies. Preserve the legacy public
            # deadline category, but a known non-timeout failure invalidates the
            # optional snapshot hint even when the clock also expired. run()
            # retains subprocess.TimeoutExpired as the private BoxError cause.
            timed_out = isinstance(error, subprocess.TimeoutExpired) or isinstance(
                error.__cause__, subprocess.TimeoutExpired
            )
            compat = (
                ("invalid-active-response" if is_active else "invalid-jobs-response")
                if isinstance(error, (ValueError, RecursionError))
                else None
            )
            waiter.fail_query(
                query_name,
                time.monotonic() - started,
                timed_out=timed_out,
                compatibility_reason=compat,
            )
        waiter.record_query_elapsed(query_name, started, "returned")
        value = (
            waiter.validate_active(result)
            if is_active
            else waiter.validate_jobs(result)
        )
        waiter.remaining()
        return value

    while True:
        active = request("/api/session/active")
        if active is None:
            waiter.fail("invalid-active-response")

        jobs = request("/api/experimental/job")
        if jobs is None:
            waiter.fail("invalid-jobs-response")
        # A terminal job can still have an unconsumed completion notice. Native
        # reload can also retain cancelled shell jobs indefinitely. Neither age
        # nor status proves it safe to ignore one: report counts, do not waive it.
        if waiter.record_pair(active, jobs):
            return
        waiter.sleep_poll_delay()


def _require_runtime_release(release):
    # History readers also use this module in an isolated flat layout.
    if __package__:
        from . import opencode_compat
    else:
        import opencode_compat

    opencode_compat.require_runtime_release(release)


class Owner:
    def __init__(
        self,
        box,
        path,
        data,
        *,
        image_preview=False,
        ui_bridge=False,
        named_stop_token=None,
        guest_stop_token=None,
    ):
        if type(image_preview) is not bool:
            raise box.BoxError("Invalid private workspace image-preview setting.")
        self.box, self.path, self.data = box, path, data
        self.image_preview = image_preview
        self.ui_bridge = ui_bridge is True
        self.address = socket_path(box, data)
        self.clients = 0
        self.factory_clients = 0  # of those, the holds of Factory's coordinator
        self.condition = threading.Condition()
        self.ready = False
        self.closing = False
        self.session = None
        self.child = None
        self.listener = None
        self.bound = False
        self._named_stop_token = named_stop_token
        self._named_control = None
        self._guest_stop_token = guest_stop_token
        self._guest_proof = None
        self._retained_studio = None
        self._engine_env = None
        self._reviewed_engine = None
        self._live_worker_token = None

    def __enter__(self):
        box = self.box
        _require_runtime_release(self.data.get("opencode_version"))
        if self._retained_studio is not None:
            self._retained_studio._require_held()
            if self._retained_studio._resident_requested:
                raise box.BoxError(
                    "Studio retains the prepared resident attempt; ordinary startup is unavailable."
                )
        # The caller owns the lifecycle lock. A refused connection is stale;
        # a live controller must never be replaced by a new server.
        named = self._named_stop_token is not None
        guest = self._guest_stop_token is not None
        safeguard = getattr(box, "runtime_safeguard", None)
        guarded = safeguard.current() if safeguard else None
        pinned = getattr(guarded, "engine_env", None)
        # Request threads do not inherit Admission. Keep only the verified
        # Podman environment and optional reviewed binding, never in a reply.
        self._engine_env = pinned.copy() if pinned is not None else None
        self._reviewed_engine = getattr(guarded, "owning_engine", None)
        if named and guarded:
            # These startup envelopes were verified separately. Do not waive
            # either exact readiness check to let one masquerade as the other.
            raise box.BoxError(
                "Named HTTPS cannot use the guarded workspace owner contract yet."
            )
        if guest and (named or guarded or self._guest_proof is not None):
            raise box.BoxError("This workspace owner cannot supply Studio guest proof.")
        live = live_connection()
        if guest and (
            self.address.exists()
            or self.address.is_symlink()
            or (live is not None and live.get("workspace") == self.data["id"])
        ):
            raise box.BoxError(
                "Studio guest proof cannot replace a workspace controller."
            )
        if (named and (self.address.exists() or self.address.is_symlink())) or (
            live is not None
            and live.get("workspace") == self.data["id"]
            and (named or live.get("web_mode") == _NAMED_ONLY)
        ):
            raise box.BoxError(
                "Named workspace mode cannot replace an existing controller."
            )
        if self.address.exists():
            info = self.address.lstat()
            if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid():
                raise box.BoxError(
                    "Unexpected file at the private workspace controller path; inspect it before launching."
                )
            with socket.socket(socket.AF_UNIX) as probe:
                probe.settimeout(1)
                try:
                    probe.connect(str(self.address))
                except (ConnectionRefusedError, FileNotFoundError):
                    self.address.unlink(missing_ok=True)
                else:
                    raise box.BoxError(
                        "A private workspace service already owns this workspace."
                    )
        script = (box.PACKAGE / "opencode_v2_io.py").read_text()
        execution_data = self.data
        worker = [*_SYSTEM_PYTHON_HELPER, "-c", script, "lease", box.CONTAINER_OPENCODE]
        if not (named or guest):
            if __package__:
                from . import native_tabs
            else:
                import native_tabs
            port = native_tabs.owner_port(
                self.data.get("opencode_version"), self.data["id"]
            )
            if port:
                worker.append(str(port))
        if named:
            if __package__:
                from . import web_named_protocol
            else:
                import web_named_protocol
            try:
                if self.bound or self._named_control is not None:
                    raise web_named_protocol.OwnerLeaseError()
                self._named_control = web_named_protocol.NamedControl(
                    self, self._named_stop_token
                )
                execution_data = self._named_control.pinned_data()
                worker = self._named_control.worker_arguments(
                    script, box.CONTAINER_OPENCODE
                )
            except (
                box.BoxError,
                OSError,
                ValueError,
                KeyError,
                TypeError,
                AttributeError,
                RecursionError,
            ):
                raise box.BoxError(
                    "Named workspace owner could not be verified."
                ) from None
        if guest:
            if __package__:
                from . import web_studio_guest_owner, workspace_control
            else:
                import web_studio_guest_owner
                import workspace_control
            try:
                self._guest_proof = web_studio_guest_owner.GuestOwnerProof(
                    self, self._guest_stop_token
                )
                command = self._guest_proof.worker_command(script)
            except (
                box.BoxError,
                OSError,
                ValueError,
                KeyError,
                TypeError,
                AttributeError,
                subprocess.SubprocessError,
                RecursionError,
            ):
                raise box.BoxError(
                    "Studio guest original workspace owner could not be verified."
                ) from None
        else:
            command = box.exec_command(execution_data, worker)
        self.errors = box.captured_output(private=True)
        self.error_file = self.errors.__enter__()
        try:
            with (
                workspace_control.admission(self.path)
                if guest
                else guarded.spawn(box)
                if guarded
                else contextlib.nullcontext()
            ):
                if guest:
                    self._guest_proof.before_spawn()
                self.child = subprocess.Popen(
                    command,
                    env=command.environment,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=self.error_file,
                    start_new_session=True,
                    **getattr(command, "engine_spawn_options", {}),
                )
            assert self.child.stdout is not None
            output = bytearray()
            deadline = time.monotonic() + 180
            while b"\n" not in output:
                if self.child.poll() is not None or time.monotonic() > deadline:
                    raise box.BoxError(
                        "Private workspace service failed to start; private output was not logged."
                    )
                if select.select([self.child.stdout], [], [], 0.1)[0]:
                    chunk = os.read(self.child.stdout.fileno(), 4096)
                    if guest and not chunk:
                        raise box.BoxError(
                            "Studio guest original workspace owner could not be verified."
                        )
                    output.extend(chunk)
                if len(output) > (4096 if guest else MAX_CONTROL):
                    raise box.BoxError(
                        "Invalid private workspace service readiness response."
                    )
            if named:
                try:
                    if not output.endswith(b"\n") or output.count(b"\n") != 1:
                        raise web_named_protocol.OwnerLeaseError()
                    self.connection = validate_endpoint(
                        json.loads(output, object_pairs_hook=web_named_protocol._unique)
                    )
                    self._named_control.seal(self.connection)
                except (
                    OSError,
                    ValueError,
                    KeyError,
                    TypeError,
                    AttributeError,
                    RecursionError,
                ):
                    raise box.BoxError(
                        "Named workspace owner could not be verified."
                    ) from None
                self.connection["web_mode"] = _NAMED_ONLY
            elif guest:
                try:
                    if time.monotonic() >= deadline:
                        raise web_studio_guest_owner.GuestOwnerError()
                    self.connection = self._guest_proof.seal(bytes(output))
                    if time.monotonic() >= deadline:
                        raise web_studio_guest_owner.GuestOwnerError()
                except (
                    box.BoxError,
                    OSError,
                    ValueError,
                    KeyError,
                    TypeError,
                    AttributeError,
                    subprocess.SubprocessError,
                    RecursionError,
                ):
                    raise box.BoxError(
                        "Studio guest original workspace owner could not be verified."
                    ) from None
            else:
                self.connection = validate_endpoint(
                    json.loads(output.split(b"\n", 1)[0])
                )
            if guarded:
                confirm_guarded_owner(
                    box, self.data, self.connection, guarded.record.version, deadline
                )
            self.connection["workspace"] = self.data["id"]
            self.connection["image_preview"] = self.image_preview
            if guest:
                # The managed Gateway is the only external guest admission.
                # An ordinary info/attach reply (or an ambient CONNECTION)
                # could retain this password past any counted client lifetime.
                return self
            self.connection["live_history_sync"] = False
            if guarded:
                self.connection["_runtime_container"] = guarded.record.container
                self.connection["_runtime_digest"] = guarded.record.digest
                self.connection["_runtime_layout"] = getattr(
                    guarded.record, "layout", "npm-global"
                )
            elif (
                getattr(box, "is_standalone", lambda _d: False)(self.data)
                and self.data.get("verify_runtime") is True
            ):
                standalone_digest = _standalone_verified_digest(box, self.data)
                if not standalone_digest:
                    raise box.BoxError(
                        "Standalone workspace with --verify-runtime has no verified SHA-256 digest; refusing to launch."
                    )
                self.connection["_runtime_digest"] = standalone_digest
                self.connection["_runtime_layout"] = "npm-global"
                scoped_cid = getattr(box, "_STANDALONE_RUNTIME_CONTAINER", None)
                candidate_cid = scoped_cid.get() if scoped_cid is not None else None
                if isinstance(candidate_cid, str) and re.fullmatch(
                    r"[0-9a-f]{64}", candidate_cid
                ):
                    self.connection["_runtime_container"] = candidate_cid
            if __package__:
                from . import ui_state
            else:
                import ui_state
            self.connection["ui_state"] = (
                {
                    "available": True,
                    "generation": secrets.token_hex(16),
                    "ownerClient": secrets.token_hex(16),
                }
                if self.ui_bridge
                and ui_state.available(box, self.data, self.connection)
                else {"available": False}
            )
            self.token = CONNECTION.set(self.connection)
            if (
                not named
                and not guest
                and not guarded
                and isinstance(self.child, subprocess.Popen)
            ):
                self._live_worker_token = _LIVE_WORKER_CONNECTION.set(self.connection)
            self.listener = socket.socket(socket.AF_UNIX)
            self.listener.bind(str(self.address))
            self.bound = True
            self.address.chmod(0o600)
            self.listener.listen(16)
            self.listener.settimeout(0.2)
            self.thread = threading.Thread(target=self.serve, daemon=True)
            self.thread.start()
            return self
        except BaseException:
            if self._retained_studio is None:
                self.shutdown()
            # The explicit scope owns even a partially prepared retained owner.
            raise

    def set_live_history_sync(self, enabled):
        if type(enabled) is not bool:
            raise self.box.BoxError(
                "Invalid private workspace live-history-sync setting."
            )
        lock = getattr(self, "condition", None)
        with lock if lock is not None else contextlib.nullcontext():
            if isinstance(getattr(self, "connection", None), dict):
                self.connection["live_history_sync"] = enabled

    def publish(self, session):
        if session is not None and not self.box.valid_session_id(session):
            raise self.box.BoxError("Invalid live workspace session ID.")
        safeguard = getattr(self.box, "runtime_safeguard", None)
        guarded = safeguard.current() if safeguard else None
        if self._guest_proof is not None:
            try:
                self._guest_proof.before_publish()
                if self._retained_studio is not None:
                    self._retained_studio._pin_publication(self)
            except (
                self.box.BoxError,
                OSError,
                ValueError,
                KeyError,
                TypeError,
                AttributeError,
                subprocess.SubprocessError,
                RecursionError,
            ):
                raise self.box.BoxError(
                    "Studio guest original workspace owner could not be verified."
                ) from None
        with (
            guarded.spawn(self.box) if guarded else contextlib.nullcontext(),
            self.condition,
        ):
            self.session, self.ready = session, True
            if guarded:
                guarded.launching = False

    def factory_menu_ready(self):
        with self.condition:
            return (
                self.ready
                and not self.closing
                and self._named_stop_token is None
                and self._guest_stop_token is None
                and self._retained_studio is None
                and self.bound
                and self.listener is not None
                and self.child is not None
                and self.child.poll() is None
                and live_connection() is self.connection
            )

    def default_session(self, *, admission=False):
        session, _ = self._select_default_session(admission=admission)
        return session

    def _select_default_session(self, *, admission):
        """Return the default and whether tab evidence authorizes a replacement."""
        if __package__:
            from . import history_recovery, native_tabs, ui_state
        else:
            import history_recovery
            import native_tabs
            import ui_state

        with self.condition:
            previous = self.session
        release = self.data.get("opencode_version")
        may_reselect = release in native_tabs.AUTO_RESUME_RELEASES
        if not may_reselect and (
            not admission or not native_tabs.supports_web_tabs(release)
        ):
            return previous, False
        try:
            engine_options = (
                {"engine_env": self._engine_env} if self._engine_env is not None else {}
            )
            with (
                history_recovery.budget(4),
                self.box.runtime_safeguard.reviewed_engine_scope(self._reviewed_engine)
                if self._reviewed_engine is not None
                else contextlib.nullcontext(),
            ):
                live = False
                if not may_reselect:
                    report = ui_state.read_snapshot(
                        self.box,
                        self.data,
                        self.connection,
                        timeout=2,
                        owner_tabs=True,
                        **engine_options,
                    )
                    live = report.status == "valid"
                    if not live and not self.box.valid_session_id(previous):
                        return None, False
                if live:
                    snapshot = native_tabs.Snapshot("valid", report.tabs)
                else:
                    snapshot = native_tabs.inspect(
                        self.box,
                        self.data,
                        connection=self.connection,
                        **engine_options,
                    )
                if snapshot.status == "invalid":
                    return None, False
                replacement_verified = live or (
                    admission
                    and release in native_tabs.ATTACH_SAVED_TAB_RELEASES
                    and snapshot.status == "valid"
                )
                may_reselect = may_reselect or replacement_verified
                members = snapshot.tabs
                if not may_reselect:
                    # A missing scope permits only a verified legacy binding.
                    # A saved scope is authoritative even when it is empty.
                    if snapshot.status != "missing" and previous not in members:
                        return None, False
                    members = (previous,)
                elif previous in members:
                    members = (previous, *(tab for tab in members if tab != previous))
                elif snapshot.status == "missing" and self.box.valid_session_id(
                    previous
                ):
                    members = (previous,)
                if not members:
                    return None, replacement_verified
                inventory = tab_inventory(
                    self.box, self.data, self.connection, members, **engine_options
                )
                selected = native_tabs.revalidate(
                    snapshot,
                    inventory,
                    previous,
                    directory=self.box.container_project(self.data),
                )
                return (
                    selected if may_reselect or selected == previous else None
                ), replacement_verified
        except (
            self.box.BoxError,
            native_tabs.TabError,
            history_recovery.RecoveryError,
            OSError,
            ValueError,
            subprocess.SubprocessError,
        ):
            return None, False

    def serve(self):
        assert self.listener is not None
        while not self.closing:
            try:
                stream, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self.handle, args=(stream,), daemon=True).start()

    def handle(self, stream):
        if __package__:
            from . import native_tabs
        else:
            import native_tabs

        assert self.child is not None
        held = factory = False
        with stream:
            if self._guest_stop_token is not None or self._guest_proof is not None:
                # Also refuse stale/already accepted legacy streams, before
                # admitting a hold, native metadata I/O or replying.
                return
            try:
                _, uid, _ = struct.unpack(
                    "3i", stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                )
                if uid != os.getuid():
                    return
                if self._named_control is not None:
                    # Indistinguishable legacy attach/info clients cannot
                    # receive the private credential from a named-only owner.
                    self._named_control.serve(stream)
                    return
                stream.settimeout(5)
                request = read_control(stream)
                with self.condition:
                    if (
                        self.closing
                        or not self.ready
                        or request.get("workspace") != self.data["id"]
                    ):
                        stream.sendall(
                            b'{"error":"Workspace service is not ready; retry after startup."}\n'
                        )
                        return
                    if request.get("action") == "factory-readiness":
                        if self.child.poll() is None:
                            stream.sendall(b'{"ready":true}\n')
                        return
                    if request.get("action") not in ("info", "attach"):
                        return
                    # Even an info refresh owns a temporary lease across its
                    # metadata I/O. Only attach retains it after the reply.
                    self.clients += 1
                    held = True
                    factory = request.get("holder") == "factory"
                    self.factory_clients += factory
                selected, replacement_verified = self._select_default_session(
                    admission=True
                )
                with self.condition:
                    if self.closing or self.child.poll() is not None:
                        stream.sendall(
                            b'{"error":"Workspace service is closing; retry after startup."}\n'
                        )
                        return
                    if (
                        self.data.get("opencode_version")
                        in native_tabs.AUTO_RESUME_RELEASES
                    ):
                        self.session = selected
                    elif not replacement_verified and selected != self.session:
                        # Without qualified tab evidence retain only the binding.
                        selected = None
                    connection = dict(self.connection)
                stream.sendall(
                    (
                        json.dumps(
                            {
                                **connection,
                                "session": selected,
                                "version": self.data["opencode_version"],
                            }
                        )
                        + "\n"
                    ).encode()
                )
                if request["action"] == "attach":
                    stream.settimeout(0.5)
                    while not self.closing and self.child.poll() is None:
                        try:
                            if not stream.recv(1):
                                break
                        except socket.timeout:
                            pass
            except (OSError, ValueError):
                pass
            finally:
                if held:
                    with self.condition:
                        self.clients -= 1
                        self.factory_clients -= factory
                        self.condition.notify_all()

    def _guest_control_withheld(self, proof):
        """Only an original guest with no ordinary endpoint publication."""
        with self.condition:
            return (
                proof is not None
                and self._guest_proof is proof
                and self._guest_stop_token is not None
                and self._guest_stop_token == proof.stop_token
                and self._named_stop_token is None
                and self._named_control is None
                and self.listener is None
                and not self.bound
                and not hasattr(self, "token")
                and self.clients == 0
                and not self.closing
                and live_connection() is None
                and not os.path.lexists(self.address)
            )

    def wait_clients(self):
        if self._retained_studio is not None:
            raise self.box.BoxError(
                "Studio retains this workspace owner; use its explicit foreground release."
            )
        assert self.child is not None
        if self._guest_stop_token is not None or self._guest_proof is not None:
            raise self.box.BoxError("Studio guest requires its original work fence.")
        with self.condition:
            # Factory says itself why it holds; there is no client to close.
            if self.clients > self.factory_clients:
                if lifecycle_output.concise():
                    lifecycle_output.record(
                        "lifecycle.notice",
                        level="info",
                        stage="shutdown",
                        reason="holder-active",
                    )
                    startup_output.line(
                        "oc-box: Waiting for attached clients. Close them to finish shutdown, or use 'oc-box stop'.",
                        flush=True,
                    )
                else:
                    startup_output.line(
                        "oc-box: Attached web/terminal/file-sharing clients are still active; waiting before history sync and container stop. Close those clients or use 'oc-box stop'.",
                        flush=True,
                    )
            while self.clients and self.child.poll() is None:
                self.condition.wait(timeout=0.2)
            self.closing = True

    def shutdown(self, *, _studio_scope=None):
        if self._guest_proof is not None and self._guest_proof._resident_claimed:
            raise self.box.BoxError(
                "Studio guest requires its original resident custody."
            )
        studio = self._retained_studio
        if (
            self._guest_proof is not None
            and not self._guest_proof.studio_release_ready()
        ):
            raise self.box.BoxError(
                "Studio browser cleanup is not verified; retain the original workspace owner."
            )
        if (studio is not None and not studio._may_shutdown(self, _studio_scope)) or (
            studio is None and _studio_scope is not None
        ):
            raise self.box.BoxError(
                "Studio retains this workspace owner; use its explicit foreground release."
            )
        self.closing = True
        guest_retired = True
        if self._guest_proof is not None:
            self._guest_proof.retire()
        if studio is not None:
            studio._retire_controller()
        elif self.listener:
            self.listener.close()
            if hasattr(self, "thread"):
                self.thread.join(timeout=2)
            if self.bound:
                self.address.unlink(missing_ok=True)
        if self.child:
            if self._guest_proof is not None:
                guest_retired = False
                try:
                    self._guest_proof.retire_worker(self.child)
                except (OSError, ValueError, subprocess.SubprocessError):
                    if studio is not None:
                        raise self.box.BoxError(
                            "Studio guest native owner retirement could not be verified."
                        ) from None
                else:
                    guest_retired = True
            else:
                if self.child.stdin:
                    self.child.stdin.close()
                try:
                    self.child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(self.child.pid, signal.SIGKILL)
                    self.child.wait(timeout=5)
            if self.child.stdout:
                self.child.stdout.close()
        if getattr(self, "_live_worker_token", None) is not None:
            _LIVE_WORKER_CONNECTION.reset(self._live_worker_token)
            self._live_worker_token = None
        if hasattr(self, "token"):
            CONNECTION.reset(self.token)
        if hasattr(self, "errors"):
            self.errors.__exit__(None, None, None)
        if not guest_retired:
            raise self.box.BoxError(
                "Studio guest native owner retirement could not be verified."
            )

    def __exit__(self, *_):
        self.shutdown()


@dataclass(frozen=True, slots=True, repr=False)
class AttachedControl:
    """Trusted borrower view of one same-user attach, not owner attestation."""

    connection: dict
    stream: socket.socket
    peer_pid: int


@contextlib.contextmanager
def _attach_control(box, path, data, *, named=None, create_runtime=True, holder=None):
    """Hold the original connected stream, never acquire a second lease.

    Borrowers must not close it, read additional replies, or treat a same-user
    PID and connected descriptor as proof of the native owner's generation.
    """
    _require_runtime_release(data.get("opencode_version"))
    safeguard = getattr(box, "runtime_safeguard", None)
    engine_env = None
    inspected = None
    if named is None:
        if safeguard and data.get("devices"):
            engine_env = safeguard.client_engine(box, path, data)
        inspected = validate_workspace(
            box,
            path,
            data,
            **({"engine_env": engine_env} if engine_env is not None else {}),
        )
    stream = socket.socket(socket.AF_UNIX)
    try:
        stream.settimeout(5)
        stream.connect(
            str(
                socket_path(box, data, **({} if create_runtime else {"create": False}))
                if named is None
                else named.owner.address
            )
        )
        peer_pid, uid, _ = struct.unpack(
            "3i", stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        )
        if uid != os.getuid():
            raise box.BoxError("Private workspace controller belongs to another user.")
        if named is not None:
            connection = named.exchange(stream, peer_pid)
        else:
            connection = _legacy_attachment(box, data, stream, holder)
            if safeguard:
                engine_env = safeguard.bind_client(
                    box,
                    path,
                    data,
                    connection,
                    **({"engine_env": engine_env} if engine_env is not None else {}),
                )
            if (
                not connection.get("_runtime_digest")
                and getattr(box, "is_standalone", lambda _d: False)(data)
                and data.get("verify_runtime") is True
            ):
                standalone_digest = _standalone_verified_digest(box, data)
                if not standalone_digest:
                    raise box.BoxError(
                        "Standalone workspace with --verify-runtime has no verified SHA-256 digest; refusing to attach."
                    )
                connection["_runtime_digest"] = standalone_digest
                connection["_runtime_layout"] = "npm-global"
                if (
                    isinstance(inspected, dict)
                    and isinstance(inspected.get("Id"), str)
                    and re.fullmatch(r"[0-9a-f]{64}", inspected["Id"])
                ):
                    connection["_runtime_container"] = inspected["Id"]
    except (OSError, ValueError) as exc:
        stream.close()
        if named is not None:
            raise
        raise box.BoxError(
            "No ready live OpenCode 2.x workspace service. Start oc-box or 'oc-box web' first; no credentials were refreshed."
        ) from exc
    except BaseException:
        stream.close()
        raise
    try:
        with _device_engine_scope(
            data, connection.get("_runtime_container"), engine_env
        ):
            yield AttachedControl(connection, stream, peer_pid)
    finally:
        stream.close()


def _legacy_attachment(box, data, stream, holder=None):
    request = {"action": "attach", "workspace": data["id"]}
    if holder:  # an owner that does not know the key ignores it
        request["holder"] = holder
    stream.sendall((json.dumps(request) + "\n").encode())
    connection = read_control(stream)
    if connection.get("error"):
        raise box.BoxError(connection["error"])
    validate_endpoint(connection)
    if (
        connection.get("workspace") != data["id"]
        or connection.get("version") != data.get("opencode_version")
        or "session" not in connection
        or (
            connection["session"] is not None
            and not box.valid_session_id(connection["session"])
        )
    ):
        raise box.BoxError(
            "Live service does not match this workspace/version/session."
        )
    return connection


_ATTACH_STREAM = contextvars.ContextVar("oc_box_attach_stream", default=None)
_STUDIO_LAUNCH_CONTEXT = contextvars.ContextVar("oc_box_studio_launch", default=None)


def current_attach_stream():
    return _ATTACH_STREAM.get()


@contextlib.contextmanager
def studio_launch_context(*, path, owning=False, owner=None, control_socket=None):
    token = _STUDIO_LAUNCH_CONTEXT.set(
        {
            "path": path,
            "owning": owning,
            "owner": owner,
            "control_socket": control_socket,
        }
    )
    try:
        yield
    finally:
        _STUDIO_LAUNCH_CONTEXT.reset(token)


@contextlib.contextmanager
def attach(box, path, data):
    with _attach_control(box, path, data) as attached:
        token = _ATTACH_STREAM.set(attached.stream)
        try:
            yield attached.connection
        finally:
            _ATTACH_STREAM.reset(token)


def relay_command(box, data, port, *, engine_env=None, container=None):
    safeguard = getattr(box, "runtime_safeguard", None)
    verified_standalone = (
        getattr(box, "is_standalone", lambda _d: False)(data)
        and data.get("verify_runtime") is True
    )
    target_container = container
    if verified_standalone and not target_container:
        scoped_cid = getattr(box, "_STANDALONE_RUNTIME_CONTAINER", None)
        if scoped_cid is not None:
            cid = scoped_cid.get()
            if isinstance(cid, str) and re.fullmatch(r"[0-9a-f]{64}", cid):
                target_container = cid
    return box.ContainerCommand(
        [
            "podman",
            *(
                ("--remote=false",)
                if engine_env is not None or verified_standalone
                else ()
            ),
            "exec",
            "-i",
            "--workdir",
            "/",
            target_container or data["container"],
            "/usr/bin/env",
            "-i",
            "PATH=/usr/bin:/bin",
            *_system_python_helper(safeguard),
            "-c",
            PROXY,
            str(port),
        ],
        engine_env.copy() if engine_env is not None else box.maintenance_host_env(),
    )


class NativeResponseHeaders:
    """Bounded initial HTTP headers, then opaque streaming bytes.

    Gateway classifies only the first request on a socket. Final non-upgrade
    replies therefore forbid browser connection reuse, including after pairing.
    This is not body framing, pipelining support or a per-request dispatcher.
    """

    LIMIT = 65536

    def __init__(self, pairing_route=None, *, rune_redirect=None):
        self.pending = bytearray()
        self.header_bytes = 0
        self.complete = False
        self.pairing_route = pairing_route
        self.rune_redirect = rune_redirect

    def feed(self, data):
        if self.complete:
            return data
        # Production feeds at most one 64-KiB pipe read. Body bytes sharing the
        # final header read are immediately emitted, never accumulated further.
        self.pending.extend(data)
        output = bytearray()
        while not self.complete:
            boundary = self.pending.find(b"\r\n\r\n")
            if boundary < 0:
                if self.header_bytes + len(self.pending) > self.LIMIT:
                    raise ValueError("Native HTTP response headers exceed the limit.")
                break
            boundary += 4
            self.header_bytes += boundary
            if self.header_bytes > self.LIMIT:
                raise ValueError("Native HTTP response headers exceed the limit.")
            head = bytes(self.pending[:boundary])
            del self.pending[:boundary]
            fields = head[:-4].split(b"\r\n")
            status = re.fullmatch(
                rb"HTTP/1\.[01] ([1-9][0-9]{2})(?: [^\r\n]*)?", fields[0]
            )
            if status is None:
                raise ValueError("Invalid native HTTP response status.")
            status = int(status[1])
            if 100 <= status < 200:
                output.extend(head)
                self.complete = status == 101
            else:
                rewritten = [fields[0]]
                paired = False
                for field in fields[1:]:
                    name, separator, value = field.partition(b":")
                    if not separator:
                        raise ValueError("Invalid native HTTP response header.")
                    name = name.lower()
                    if name in (b"connection", b"keep-alive"):
                        continue
                    if not paired and name == b"location":
                        location = value.strip()
                        if self.pairing_route is not None and location == b"/":
                            field = b"Location: " + self.pairing_route().encode()
                            paired = True
                        elif (
                            status == 302
                            and self.rune_redirect is not None
                            and location == self.rune_redirect[0]
                        ):
                            field = b"Location: " + self.rune_redirect[1]
                            paired = True
                    rewritten.append(field)
                rewritten.append(b"Connection: close")
                output.extend(b"\r\n".join(rewritten) + b"\r\n\r\n")
                self.complete = True
            if self.complete:
                output.extend(self.pending)
                self.pending.clear()
        return bytes(output)


class _GatewayListenerError(ValueError):
    def __init__(self):
        super().__init__(
            "The original loopback gateway listener could not be verified."
        )


def _gateway_listener_snapshot(listener, *, accepting):
    """Read kernel facts about this exact TCP socket, not a reported URL."""
    if type(listener) is not socket.socket:
        raise _GatewayListenerError()
    identity = _gateway_socket_identity(listener)
    if (
        listener.get_inheritable()
        or listener.getsockopt(socket.SOL_SOCKET, socket.SO_DOMAIN) != socket.AF_INET
        or listener.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_STREAM
        or listener.getsockopt(socket.SOL_SOCKET, socket.SO_PROTOCOL)
        != socket.IPPROTO_TCP
        or listener.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR)
        or listener.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT)
        or listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)
        != int(accepting)
    ):
        raise _GatewayListenerError()
    host, port = listener.getsockname()
    if host != "127.0.0.1" or not 1 <= port <= 65535:
        raise _GatewayListenerError()
    try:
        listener.getpeername()
    except OSError as error:
        if error.errno != errno.ENOTCONN:
            raise
    else:
        raise _GatewayListenerError()
    if _gateway_socket_identity(listener) != identity:
        raise _GatewayListenerError()
    return identity, (host, port)


def _gateway_socket_identity(listener):
    fd = listener.fileno()
    info = os.fstat(fd)
    if not stat.S_ISSOCK(info.st_mode):
        raise _GatewayListenerError()
    return fd, info.st_dev, info.st_ino


def _close_exact_gateway_socket(listener, identity):
    """Close only the pinned local descriptor; this is not worker drain."""
    if listener.fileno() < 0:
        return False
    try:
        original = _gateway_socket_identity(listener) == identity
    except (OSError, ValueError):
        original = False
    if original:
        listener.close()
        return listener.fileno() < 0
    # Do not let a Python finalizer close a descriptor now owned by a
    # different socket (or another object entirely).
    listener.detach()
    return False


class _GatewayListenerProof:
    """Listener evidence only; never an owner lease or worker drain verdict."""

    def __init__(self, gateway, *, probe_only, managed=False):
        if gateway.closed.is_set() or gateway._listener_proof is not None:
            raise _GatewayListenerError()
        self._gateway = gateway
        self._listener = gateway.listener
        self._identity, self._address = _gateway_listener_snapshot(
            self._listener, accepting=False
        )
        self._lock = threading.Lock()
        self._probe_only = probe_only
        self._managed = managed
        self._managed_binding = None
        self._listening = False
        self._retired = False

    def _matches(self, gateway, *, accepting):
        if gateway.closed.is_set() or gateway.listener is not self._listener:
            return False
        try:
            return (
                _gateway_listener_snapshot(self._listener, accepting=accepting)
                == (self._identity, self._address)
                and not gateway.closed.is_set()
                and gateway.listener is self._listener
            )
        except (AttributeError, OSError, ValueError):
            return False

    def _mark_listening(self, gateway):
        # Called by the foreground startup path, after its own listen() and
        # before starting the accept thread. An early external listen fails the
        # separate unserved check before the transition is attempted.
        with self._lock:
            if (
                gateway is not self._gateway
                or self._probe_only
                or self._retired
                or self._listening
                or not self._matches(gateway, accepting=True)
            ):
                raise _GatewayListenerError()
            self._listening = True

    def origin(self, gateway, *, listening):
        """Return the pinned origin for this phase, or None; never rebind."""
        if (
            gateway is not self._gateway
            or gateway._listener_proof is not self
            or type(listening) is not bool
        ):
            return None
        with self._lock:
            if self._retired:
                return None
            if not self._matches(gateway, accepting=self._listening):
                self._retired = True
                return None
            if listening != self._listening:
                return None
            host, port = self._address
            return f"http://{host}:{port}"

    def is_unserved_probe(self, gateway):
        return (
            gateway is self._gateway
            and self._probe_only
            and self.origin(gateway, listening=False) is not None
        )

    def _close_original(self):
        with self._lock:
            self._retired = True
            return _close_exact_gateway_socket(self._listener, self._identity)


class Gateway:
    # Trusted first-party extension hook; never populated by browser input.
    shell_addon_scripts = ()

    def __init__(
        self,
        box,
        data,
        connection,
        port=0,
        *,
        attachments=False,
        shell_addon_scripts=None,
        selection_snapshot_reader=None,
    ):
        self.box, self.data, self.connection, self.port = box, data, connection, port
        self.attachments = attachments
        if shell_addon_scripts is not None:
            self.shell_addon_scripts = shell_addon_scripts
        self.selection_snapshot_reader = selection_snapshot_reader
        self.closed = threading.Event()
        self.children = set()
        self.lock = threading.Lock()
        self.capacity = threading.BoundedSemaphore(32)
        self.listener = None
        self._listener_proof = None
        self._device_relay = {}
        container = (
            connection.get("_runtime_container")
            if isinstance(connection, dict)
            else None
        )
        safeguard = getattr(box, "runtime_safeguard", None)
        guarded = safeguard.current() if safeguard and container is not None else None
        environment = getattr(guarded, "engine_env", None)
        if environment is None:
            environment = _borrowed_device_engine(data, container)
        if container is not None and (
            environment is not None or (isinstance(data, dict) and data.get("devices"))
        ):
            if environment is None:
                raise box.BoxError(
                    "Private workspace relay lost its local engine binding."
                )
            self._device_relay = {
                "engine_env": environment.copy(),
                "container": container,
            }

    def _reserve_listener(self, *, probe_only=False, managed=False):
        """Bind the actual gateway socket, not the disposable port preflight."""
        if self.listener is not None or self.closed.is_set():
            raise _GatewayListenerError()
        listener = socket.socket()
        try:
            self.listener = listener
            listener.bind(("127.0.0.1", self.port))
            try:
                self._listener_proof = _GatewayListenerProof(
                    self, probe_only=probe_only, managed=managed
                )
            except (AttributeError, OSError, ValueError):
                raise _GatewayListenerError() from None
        except BaseException:
            listener.close()
            raise
        return self._listener_proof

    @contextlib.contextmanager
    def _listener_preflight(self):
        """Borrow the real reservation for a private, unserved-only check."""
        proof = self._reserve_listener(probe_only=True)
        try:
            yield proof
        finally:
            self.closed.set()
            proof._close_original()

    def _start_listener(self, proof):
        """Activate that same reservation; retain the legacy accept behavior."""
        if (
            type(proof) is not _GatewayListenerProof
            or proof is not self._listener_proof
            or proof._probe_only
            or proof._managed
        ):
            raise _GatewayListenerError()
        listener = proof._listener
        try:
            if proof.origin(self, listening=False) is None:
                raise _GatewayListenerError()
            listener.listen(32)
            listener.settimeout(0.2)
            proof._mark_listening(self)
            self.url = proof.origin(self, listening=True)
            if self.url is None:
                raise _GatewayListenerError()
            self.thread = threading.Thread(target=self.serve, daemon=True)
            self.thread.start()
        except BaseException:
            self.closed.set()
            proof._close_original()
            raise

    def __enter__(self):
        self._start_listener(self._reserve_listener())
        return self

    def serve(self):
        while not self.closed.is_set():
            try:
                stream, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if not self.capacity.acquire(blocking=False):
                stream.close()
                continue
            threading.Thread(target=self.forward, args=(stream,), daemon=True).start()

    def forward(self, stream):
        child = None
        with (
            _device_engine_scope(
                self.data,
                self._device_relay.get("container"),
                self._device_relay.get("engine_env"),
            ),
            stream,
        ):
            try:
                port = urlparse(self.connection["url"]).port
                command = relay_command(self.box, self.data, port, **self._device_relay)
                child = subprocess.Popen(
                    command,
                    env=command.environment,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
                assert child.stdin is not None and child.stdout is not None
                with self.lock:
                    self.children.add(child)
                stream.settimeout(15)
                headers = bytearray()
                while b"\r\n\r\n" not in headers and len(headers) < 65536:
                    data = stream.recv(4096)
                    if not data:
                        return
                    headers.extend(data)
                if b"\r\n\r\n" not in headers:
                    return
                pairing = headers.startswith(b"GET /auth/connect/")
                rune_redirect = None
                override = self.connection.get("web_session_override")
                if (
                    pairing
                    and override
                    and (
                        request := re.match(
                            rb"GET /auth/connect/([A-Za-z0-9_-]{22}) HTTP/1\.[01]\r\n",
                            headers,
                        )
                    )
                ):
                    if not self.box.valid_session_id(override):
                        return
                    # Rune reads the selection from the query and redeems the
                    # one-use code from the fragment in the stock browser.
                    fragment = b"#pair=" + request[1]
                    rune_redirect = (
                        b"/" + fragment,
                        b"/?session=" + override.encode("ascii") + fragment,
                    )
                response = NativeResponseHeaders(
                    self.session_route if pairing else None,
                    rune_redirect=rune_redirect,
                )
                child.stdin.write(headers)
                child.stdin.flush()
                stream.settimeout(None)
                readers = [stream, child.stdout]
                while not self.closed.is_set():
                    ready, _, _ = select.select(readers, [], [], 0.2)
                    for item in ready:
                        if item is stream:
                            data = stream.recv(65536)
                            if not data:
                                return
                            child.stdin.write(data)
                            child.stdin.flush()
                        else:
                            data = os.read(child.stdout.fileno(), 65536)
                            if not data:
                                return
                            stream.sendall(response.feed(data))
            except (OSError, ValueError):
                pass
            finally:
                if child:
                    if child.poll() is None:
                        child.terminate()
                        try:
                            child.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            child.kill()
                            child.wait(timeout=3)
                    for pipe in (child.stdin, child.stdout):
                        if pipe:
                            # A peer can close during browser navigation while
                            # stdin still holds buffered bytes. A failed flush
                            # on close must not leak a connection slot.
                            with contextlib.suppress(BrokenPipeError):
                                pipe.close()
                    with self.lock:
                        self.children.discard(child)
                self.capacity.release()

    def session_route(self):
        override = self.connection.get("web_session_override")
        if override:
            return self.native_session_route(override)
        return "/"

    def native_session_route(self, ident):
        """A selected native row, never the default chooser/entry route."""
        if not self.box.valid_session_id(ident):
            raise self.box.BoxError("Invalid native web session ID.")
        return native_session_route(self.url, ident)

    def __exit__(self, *_):
        self.closed.set()
        self._listener_proof._close_original()
        self.thread.join(timeout=2)
        with self.lock:
            children = tuple(self.children)
        for child in children:
            if child.poll() is None:
                child.terminate()
            try:
                child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=3)


def native_session_route(url, ident):
    """Build the native OpenCode /server/:serverKey/session/:id route."""
    encoded = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    return "/server/" + encoded + "/session/" + ident


def explicit_session(box, data, connection, ident, *, timeout=None):
    """Explicit selection only; existing identity in this private DB, not history guessing."""
    if not box.valid_session_id(ident):
        raise box.BoxError("Invalid explicit web session ID.")
    if __package__:
        from . import opencode_v2_io
    else:
        import opencode_v2_io
    found = box.workspace_service.web_session_catalog(
        box,
        data,
        connection,
        [ident],
        **({"timeout": timeout} if timeout is not None else {}),
    )
    if len(found) != 1 or opencode_v2_io.web_session_info(found[0])["id"] != ident:
        raise box.BoxError(
            "Explicit web session is unavailable in this private service."
        )
    return found[0]


@contextlib.contextmanager
def open_web_session(box, data, connection, args):
    live = live_connection()
    if connection.get("web_mode") == _NAMED_ONLY or (
        live is not None
        and live.get("workspace") == data["id"]
        and live.get("web_mode") == _NAMED_ONLY
    ):
        raise box.BoxError(
            "The one-use link is unavailable on a named-only workspace owner."
        )
    if connection.get("_runtime_container"):
        data = {**data, "container": connection["_runtime_container"]}
    if __package__:
        from . import ui_state
    else:
        import ui_state
    options = {"selection_snapshot_reader": ui_state.read_snapshot}
    override = getattr(args, "web_session", None)
    if override is not None:
        explicit_session(box, data, connection, override)
        connection = {**connection, "web_session_override": override}
    with Gateway(box, data, connection, args.port, **options) as gateway:
        pair = api(box, data, connection, "POST", "/api/pair")
        if not isinstance(pair.get("code"), str) or not re.fullmatch(
            r"[A-Za-z0-9_-]+", pair["code"]
        ):
            raise box.BoxError("Invalid native OpenCode browser pairing response.")
        link = gateway.url + "/auth/connect/" + pair["code"]
        print(
            "oc-box: OpenCode web workspace Studio\n"
            + link
            + "\nThis one-use link grants access to this workspace service. Keep this command open; Ctrl-C closes web access.",
            flush=True,
        )
        if not args.no_open:
            # Browser activation is explicit, but must not inherit decrypted
            # vault values or provider tokens from the launching host shell.
            clean = box.maintenance_host_env()
            for key in (
                "DISPLAY",
                "WAYLAND_DISPLAY",
                "XAUTHORITY",
                "XDG_SESSION_TYPE",
                "XDG_CURRENT_DESKTOP",
            ):
                if key in os.environ:
                    clean[key] = os.environ[key]
            subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-B",
                    "-c",
                    "import sys,webbrowser; webbrowser.open(sys.stdin.read())",
                ],
                input=link,
                text=True,
                cwd="/",
                env=clean,
                check=False,
                timeout=15,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        yield gateway


def web_session(box, data, connection, args):
    launch_ctx = _STUDIO_LAUNCH_CONTEXT.get()
    if launch_ctx is not None:
        live = live_connection()
        if connection.get("web_mode") == _NAMED_ONLY or (
            live is not None
            and live.get("workspace") == data["id"]
            and live.get("web_mode") == _NAMED_ONLY
        ):
            raise box.BoxError(
                "The one-use link is unavailable on a named-only workspace owner."
            )
        if __package__:
            from . import web_studio_attach
        else:
            import web_studio_attach
        read_only = getattr(args, "web_read_only", False)
        send_only = getattr(args, "web_send_only", False)
        requested = getattr(args, "web_session", None)
        if requested is None and (launch_ctx["owning"] or read_only or send_only):
            requested = connection.get("session")
        try:
            code, pending_backup = web_studio_attach.run_live_studio(
                box,
                launch_ctx["path"],
                data,
                connection,
                owning=launch_ctx["owning"],
                owner=launch_ctx["owner"],
                control_socket=launch_ctx["control_socket"],
                requested_session=requested,
                port=getattr(args, "port", 0),
                no_open=getattr(args, "no_open", False),
                read_only=read_only,
                send_only=send_only,
                ssh_mode=getattr(args, "web_ssh", False),
                port_hints=getattr(args, "_web_ssh_port_hints", None),
                ssh_nonce=getattr(args, "_web_ssh_nonce", None),
                ssl_mode=getattr(args, "web_ssl", False),
                ssl_ca_mode=getattr(args, "web_ssl_ca_mode", "ephemeral-ca"),
            )
        except web_studio_attach.AttachedStudioError as exc:
            raise box.BoxError(str(exc)) from exc
        if launch_ctx["owning"]:
            args._pending_owned_backup = pending_backup
        return code
    if getattr(args, "web_ssl", False):
        raise box.BoxError(
            "'oc-box web --ssl' requires a Studio launch context and cannot fall back to plain HTTP."
        )
    with open_web_session(box, data, connection, args) as gateway:
        try:
            opener = build_opener(ProxyHandler({}))
            authorization = (
                "Basic "
                + base64.b64encode(
                    ("opencode:" + connection["password"]).encode()
                ).decode()
            )
            while True:
                # A stopped container causes the authenticated health check to
                # fail; do not leave a host listener after explicit stop.
                time.sleep(2)
                request = Request(
                    gateway.url + "/api/info", headers={"Authorization": authorization}
                )
                with opener.open(request, timeout=10) as response:
                    response.read()
        except KeyboardInterrupt:
            return 0


def preflight_port(port):
    """Fail before an owning web launch prompts/unlocks or changes resources."""
    if type(port) is not int or not 0 <= port <= 65535:
        raise ValueError("Port must be an integer between 0 and 65535.")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", port & 0xFFFF))


def web_parser():
    result = argparse.ArgumentParser(
        prog="oc-box web",
        description=(
            "Open oc-box Studio for this workspace: attach directly to a running "
            "OpenCode 2.x workspace session or start a foreground V2 owner."
        ),
        epilog=(
            "Run on the host with OpenCode 2.x. Keep the command open while using "
            "Studio. When a workspace is already running (for example from 'oc-box'), "
            "'oc-box web' attaches directly via a counted client lease without unlocking "
            "the vault or stopping the running owner."
        ),
    )
    mode = result.add_mutually_exclusive_group()
    mode.add_argument(
        "--read-only",
        action="store_true",
        help="open Studio in read-only mode without Send or browser mutations",
    )
    mode.add_argument(
        "--send-only",
        action="store_true",
        help="open Studio with text Send only; composer changes and manager writes stay unavailable",
    )
    group = result.add_mutually_exclusive_group()
    group.add_argument(
        "--project",
        type=Path,
        help="host project directory (default: current directory)",
    )
    group.add_argument("--workspace", metavar="ID", help="existing workspace ID")
    result.add_argument(
        "--session",
        metavar="ID",
        help="explicit existing root session ID in the workspace; overrides automatic selection",
    )

    if __package__:
        from .log_config import add_launch_arguments
    else:
        from log_config import add_launch_arguments

    result.add_argument(
        "--port",
        type=int,
        metavar="N",
        default=0,
        help="host loopback Studio manager port, 1..65535; 0 (default) selects a free port",
    )
    result.add_argument(
        "--no-open",
        action="store_true",
        help="print the one-use Studio link without opening a browser; keep Studio running",
    )
    result.add_argument(
        "--ssl",
        action="store_true",
        help=(
            "serve Studio over HTTPS/WSS using a fresh per-run certificate (defaults locally to a "
            "burn-after-signing ephemeral .localhost session CA auto-trusted in Brave/Chromium/Firefox "
            "and auto-removed on exit with zero password prompts; warns and falls back to same-tab "
            "self-signed HTTPS if certutil/NSS DBs are missing; compatible with --ssh and --ssh-host)"
        ),
    )
    ssl_mode_group = result.add_mutually_exclusive_group()
    ssl_mode_group.add_argument(
        "--ssl-persistent-ca",
        action="store_true",
        help=(
            "with --ssl (local only): sign using the persistent passphrase-encrypted local Studio CA "
            "installed via --ssl-install-ca instead of the default ephemeral session CA"
        ),
    )
    ssl_mode_group.add_argument(
        "--ssl-self-signed",
        action="store_true",
        help=(
            "with --ssl: skip browser NSS trust completely and serve a transient self-signed "
            "certificate with an automatic same-tab sibling bounce"
        ),
    )
    ssl_ca_group = result.add_mutually_exclusive_group()
    ssl_ca_group.add_argument(
        "--ssl-install-ca",
        action="store_true",
        help=(
            "host-only one-time setup: create a persistent passphrase-encrypted (PKCS#8 Scrypt+AES-256), "
            ".localhost-constrained local Studio CA (1-year validity) and (after typed confirmation) "
            "trust it in user browser NSS databases for use with 'oc-box web --ssl --ssl-persistent-ca'"
        ),
    )
    ssl_ca_group.add_argument(
        "--ssl-remove-ca",
        action="store_true",
        help=(
            "host-only cleanup: remove the persistent local Studio CA (and any orphaned session CAs) "
            "from user browser NSS databases and delete ~/.local/share/oc-box/web-tls/studio-ca"
        ),
    )
    ssh_group = result.add_mutually_exclusive_group()
    ssh_group.add_argument(
        "--ssh",
        action="store_true",
        help="prepare Studio for SSH port forwarding from another machine (implies --no-open and prints the exact two-port ssh -L command)",
    )
    ssh_group.add_argument(
        "--ssh-host",
        metavar="DEST",
        help="connect to a remote host over SSH, forward Studio's two loopback ports automatically, and open Studio locally (no local Podman or OpenCode required)",
    )
    result.add_argument(
        "--remote-oc-box",
        metavar="PATH",
        help="with --ssh-host, override the remote oc-box executable path (default: search remote PATH and standard user install locations)",
    )
    result.add_argument(
        "--no-vault",
        action="store_true",
        help="owning V2 launch only: skip vault use once; refused when attaching",
    )
    live_history_sync_choice = result.add_mutually_exclusive_group()
    live_history_sync_choice.add_argument(
        "--live-history-sync",
        dest="live_history_sync",
        action="store_const",
        const=True,
        default=None,
        help="owning V2 launch only: save and enable paced background history sync during the session (default: on); refused when attaching",
    )
    live_history_sync_choice.add_argument(
        "--no-live-history-sync",
        dest="live_history_sync",
        action="store_const",
        const=False,
        help="owning V2 launch only: save and disable paced background history sync during the session; refused when attaching",
    )
    live_history_sync_sidebar_choice = result.add_mutually_exclusive_group()
    live_history_sync_sidebar_choice.add_argument(
        "--live-history-sync-sidebar",
        dest="live_history_sync_sidebar",
        action="store_const",
        const=True,
        default=None,
        help="owning V2 launch only: save and show live history sync status in the right sidebar when live sync is enabled (default: on); refused when attaching",
    )
    live_history_sync_sidebar_choice.add_argument(
        "--no-live-history-sync-sidebar",
        dest="live_history_sync_sidebar",
        action="store_const",
        const=False,
        help="owning V2 launch only: save and hide live history sync status in the right sidebar (requires live history sync); refused when attaching",
    )
    add_launch_arguments(result)
    return result


def parse_web_args(arguments):
    return web_parser().parse_args(arguments)

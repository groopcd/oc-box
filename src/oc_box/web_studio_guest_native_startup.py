"""Unserved readiness and handoff in the guest native child's direct parent."""

import base64
from dataclasses import dataclass
from enum import Enum
import os
import re
import select
import signal
import stat
import subprocess
from threading import current_thread
from time import monotonic, sleep

if __package__:
    from . import web_native_pair as wire
    from . import web_studio_guest_native_retirement as retirement
    from .opencode_v2_io import GUEST_OWNER_VERSION
    from .web_named_native_profile import (
        is_studio_version,
        named_native_info,
        named_native_json,
        named_native_port,
    )
else:
    import web_native_pair as wire
    import web_studio_guest_native_retirement as retirement
    from opencode_v2_io import GUEST_OWNER_VERSION
    from web_named_native_profile import (
        is_studio_version,
        named_native_info,
        named_native_json,
        named_native_port,
    )


_CLAIM = "_oc_box_guest_native_resident_claim"
_PEEK = os.WEXITED | os.WNOHANG | os.WNOWAIT
_MAX_SECONDS = 30
_FRAME_LIMIT = 4096
_INFO = "/api/info"
_MIGRATION = "/api/experimental/migration/v1"
_PASSWORD = re.compile(r"[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]")
_ARGS = ("serve", "--stdio", "--port", "0")


class Startup(Enum):
    REFUSED = "refused"
    SCOPE_LOST = "scope-lost"
    TIMED_OUT = "timed-out"
    UNCONFIRMED = "unconfirmed"
    READY = "ready"


class StartupError(ValueError):
    def __init__(self):
        super().__init__("The resident guest native startup could not be verified.")


class _ScopeLost(ValueError):
    pass


@dataclass(frozen=True, slots=True, repr=False)
class NativeIdentity:
    url: str
    pid: int
    version: str


def _deadline_valid(deadline):
    now = monotonic()
    return type(deadline) in (int, float) and now < deadline <= now + _MAX_SECONDS


def _private_stderr(fd):
    info = os.fstat(fd)
    if (
        not stat.S_ISREG(info.st_mode)
        or stat.S_IMODE(info.st_mode) != 0o600
        or info.st_uid != os.geteuid()
        or info.st_nlink != 0
        or not os.readlink(f"/proc/self/fd/{fd}").startswith("/memfd:")
    ):
        raise StartupError()
    return retirement._file_id(fd)


class GuestNativeStartup:
    """One bounded observation of an already retained, direct native child.

    The same resident supervisor must retain the exact child and private
    stderr memfd from spawn, *before* constructing this holder. It launches
    the pinned native command with raw binary pipes and a fresh private
    password, outside any Popen/server context. No other code may read,
    close, poll or reap that child or its streams. Neither holder spawns or
    manages partial spawn; neither is a context manager.

    `current(until)` is a trusted bounded witness for the original startup
    scope and caller. It must return the very same scope object. Loss, even
    before admission, does not close or replace any handle.
    """

    def __init__(self, child, *, binary, stderr_fd, password, scope, current):
        if (
            type(child) is not subprocess.Popen
            or type(binary) is not str
            or not os.path.isabs(binary)
            or type(child.args) not in (tuple, list)
            or tuple(child.args) != (binary, *_ARGS)
            or type(child.pid) is not int
            or child.pid <= 0
            or child.returncode is not None
            or child.stderr is not None
            or type(stderr_fd) is not int
            or stderr_fd < 3
            or type(password) is not str
            or _PASSWORD.fullmatch(password) is None
            or type(scope) in (type(None), bool, int, float, str, bytes)
            or not callable(current)
            or signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL
        ):
            raise StartupError()
        claim = object()
        if child.__dict__.setdefault(_CLAIM, claim) is not claim:
            raise StartupError()
        self._process, self._thread = os.getpid(), current_thread()
        self._child, self._pid = child, child.pid
        self._argv = (binary, *_ARGS)
        self._stdin, self._stdout = child.stdin, child.stdout
        self._errors = stderr_fd
        self._scope, self._current = scope, current
        self._result = self._identity = self._retirement = None
        self._handoff_attempted = False
        try:
            self._tx = retirement._pipe(self._stdin, writable=True)
            self._rx = retirement._pipe(self._stdout, writable=False)
            self._error_pin = _private_stderr(stderr_fd)
            if self._tx[1:] == self._rx[1:]:
                raise StartupError()
        except (OSError, ValueError):
            raise StartupError() from None
        self._auth = "Basic " + base64.b64encode(
            ("opencode:" + password).encode("ascii")
        ).decode("ascii")

    @property
    def identity(self):
        """A credential-free startup observation, not current host authority."""
        return self._identity

    def _on_owner_thread(self):
        return os.getpid() == self._process and current_thread() is self._thread

    def _checkpoint(self, deadline):
        retirement._remaining(deadline)
        if self._current(deadline) is not self._scope:
            raise _ScopeLost()
        retirement._remaining(deadline)
        if (
            self._child.pid != self._pid
            or self._child.returncode is not None
            or type(self._child.args) not in (tuple, list)
            or tuple(self._child.args) != self._argv
            or self._child.stdin is not self._stdin
            or self._child.stdout is not self._stdout
            or retirement._pipe(self._stdin, writable=True) != self._tx
            or retirement._pipe(self._stdout, writable=False) != self._rx
            or _private_stderr(self._errors) != self._error_pin
            or signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL
        ):
            raise StartupError()
        # Exclusive direct parent: no other reaper can free this child's PID.
        # Observe exit but leave the wait status for the resident supervisor.
        if os.waitid(os.P_PID, self._pid, _PEEK) is not None:
            raise StartupError()
        try:
            info = os.stat(f"/proc/{self._pid}/fd/2")
        except FileNotFoundError:
            raise StartupError() from None
        if (info.st_dev, info.st_ino) != self._error_pin:
            raise StartupError()
        retirement._remaining(deadline)

    def _read_url(self, output, deadline):
        data = bytearray()
        while len(data) < _FRAME_LIMIT:
            self._checkpoint(deadline)
            if not retirement._poll(output, deadline):
                continue
            self._checkpoint(deadline)
            if os.get_blocking(self._rx[0]):
                raise StartupError()
            try:
                part = os.read(self._rx[0], _FRAME_LIMIT - len(data))
            except BlockingIOError:
                continue
            if not part:
                break
            data.extend(part)
            if b"\n" in data:
                if data.count(b"\n") != 1 or not data.endswith(b"\n"):
                    break
                value = named_native_json(data[:-1])
                if type(value) is not dict or set(value) != {"url"}:
                    break
                port = named_native_port(value["url"])
                if value["url"] != f"http://127.0.0.1:{port}":
                    break
                return value["url"], port
        raise StartupError()

    def _quiet(self, output, deadline):
        self._checkpoint(deadline)
        if output.poll(0):
            raise StartupError()  # Surplus bytes, hangup or uncertain pipe.

    def _observe(self, auth, deadline):
        self._checkpoint(deadline)
        os.set_blocking(self._rx[0], False)
        output = select.poll()
        output.register(self._rx[0], select.POLLIN)
        url, port = self._read_url(output, deadline)
        authority = f"127.0.0.1:{port}"

        def exchange(route, credential):
            self._quiet(output, deadline)
            reply = wire._exchange(port, authority, deadline, route, auth=credential)
            self._quiet(output, deadline)
            return reply

        expected_version = os.environ.get(
            "OC_BOX_STUDIO_NATIVE_VERSION", GUEST_OWNER_VERSION
        )
        if not is_studio_version(expected_version):
            raise StartupError()

        def exact_info():
            observed = named_native_info(
                wire._json_reply(exchange(_INFO, auth)), expected_version, url
            )
            if observed["pid"] != self._pid:
                raise StartupError()

        if exchange(_INFO, None)[0] != 401:
            raise StartupError()  # Supplying auth isn't proof that it was required.
        exact_info()
        while True:
            migration = wire._json_reply(exchange(_MIGRATION, auth))
            status = migration.get("status")
            if status == "completed":
                break
            if status not in ("pending", "running"):
                raise StartupError()
            sleep(min(0.1, retirement._remaining(deadline)))
        exact_info()
        return NativeIdentity(url, self._pid, expected_version)

    def wait_ready(self, *, deadline):
        if not self._on_owner_thread():
            return Startup.REFUSED
        if self._result is not None:
            return self._result
        self._result = Startup.UNCONFIRMED
        auth, self._auth = self._auth, None
        if not _deadline_valid(deadline):
            self._result = Startup.REFUSED
        else:
            try:
                self._identity = self._observe(auth, deadline)
                self._result = Startup.READY
            except _ScopeLost:
                self._result = Startup.SCOPE_LOST
            except TimeoutError:
                self._result = Startup.TIMED_OUT
            except (StartupError, ValueError):
                self._result = Startup.REFUSED
            except (KeyboardInterrupt, Exception):
                pass
        return self._result

    def handoff_retirement(self, *, deadline, scope, current):
        """Transfer process I/O to one monitor, retaining both held objects.

        `scope/current` independently authorize future retirement; calling
        this method never closes native stdin or consumes a wait status.
        It does not hand off to a different process/thread or reopen an owner.
        """
        if (
            not self._on_owner_thread()
            or self._handoff_attempted
            or self._result is not Startup.READY
        ):
            return None
        self._handoff_attempted = True
        try:
            if not _deadline_valid(deadline):
                return None
            output = select.poll()
            output.register(self._rx[0], select.POLLIN)
            self._quiet(output, deadline)
            self._retirement = retirement.GuestNativeRetirement(
                self._child, native_pid=self._identity.pid, scope=scope, current=current
            )
            self._quiet(output, deadline)
            return self._retirement
        except (KeyboardInterrupt, Exception):
            return None

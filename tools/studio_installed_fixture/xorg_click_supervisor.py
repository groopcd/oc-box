"""One approved Xorg observation in the disposable installed Studio guest.

The VM owner provides the independent boot, source and executable pins and
creates a private pair for the exact stock-account actor. Its graphical
review supplies the immutable XID, points, devices and role on both sides.
This module neither authorizes nor sends the gesture. There is no CLI, saved
configuration, listener, discovery of targets, or reuse after refusal.
"""

from contextlib import contextmanager, ExitStack
from dataclasses import dataclass
import fcntl
from hashlib import sha256
from io import BytesIO
import os
from pathlib import Path
import pwd
import re
import signal
import socket
import stat
import subprocess
from threading import current_thread, main_thread
from time import monotonic, monotonic_ns
from zipfile import ZipFile

from . import stock_browser, stock_window, x11_collect as collect
from . import xorg_click_loader as loader, xorg_click_trace as trace
from .x11_delivery import DeliveryUnverified, Target, _require, _uint
from .xorg_click_guest import GuestBoot, _WORKER_PACKAGE, require_disposable_vm


_CATEGORY = "xorg-trace-scope-unverified"
_ROLE_CATEGORY = "xorg-trace-action-role-unverified"
_DEPLOYMENT = "xorg-trace-deployment-unverified"
_ACTOR_PLAN = b"XCG2"
_TERMINAL_ATTACH_ROLE = "terminal-attach"
_TERMINAL_SIZE_ROLE = "terminal-dock-size-controls"
_TERMINAL_DOCK_RESIZE_ROLE = "terminal-dock-resize"
_TERMINAL_POPOUT_ROLE = "terminal-popout"
_TERMINAL_REDOCK_ROLE = "terminal-redock"
_STORAGE_REFRESH_ROLE = "storage-refresh"
_STORAGE_MEASURE_ROLE = "storage-measure"
_SESSIONS_REFRESH_ROLE = "sessions-refresh"
_SESSIONS_FAVORITE_ROLE = "sessions-favorite"
_SESSIONS_TREE_ROLE = "sessions-inspect-tree"
_PANEL_ROLE_TAGS = {
    "open-status": b"1",
    "open-sessions": b"2",
    "open-logs": b"3",
    "open-storage": b"4",
    "open-backups": b"5",
    "open-terminals": b"6",
}
_ROLES = {
    "primary": b"C",
    "primary_original_open_code": b"O",
    "repeat": b"R",
    "open-original": b"V",
    "refresh-chat": b"F",
    "show-panels": b"P",
    "return-chat": b"B",
    "check-original-turn": b"K",
    "workspace-backup": b"W",
    "workspace-restore": b"T",
    "session-backup-select": b"S",
    "session-backup-request": b"Q",
    _TERMINAL_ATTACH_ROLE: b"A",
    _TERMINAL_SIZE_ROLE: b"Z",
    _TERMINAL_DOCK_RESIZE_ROLE: b"D",
    _TERMINAL_POPOUT_ROLE: b"U",
    _TERMINAL_REDOCK_ROLE: b"L",
    _STORAGE_REFRESH_ROLE: b"G",
    _STORAGE_MEASURE_ROLE: b"M",
    _SESSIONS_REFRESH_ROLE: b"E",
    _SESSIONS_FAVORITE_ROLE: b"H",
    _SESSIONS_TREE_ROLE: b"I",
    **_PANEL_ROLE_TAGS,
}
_MEMBERS = (
    "xorg_click_loader",
    "_xorg_click_kernel",
    "xorg_click_guest",
    "xorg_click_trace",
    "x11_collect",
    "x11_delivery",
    "stock_window",
    "stock_browser",
    "send_coordination",
    "conversion_registry_guardian",
    "conversion_registry_fence",
    "conversion_stage_egress",
)
_ENV = {"LC_ALL": "C.UTF-8"}
_SHA = re.compile(r"[a-f0-9]{64}")
_SYSTEM_PYTHON = re.compile(r"/usr/bin/python3\.[0-9]{1,2}")
_HOME = Path("/var/lib/oc-box-studio-fixture")
# Linux fcntl UAPI; some Python builds do not export the seal names.
_F_ADD_SEALS = 1033
_F_GET_SEALS = 1034
_SEALS = 0x0001 | 0x0002 | 0x0004 | 0x0008  # SEAL, SHRINK, GROW, WRITE

# Executed from the pinned Python fd. The only non-stdlib imports come from
# the sealed archive that the original privileged parent built from exact
# reviewed inputs. Never add a browser account path to the root import path.
_BOOTSTRAP = """\
import fcntl, hashlib, os, socket, sys
from time import monotonic_ns

# Linux fcntl UAPI, available before importing the sealed worker archive.
F_GET_SEALS = 1034
SEALS = 0x0001 | 0x0002 | 0x0004 | 0x0008  # SEAL, SHRINK, GROW, WRITE

def require(ok):
    if not ok:
        raise ValueError

def worker():
    wire, python, archive, bpf, parent, deadline = map(int, sys.argv[1:7])
    boot, digest = sys.argv[7:9]
    fds = (wire, python, archive, bpf)
    require(len(sys.argv) == 9 and len(set(fds)) == 4 and all(fd >= 3 for fd in fds)
            and os.getppid() == parent > 1 and os.path.samefile(python, "/proc/self/exe")
            and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
            and os.environ == {"LC_ALL": "C.UTF-8"} and os.getcwd() == "/"
            and monotonic_ns() < deadline)
    for fd in fds:
        require(os.get_inheritable(fd))
        os.set_inheritable(fd, False)
    require(all(fcntl.fcntl(fd, F_GET_SEALS) == SEALS for fd in (archive, bpf)))
    size = os.fstat(archive).st_size
    require(0 < size <= 512 * 1024)
    data = os.pread(archive, size + 1, 0)
    require(len(data) == size and hashlib.sha256(data).hexdigest() == digest)
    sys.path.insert(0, f"/proc/self/fd/{archive}")
    from _studio_xorg_worker import xorg_click_loader
    del sys.path[0]
    os.close(archive)
    os.close(python)
    with socket.socket(fileno=wire) as endpoint:
        xorg_click_loader._worker_exchange(
            endpoint, bpf, deadline, expected_boot=boot.encode("ascii") + b"\\n"
        )

try:
    worker()
except (Exception, KeyboardInterrupt):
    sys.exit(1)
"""


@dataclass(frozen=True, repr=False, slots=True)
class ClickScope:
    """Independently reviewed geometry, resource and role for one action."""

    browser: str
    role: str
    session: str
    display: str
    server_pid: int
    target: Target
    resource_mask: int
    event_point: tuple[int, int]
    xi_opcode: int
    devices: tuple[int, int]

    def __post_init__(self):
        _require(
            type(self.browser) is str
            and self.browser in ("brave", "firefox")
            and type(self.role) is str
            and self.role in _ROLES
            and (self.role != "repeat" or self.browser == "brave")
            and type(self.session) is str
            and re.fullmatch(r"[A-Za-z0-9]{1,32}", self.session)
            and type(self.display) is str
            and re.fullmatch(r":(?:0|[1-9][0-9]{0,2})", self.display)
            and _uint(self.server_pid, 0x7FFFFFFF)
            and self.server_pid > 1
            and type(self.event_point) is tuple
            and len(self.event_point) == 2
            and all(_uint(value, 32767) for value in self.event_point)
            and _uint(self.xi_opcode, 255)
            and self.xi_opcode >= 128
            and type(self.devices) is tuple
            and len(self.devices) == 2,
            _CATEGORY,
        )
        trace._validate_target(self.target, self.resource_mask, *self.devices)
        _require(self.target.pid > 1 and self.target.pid != self.server_pid, _CATEGORY)

    def check(self, config, uid, gid, deadline):
        expiry, nonce, pid = loader._plan_values(config, uid, gid, deadline)
        target = self.target
        expected = trace._CONFIG.pack(
            expiry,
            nonce,
            self.server_pid,
            target.resource_base,
            target.resource_base >> self.resource_mask.bit_length(),
            target.window,
            target.root,
            *(
                value << 16
                for value in (target.root_x, target.root_y, *self.event_point)
            ),
            self.xi_opcode,
            *self.devices,
        )
        _require(config == expected, _CATEGORY)
        return expiry, nonce, pid


def _account(browser):
    account = pwd.getpwnam("studio-" + browser)
    _require(
        account.pw_dir == str(_HOME / account.pw_name)
        and 0 < account.pw_uid < 0xFFFFFFFF
        and 0 < account.pw_gid < 0xFFFFFFFF,
        _CATEGORY,
    )
    return account.pw_uid, account.pw_gid


def _actor_wire(wire, supervisor):
    _require(
        type(wire) is socket.socket
        and wire.family == socket.AF_UNIX
        and wire.type == socket.SOCK_SEQPACKET
        and wire.getsockname() == ""
        and wire.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, loader._CRED.size)
        == loader._CRED.pack(supervisor, 0, 0)
        and wire.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) == 1
        and not wire.get_inheritable(),
        _CATEGORY,
    )
    wire.setblocking(False)


class _ActorProbe:
    def __init__(self, wire, supervisor, original, placement, deadline):
        self._wire, self._supervisor, self._original = wire, supervisor, original
        self._placement, self._deadline = placement, deadline
        self._owner = os.getpid(), current_thread()
        self._used = False

    @contextmanager
    def arm(self, plan, *, action_role):
        _require(
            not self._used and self._owner == (os.getpid(), current_thread()),
            _CATEGORY,
        )
        self._used = True
        result = None

        def take():
            nonlocal result
            _require(
                result is not None
                and loader._ACTOR.get() is self
                and self._owner == (os.getpid(), current_thread())
                and monotonic_ns() < expiry,
                _CATEGORY,
            )
            snapshot, result = result, None
            return snapshot

        wire = self._wire
        expected = (self._supervisor, 0, 0)
        try:
            scope = self._placement.scope
            # Spend even a bad role; the caller cannot try another action on
            # a refused approval. Do this before any plan checks or I/O.
            _require(
                type(action_role) is str and action_role == scope.role, _ROLE_CATEGORY
            )
            _require(
                type(plan) is trace.ProbePlan and plan.server_pid == scope.server_pid,
                _CATEGORY,
            )
            expiry, nonce, pid = scope.check(
                plan.config, os.getuid(), os.getgid(), self._deadline
            )
            _require(
                self._placement.recheck(deadline=expiry / trace._NS) is scope,
                _CATEGORY,
            )
            loader._live_pidfd(self._original, self._supervisor)
            loader._live_pidfd(self._placement.xorg_pidfd, pid)
            loader._live_pidfd(plan.original_pidfd, pid)
            trace._stock_elf(plan.executable_fd)
            loader._send(wire, _ACTOR_PLAN + _ROLES[action_role] + plan.config)
            _require(
                loader._expect(wire, expected, expiry, liveness_fd=self._original)
                == (loader._READY + nonce, None),
                _CATEGORY,
            )
            yield take
            loader._live_pidfd(plan.original_pidfd, pid)
            _require(loader._receive(wire, expected) == (None, None), _CATEGORY)
            loader._send(wire, loader._STOP + nonce)
            wire.shutdown(socket.SHUT_WR)
            raw, _ = loader._expect(wire, expected, expiry, liveness_fd=self._original)
            _require(
                len(raw) == loader._MAX_FRAME
                and raw.startswith(loader._RESULT + nonce)
                and trace._RESULT.unpack_from(raw, len(loader._RESULT))
                == (nonce, 2, 0, 0, 2)
                and loader._expect(wire, expected, expiry) == (b"", None),
                _CATEGORY,
            )
            loader._live_pidfd(self._original, self._supervisor)
            loader._live_pidfd(plan.original_pidfd, pid)
            _require(monotonic_ns() < expiry, _CATEGORY)
            result = raw[len(loader._RESULT) :]
        except (OSError, AttributeError):
            raise DeliveryUnverified(_CATEGORY) from None
        finally:
            wire.close()


@contextmanager
def approved_actor(wire, *, supervisor_pid, supervisor_pidfd, placement, deadline):
    """Consume the privately loaned endpoint around exactly one actor gesture.

    Use only in the pinned installed exercise under the stock login account.
    The caller still verifies the active document, accessible role and exact
    hit immediately around XTEST. Its collector callback must supply the fixed
    action_role selected by that path to loader.arm_probe. The supervisor
    independently limits the plan to the reviewed role and geometry.
    `placement` must still be held by bind_click_scope(); it is rechecked
    before sending the first arm packet.
    """
    from .xorg_click_scope import _BoundClick

    try:
        with wire:
            _require(
                type(placement) is _BoundClick and loader._ACTOR.get() is None,
                _CATEGORY,
            )
            scope = placement._claim_actor()
            uid, gid = _account(scope.browser)
            _require(
                os.getuid() == os.geteuid() == uid
                and os.getgid() == os.getegid() == gid,
                _CATEGORY,
            )
            _actor_wire(wire, supervisor_pid)
            _require(wire.getpeername() == "", _CATEGORY)
            loader._live_deadline(deadline)
            loader._live_pidfd(supervisor_pidfd, supervisor_pid)
            actor = _ActorProbe(
                wire, supervisor_pid, supervisor_pidfd, placement, deadline
            )
            token = loader._ACTOR.set(actor)
            try:
                yield
            finally:
                loader._ACTOR.reset(token)
    except (OSError, AttributeError, KeyError):
        raise DeliveryUnverified(_CATEGORY) from None


def _sealed(files, name, data):
    fd = os.memfd_create(name, os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    files.callback(os.close, fd)
    _require(os.write(fd, data) == len(data), _DEPLOYMENT)
    fcntl.fcntl(fd, _F_ADD_SEALS, _SEALS)
    _require(fcntl.fcntl(fd, _F_GET_SEALS) == _SEALS, _DEPLOYMENT)
    return fd


def _worker_sources(directory, pins):
    _require(
        type(directory) is type(Path("/"))
        and directory.is_absolute()
        and directory.resolve(strict=True) == directory
        and type(pins) is dict
        and pins.keys() == {name + ".py" for name in _MEMBERS},
        _DEPLOYMENT,
    )
    archive = BytesIO()
    with ZipFile(archive, "w") as output:
        output.writestr(f"{_WORKER_PACKAGE}/__init__.py", b"")
        for name in _MEMBERS:
            path = directory / (name + ".py")
            digest = pins[path.name]
            _require(type(digest) is str and _SHA.fullmatch(digest), _DEPLOYMENT)
            fd = os.open(
                path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
            )
            with os.fdopen(fd, "rb") as source:
                before = os.fstat(source.fileno())
                _require(
                    stat.S_ISREG(before.st_mode) and 0 < before.st_size <= 128 * 1024,
                    _DEPLOYMENT,
                )
                data = source.read(before.st_size + 1)
                _require(
                    len(data) == before.st_size
                    and sha256(data).hexdigest() == digest
                    and stock_window._file_stamp(before)
                    == stock_window._file_stamp(os.fstat(source.fileno()))
                    == stock_window._file_stamp(path.lstat()),
                    _DEPLOYMENT,
                )
            output.writestr(f"{_WORKER_PACKAGE}/{path.name}", data)
    data = archive.getvalue()
    _require(0 < len(data) <= 512 * 1024, _DEPLOYMENT)
    return data


def _pid_image(fd, pid, uid, gid, pin):
    loader._live_pidfd(fd, pid)
    path, image, stamp = pin
    proc = Path("/proc") / str(pid)
    info = proc.stat()
    _require(
        (info.st_uid, info.st_gid) == (uid, gid)
        and (proc / "exe").readlink() == path
        and stock_window._file_stamp(path.lstat())
        == stock_window._file_stamp(os.fstat(image))
        == stock_window._file_stamp((proc / "exe").stat())
        == stamp,
        _CATEGORY,
    )
    loader._live_pidfd(fd, pid)


class GuestClickSupervisor:
    """One privileged click lease; owns one direct isolated loader and its reap.

    Construct only from the admitted disposable guest controller's pinned boot
    and source manifest. `object_bytes` must be the already reviewed fixed BPF
    artifact; compiling or accepting an object chosen by the actor is outside
    this boundary. The actor gets neither this object nor the loader socket.
    """

    def __init__(
        self,
        files,
        *,
        boot,
        python,
        python_sha256,
        fixture_dir,
        pins,
        object_bytes,
        deadline,
    ):
        now = monotonic()
        _require(
            current_thread() is main_thread()
            and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL
            and type(deadline) in (int, float)
            and now < deadline <= now + trace._MAX_SECONDS
            and type(python) is type(Path("/"))
            and _SYSTEM_PYTHON.fullmatch(str(python))
            and type(python_sha256) is str
            and _SHA.fullmatch(python_sha256)
            and type(object_bytes) is bytes
            and 0 < len(object_bytes) <= 128 * 1024
            and sha256(object_bytes).hexdigest() == loader.kernel._OBJECT_SHA256,
            _DEPLOYMENT,
        )
        self._owner = os.getpid(), current_thread()
        self._used = False
        self._held = self._process = None
        self._deadline = int(deadline * trace._NS)
        try:
            self._boot = GuestBoot(files, boot, self._deadline)
            require_disposable_vm(self._deadline)
            self._python = stock_browser._pin(
                files, python, python_sha256, 32 * 1024**2, deadline
            )
            bundle = _worker_sources(fixture_dir, pins)
            self._bundle = _sealed(files, "studio-xorg-loader", bundle)
            self._bundle_digest = sha256(bundle).hexdigest()
            self._object = _sealed(files, "studio-xorg-object", object_bytes)
            self._boot_id = boot.rstrip(b"\n").decode("ascii")
            self._boot.current()
            collect._remaining(deadline)
        except (
            OSError,
            AttributeError,
            subprocess.SubprocessError,
            stock_window.WindowUnverified,
            stock_browser.BrowserUnverified,
        ):
            raise DeliveryUnverified(_DEPLOYMENT) from None

    def _spawn(self, endpoint, deadline):
        path, python, stamp = self._python
        _require(
            stock_window._file_stamp(path.lstat())
            == stock_window._file_stamp(os.fstat(python))
            == stamp,
            _DEPLOYMENT,
        )
        self._process = subprocess.Popen(
            [
                str(path),
                "-I",
                "-S",
                "-B",
                "-c",
                _BOOTSTRAP,
                str(endpoint),
                str(python),
                str(self._bundle),
                str(self._object),
                str(os.getpid()),
                str(deadline),
                self._boot_id,
                self._bundle_digest,
            ],
            executable=f"/proc/self/fd/{python}",
            pass_fds=(endpoint, python, self._bundle, self._object),
            env=_ENV,
            cwd="/",
            start_new_session=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            self._held = loader.HeldSendChild(self._process)
        except loader.SendCoordinationRefused:
            raise DeliveryUnverified(
                "xorg-trace-loader-retirement-unverified"
            ) from None
        return self._held

    def serve(
        self,
        wire,
        *,
        scope,
        actor_pid,
        actor_pidfd,
        xorg_pidfd,
        browser_pidfd,
        browser_sha256,
        deadline,
    ):
        """Serve one fixed actor request and close after the loader's exact reap.

        The originals are borrowed from the admitted controller and must remain
        held for the entire action. `wire` is the root-created unnamed pair's
        endpoint; the opposite fd was loaned to the exact installed actor.
        """
        _require(
            not self._used and self._owner == (os.getpid(), current_thread()), _CATEGORY
        )
        self._used = True
        try:
            with wire, ExitStack() as files:
                _require(
                    type(scope) is ClickScope
                    and type(browser_sha256) is str
                    and _SHA.fullmatch(browser_sha256)
                    and _uint(actor_pid, 0x7FFFFFFF)
                    and actor_pid > 1
                    and actor_pid
                    not in (scope.target.pid, scope.server_pid, os.getpid()),
                    _CATEGORY,
                )
                loader._live_deadline(deadline)
                _require(deadline <= self._deadline, _CATEGORY)
                _actor_wire(wire, os.getpid())
                uid, gid = _account(scope.browser)
                _pid_image(actor_pidfd, actor_pid, uid, gid, self._python)
                browser_path = stock_browser._BRAVE_ELF
                if scope.browser == "firefox":
                    launcher, (browser_path, runtime_sha) = (
                        stock_window._DEBIAN_FIREFOX_LAUNCH
                    )
                    _require(browser_sha256 == launcher[1], _CATEGORY)
                    stock_browser._pin(
                        files,
                        *launcher,
                        stock_window._LAUNCH_BYTES,
                        deadline / trace._NS,
                    )
                    browser_sha256 = runtime_sha
                browser = stock_browser._pin(
                    files,
                    browser_path,
                    browser_sha256,
                    512 * 1024**2,
                    deadline / trace._NS,
                )
                task = loader._PinnedTask(
                    files, scope.server_pid, uid, gid, xorg_pidfd, self._boot
                )
                x_socket = collect._X_SOCKETS / ("X" + scope.display[1:])
                info = x_socket.lstat()
                _require(stat.S_ISSOCK(info.st_mode) and info.st_uid == uid, _CATEGORY)
                stamp = stock_window._file_stamp(info)

                def seat(until):
                    return collect._login_session(
                        scope.session,
                        scope.display,
                        until / trace._NS,
                        server_pid=task.pid,
                        seat_uid=uid,
                    )

                original_seat = seat(deadline)
                gdm = collect._pin_gdm_authority(
                    files,
                    task,
                    Path(f"/run/user/{uid}/gdm/Xauthority"),
                    original_seat[1],
                    deadline / trace._NS,
                )

                def current(until):
                    self._boot.current(actor_pid)
                    _pid_image(actor_pidfd, actor_pid, uid, gid, self._python)
                    _pid_image(browser_pidfd, scope.target.pid, uid, gid, browser)
                    _require(
                        seat(until) == original_seat
                        and collect._stamp(x_socket) == stamp,
                        _CATEGORY,
                    )
                    gdm(until / trace._NS)

                expected = (actor_pid, uid, gid)
                raw, _ = loader._expect(
                    wire, expected, deadline, liveness_fd=actor_pidfd
                )
                prefix = _ACTOR_PLAN + _ROLES[scope.role]
                _require(raw.startswith(prefix), _ROLE_CATEGORY)
                config = raw[len(prefix) :]
                expiry, nonce, pid = scope.check(config, uid, gid, deadline)
                current(expiry)
                _require(loader._receive(wire, expected) == (None, None), _CATEGORY)
                plan = trace.ProbePlan(pid, task.exe, config, xorg_pidfd)
                with loader._supervisor_exchange(
                    plan, xorg_pidfd, uid, gid, expiry, self._spawn, boot=self._boot
                ) as take:
                    current(expiry)
                    _require(loader._receive(wire, expected) == (None, None), _CATEGORY)
                    loader._send(wire, loader._READY + nonce)
                    _require(
                        loader._expect(wire, expected, expiry, liveness_fd=actor_pidfd)
                        == (loader._STOP + nonce, None)
                        and loader._expect(
                            wire, expected, expiry, liveness_fd=actor_pidfd
                        )
                        == (b"", None),
                        _CATEGORY,
                    )
                snapshot = take()
                current(expiry)
                _require(monotonic_ns() < expiry, _CATEGORY)
                loader._send(wire, loader._RESULT + snapshot)
        except (
            OSError,
            AttributeError,
            KeyError,
            stock_window.WindowUnverified,
            stock_browser.BrowserUnverified,
        ):
            raise DeliveryUnverified(_CATEGORY) from None
        finally:
            if self._process is not None and self._held is None:
                # The channel has closed; let the original process run its
                # EOF cleanup. This fallback can never verify a receipt.
                try:
                    self._process.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    raise DeliveryUnverified(
                        "xorg-trace-loader-retirement-unverified"
                    ) from None

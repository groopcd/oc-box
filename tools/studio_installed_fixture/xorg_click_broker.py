"""Ordered, private Xorg action loans for the admitted disposable Studio case.

The root coordinator owns one instance and the original runner/exercise and
stock browser/Xorg pidfds. It passes one end of an unnamed socketpair to the
exact exercise, through the verified runner's fd handoff. This module neither
starts that exercise nor accepts evidence files. Each root-scheduled step
uses its own fixed role and reviewed screen point, checks the original
script/case/seat and independently samples the stock account's actual X11
placement. The actor contributes its read-only AX-bound measurement and the
original pidfd loans; it cannot choose the root's schedule, recipient or code.

The control socket carries no trace records. An accepted step gets one
fresh private existing supervisor/actor socket; it is consumed before another
step can start. All deadlines passed to this module are monotonic nanoseconds.
"""

from contextlib import contextmanager, ExitStack
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import re
from secrets import token_bytes
import signal
import socket
import stat
from struct import pack
from threading import current_thread, main_thread
from time import monotonic_ns

from . import stock_browser, stock_window, x11_collect as collect
from . import xorg_click_broker_wire as wire
from . import xorg_click_loader as loader, xorg_click_scope as scope_probe
from . import xorg_click_supervisor as supervisor, xorg_click_trace as trace
from .case_worker_coordination import BatchInputs, CaseBinding, _binding
from .x11_delivery import DeliveryUnverified, Target, _require, _uint
from .xorg_click_guest import _BOOT, _BOOT_ID, _mount


_CATEGORY = wire._CATEGORY
_MAX_ACTIONS = 64
_MAX_CASE_NS = 4 * 60 * 60 * trace._NS
_MAX_STEP_NS = collect._MAX_SECONDS * trace._NS
_NO_ACTOR = "xorg-click-broker-actor-unverified"
_NO_PLACEMENT = "xorg-click-broker-placement-unverified"
private_pair = wire.private_pair


@dataclass(frozen=True, repr=False, slots=True)
class Action:
    """Root-owned fixed role plus the exact independently reviewed point."""

    role: str
    point: tuple[int, int]

    def __post_init__(self):
        _require(
            type(self.role) is str
            and self.role in supervisor._ROLES
            and type(self.point) is tuple
            and len(self.point) == 2
            and all(_uint(value, 32767) for value in self.point),
            _CATEGORY,
        )


@dataclass(frozen=True, repr=False, slots=True)
class StockSeat:
    """Original authenticated desktop/process loans held by the controller."""

    session: str
    display: str
    browser_pid: int
    browser_pidfd: int
    browser_sha256: str
    xorg_pid: int
    xorg_pidfd: int

    def __post_init__(self):
        _require(
            type(self.session) is str
            and re.fullmatch(r"[A-Za-z0-9]{1,32}", self.session)
            and type(self.display) is str
            and re.fullmatch(r":(?:0|[1-9][0-9]{0,2})", self.display)
            and all(
                _uint(pid, 0x7FFFFFFF) and pid > 1
                for pid in (self.browser_pid, self.xorg_pid)
            )
            and self.browser_pid != self.xorg_pid
            and type(self.browser_sha256) is str
            and supervisor._SHA.fullmatch(self.browser_sha256)
            and all(
                type(fd) is int and fd >= 3
                for fd in (self.browser_pidfd, self.xorg_pidfd)
            )
            and self.browser_pidfd != self.xorg_pidfd,
            _NO_PLACEMENT,
        )


@dataclass(frozen=True, repr=False, slots=True)
class ExerciseProcess:
    """Launch facts supplied by the root coordinator, never a peer packet."""

    pid: int
    pidfd: int
    runner_pid: int
    runner_pidfd: int
    argv: tuple[str, ...]
    script: Path


_BROKER_DOMAINS = {
    "primary": b"oc-box/studio/xorg-action-broker/v1\0",
    "repeat": b"oc-box/studio/xorg-repeat-action-broker/v1\0",
    "earlier": b"oc-box/studio/xorg-earlier-action-broker/v1\0",
    "backup": b"oc-box/studio/xorg-backup-action-broker/v1\0",
    "restore": b"oc-box/studio/xorg-restore-action-broker/v1\0",
    "session-backup": b"oc-box/studio/xorg-session-backup-action-broker/v1\0",
}
_NON_SEND_ROLES = {
    "earlier": frozenset({"show-panels"}),
    "backup": frozenset({"show-panels", "open-backups", "workspace-backup"}),
    "restore": frozenset({"show-panels", "open-backups", "workspace-restore"}),
    "session-backup": frozenset(
        {
            "show-panels",
            "open-sessions",
            "session-backup-select",
            "session-backup-request",
        }
    ),
}


def _case_digest(inputs, case, boot, *, owner_role="primary"):
    _require(
        type(inputs) is BatchInputs
        and type(case) is CaseBinding
        and case.name in ("brave", "firefox")
        and type(owner_role) is str
        and owner_role in _BROKER_DOMAINS
        and (owner_role != "repeat" or case.name == "brave")
        and type(boot) is bytes
        and _BOOT.fullmatch(boot),
        _CATEGORY,
    )
    domain = _BROKER_DOMAINS[owner_role]
    return sha256(domain + _binding(inputs, case, boot)).digest()


def _schedule(actions, browser):
    _require(
        type(actions) is tuple
        and 0 < len(actions) <= _MAX_ACTIONS
        and all(type(action) is Action for action in actions)
        and (browser == "brave" or all(action.role != "repeat" for action in actions)),
        _CATEGORY,
    )
    return actions


def _read(path, maximum):
    with path.open("rb") as source:
        data = source.read(maximum + 1)
    _require(0 < len(data) <= maximum, _CATEGORY)
    return data


def _case_live(deadline):
    _require(
        type(deadline) is int and 0 < deadline - monotonic_ns() <= _MAX_CASE_NS,
        _CATEGORY,
    )


def _step_live(deadline, case_deadline):
    _require(
        type(deadline) is int
        and 0 < deadline - monotonic_ns() <= _MAX_STEP_NS
        and deadline <= case_deadline,
        _CATEGORY,
    )


def _script_pin(files, path, digest, uid):
    _require(
        type(path) is type(Path("/"))
        and path.is_absolute()
        and path.name == "exercise.py"
        and path.parent.name == "inputs"
        and path.resolve(strict=True) == path,
        _NO_ACTOR,
    )
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    files.callback(os.close, fd)
    info = os.fstat(fd)
    stamp = stock_window._file_stamp(info)
    mount = _mount(fd)
    _require(
        stat.S_ISREG(info.st_mode)
        and info.st_uid in (0, uid)
        and stat.S_IMODE(info.st_mode) in (0o400, 0o500, 0o444, 0o555)
        and info.st_nlink == 1
        and 0 < info.st_size <= 1024**2,
        _NO_ACTOR,
    )
    data = os.pread(fd, info.st_size + 1, 0)

    def current():
        check = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            _require(
                path.resolve(strict=True) == path
                and stock_window._file_stamp(os.fstat(check))
                == stock_window._file_stamp(os.fstat(fd))
                == stamp
                and _mount(check) == mount,
                _NO_ACTOR,
            )
        finally:
            os.close(check)

    _require(
        len(data) == info.st_size and sha256(data).hexdigest() == digest, _NO_ACTOR
    )
    current()
    return current


def _actor_check(files, actor, case, inputs, boot, python):
    _require(
        type(actor) is ExerciseProcess
        and all(
            _uint(pid, 0x7FFFFFFF) and pid > 1 for pid in (actor.pid, actor.runner_pid)
        )
        and actor.pid not in (actor.runner_pid, os.getpid())
        and all(type(fd) is int and fd >= 3 for fd in (actor.pidfd, actor.runner_pidfd))
        and actor.pidfd != actor.runner_pidfd,
        _NO_ACTOR,
    )
    _require(
        type(actor.argv) is tuple
        and 5 <= len(actor.argv) <= 256
        and all(
            type(arg) is str and "\0" not in arg and len(arg) <= 4096
            for arg in actor.argv
        )
        and actor.argv[1:5] == ("-I", "-S", "-B", str(actor.script))
        and os.path.isabs(actor.argv[0])
        and os.path.samefile(actor.argv[0], python[1]),
        _NO_ACTOR,
    )
    command = b"\0".join(map(os.fsencode, actor.argv)) + b"\0"
    _require(len(command) <= 32 * 1024, _NO_ACTOR)
    script_current = _script_pin(files, actor.script, inputs.exercise_sha256, case.uid)
    actor_pidfd = os.dup(actor.pidfd)
    files.callback(os.close, actor_pidfd)
    runner_pidfd = os.dup(actor.runner_pidfd)
    files.callback(os.close, runner_pidfd)
    wire.live_pidfds(actor.pidfd, actor_pidfd, actor.pid)
    wire.live_pidfds(actor.runner_pidfd, runner_pidfd, actor.runner_pid)
    proc = Path("/proc") / str(actor.pid)
    parent = f"PPid:\t{actor.runner_pid}".encode("ascii")

    def current():
        boot.current(actor.pid)
        loader._live_pidfd(runner_pidfd, actor.runner_pid)
        supervisor._pid_image(actor_pidfd, actor.pid, case.uid, case.gid, python)
        _require(
            _read(proc / "cmdline", 32 * 1024) == command
            and _read(proc / "status", 16 * 1024).splitlines().count(parent) == 1,
            _NO_ACTOR,
        )
        script_current()
        wire.live_pidfds(actor.runner_pidfd, runner_pidfd, actor.runner_pid)
        wire.live_pidfds(actor.pidfd, actor_pidfd, actor.pid)

    current()
    return current


def _browser_pin(files, case, seat, deadline):
    path, digest = stock_browser._BRAVE_ELF, seat.browser_sha256
    if case.name == "firefox":
        launcher, (path, digest) = stock_window._DEBIAN_FIREFOX_LAUNCH
        _require(seat.browser_sha256 == launcher[1], _NO_PLACEMENT)
        stock_browser._pin(
            files, *launcher, stock_window._LAUNCH_BYTES, deadline / trace._NS
        )
    return stock_browser._pin(files, path, digest, 512 * 1024**2, deadline / trace._NS)


def _stock_cookie(files, task, seat, uid, deadline):
    until = deadline / trace._NS
    path = Path(f"/run/user/{uid}/gdm/Xauthority")
    session = collect._login_session(
        seat.session, seat.display, until, server_pid=task.pid, seat_uid=uid
    )
    launcher = collect._pin_gdm_authority(files, task, path, session[1], until)
    flags = os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    fd = os.open(path, os.O_RDONLY | flags)
    files.callback(os.close, fd)
    info = os.fstat(fd)
    stamp = stock_window._file_stamp(info)
    _require(
        path.resolve(strict=True) == path
        and stat.S_ISREG(info.st_mode)
        and info.st_uid == uid
        and not info.st_mode & 0o7077
        and info.st_nlink == 1
        and 0 < info.st_size <= collect._MAX_AUTH,
        _NO_PLACEMENT,
    )

    def current():
        _require(
            collect._login_session(
                seat.session, seat.display, until, server_pid=task.pid, seat_uid=uid
            )
            == session
            and collect._stamp(path) == stock_window._file_stamp(os.fstat(fd)) == stamp,
            _NO_PLACEMENT,
        )
        launcher(until)

    data = os.pread(fd, collect._MAX_AUTH + 1, 0)
    _require(len(data) == info.st_size, _NO_PLACEMENT)
    cookie = collect._gdm_cookie(data, os.fsencode(socket.gethostname()))
    current()
    return cookie, current


def _control_sample(control, case, seat, action, claimed, deadline):
    """Independently derive the route; the claimed AX extent is no authority."""
    until = deadline / trace._NS
    xres, xi, xtest = scope_probe._extensions(control, until)
    collect._xtest_version(control, xtest, until)
    window = collect._pointer_leaf(control, control.root, action.point, until)
    _require(
        collect._focus_matches(control, collect._focus(control, until), window, until)
        and window != control.root,
        _NO_PLACEMENT,
    )
    base = collect._recipient(
        control, xres, window, seat.browser_pid, until, expected_mask=control.mask
    )
    target = Target(seat.browser_pid, base, window, control.root, *action.point)
    viewport = collect._covers_document(control, target, claimed.document_rect, until)
    _require(viewport == claimed.viewport, _NO_PLACEMENT)
    devices = scope_probe._devices(control, xi, until)
    collect._primary_mapping(control, until)
    point = trace._sample_recipient(control, target, xres, until)
    _require(
        point == (action.point[0] - viewport[0], action.point[1] - viewport[1]),
        _NO_PLACEMENT,
    )
    scope_probe._idle_pointer(control, target, xi, devices[0], point, until)
    control.quiet(until)
    return supervisor.ClickScope(
        case.name,
        action.role,
        seat.session,
        seat.display,
        seat.xorg_pid,
        target,
        control.mask,
        point,
        xi,
        devices,
    )


@contextmanager
def _remeasure(case, seat, action, claimed, boot, deadline):
    with ExitStack() as files:
        yield _remeasure_scope(files, case, seat, action, claimed, boot, deadline)


def _remeasure_scope(files, case, seat, action, claimed, boot, deadline):
    """Root opens the exact same local read-only X11 endpoint as the actor."""
    task = loader._PinnedTask(
        files, seat.xorg_pid, case.uid, case.gid, seat.xorg_pidfd, boot
    )
    image = _browser_pin(files, case, seat, deadline)
    boot.current(seat.browser_pid)
    supervisor._pid_image(
        seat.browser_pidfd, seat.browser_pid, case.uid, case.gid, image
    )
    cookie, current = _stock_cookie(files, task, seat, case.uid, deadline)
    path = collect._X_SOCKETS / ("X" + seat.display[1:])
    info = path.lstat()
    stamp = stock_window._file_stamp(info)
    _require(
        path.resolve(strict=True) == path
        and stat.S_ISSOCK(info.st_mode)
        and info.st_uid == case.uid,
        _NO_PLACEMENT,
    )
    raw = files.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
    raw.settimeout(collect._remaining(deadline / trace._NS))
    raw.connect(str(path))
    _require(
        collect._peer(raw) == task.peer and collect._stamp(path) == stamp, _NO_PLACEMENT
    )
    control = collect._Wire(raw, cookie, deadline / trace._NS)
    del cookie
    observed = _control_sample(control, case, seat, action, claimed, deadline)
    _require(observed == claimed.scope and collect._stamp(path) == stamp, _NO_PLACEMENT)
    current()
    supervisor._pid_image(
        seat.browser_pidfd, seat.browser_pid, case.uid, case.gid, image
    )
    return observed


@contextmanager
def _fixed_errors():
    try:
        yield
    except DeliveryUnverified:
        raise
    except (
        OSError,
        ValueError,
        AttributeError,
        KeyError,
        stock_window.WindowUnverified,
        stock_browser.BrowserUnverified,
    ):
        raise DeliveryUnverified(_CATEGORY) from None


def _same_case_account(case):
    uid, gid = supervisor._account(case.name)
    _require((uid, gid) == (case.uid, case.gid), _CATEGORY)
    return uid, gid


class _Endpoint:
    def __init__(self, control):
        self._control = control
        self._owner = os.getpid(), current_thread()
        self._closed = self._busy = False
        self._index = 0

    def __enter__(self):
        self._owned()
        return self

    def __exit__(self, *_):
        self.close()

    def _owned(self):
        _require(
            not self._closed and self._owner == (os.getpid(), current_thread()),
            _CATEGORY,
        )

    def close(self):
        _require(self._owner == (os.getpid(), current_thread()), _CATEGORY)
        if not self._closed:
            self._closed = True
            self._control.close()

    @contextmanager
    def _step(self, deadline):
        self._owned()
        _require(not self._busy, _CATEGORY)
        self._busy = True
        try:
            with _fixed_errors():
                _step_live(deadline, self._deadline)
                yield
        except BaseException:
            self.close()
            raise
        finally:
            self._busy = False


class RootActionBroker(_Endpoint):
    """One root-owned case channel, schedule and exact actor binding.

    Create ``wire.private_pair()`` before launch. Loan only its peer to the
    exercise, then call ``attach`` with the independently pinned exercise
    and runner. Any refused step closes the entire case channel.
    ``pins`` is the reviewed manifest projection for ``supervisor._MEMBERS``.
    """

    def __init__(
        self,
        control,
        *,
        inputs,
        case,
        boot,
        actions,
        python,
        python_sha256,
        fixture_dir,
        pins,
        object_bytes,
        deadline,
        owner_role="primary",
    ):
        super().__init__(control)
        self._files = ExitStack()
        self._actor = None
        self._seat = None
        try:
            with _fixed_errors():
                _require(
                    current_thread() is main_thread()
                    and os.getuid() == os.geteuid() == os.getgid() == os.getegid() == 0
                    and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL,
                    _CATEGORY,
                )
                _case_live(deadline)
                self._digest = _case_digest(inputs, case, boot, owner_role=owner_role)
                self._actions = _schedule(actions, case.name)
                if owner_role == "repeat":
                    roles = tuple(action.role for action in self._actions)
                    _require(
                        roles.count("repeat") == 1
                        and not {"primary", "primary_original_open_code"}.intersection(
                            roles
                        ),
                        _CATEGORY,
                    )
                elif owner_role in _NON_SEND_ROLES:
                    roles = tuple(action.role for action in self._actions)
                    _require(
                        set(roles) <= _NON_SEND_ROLES[owner_role]
                        and not {
                            "primary",
                            "primary_original_open_code",
                            "repeat",
                        }.intersection(roles),
                        _CATEGORY,
                    )
                _same_case_account(case)
                setup_deadline = min(
                    deadline / trace._NS,
                    monotonic_ns() / trace._NS + trace._MAX_SECONDS,
                )
                self._deployment = supervisor.GuestClickSupervisor(
                    self._files,
                    boot=boot,
                    python=python,
                    python_sha256=python_sha256,
                    fixture_dir=fixture_dir,
                    pins=pins,
                    object_bytes=object_bytes,
                    deadline=setup_deadline,
                )
                wire.check_wire(control, self._owner[0])
                self._inputs, self._case, self._deadline = inputs, case, deadline
        except BaseException:
            self.close()
            raise

    def close(self):
        try:
            super().close()
        finally:
            if self._closed:
                self._files.close()

    def attach(self, actor):
        """Bind exact current exercise and its original runner, before steps."""
        self._owned()
        try:
            with _fixed_errors():
                _require(self._actor is None, _NO_ACTOR)
                _case_live(self._deadline)
                self._check_actor = _actor_check(
                    self._files,
                    actor,
                    self._case,
                    self._inputs,
                    self._deployment._boot,
                    self._deployment._python,
                )
                self._actor = actor
        except BaseException:
            self.close()
            raise

    def _supervisor(self, deadline):
        # Create only new single-child custody state. The original case's
        # checked deployment is shareable; the trace attachment and result
        # channel are one-use and still owned by GuestClickSupervisor.serve.
        loader._live_deadline(deadline)
        child = object.__new__(supervisor.GuestClickSupervisor)
        child._owner, child._used = self._owner, False
        child._held = child._process = None
        deployed = self._deployment
        child._deadline, child._boot = deadline, deployed._boot
        child._python, child._bundle = deployed._python, deployed._bundle
        child._bundle_digest, child._object = deployed._bundle_digest, deployed._object
        child._boot_id = deployed._boot_id
        return child

    def serve_next(self, seat, *, deadline):
        """Serve the next reviewed action, then consume its retirement record."""
        with self._step(deadline), ExitStack() as files:
            _require(
                self._actor is not None
                and self._index < len(self._actions)
                and type(seat) is StockSeat,
                _CATEGORY,
            )
            self._check_actor()
            actor, case = self._actor, self._case
            action = self._actions[self._index]
            _require(actor.pid not in (seat.browser_pid, seat.xorg_pid), _CATEGORY)
            _require(self._seat is None or seat == self._seat, _NO_PLACEMENT)
            _same_case_account(case)
            expected = (actor.pid, case.uid, case.gid)
            _require(wire.receive(self._control, expected) == (None, ()), _CATEGORY)
            auth = wire._AUTH.pack(
                self._digest,
                self._index,
                supervisor._ROLES[action.role][0],
                token_bytes(16),
                deadline,
            )
            wire.send(self._control, wire._CHALLENGE + auth)
            payload, descriptors = wire.expect(
                self._control,
                expected,
                deadline,
                liveness=actor.pidfd,
                rights=2,
                own=files,
            )
            prefix = wire._PLACE + auth
            _require(
                len(payload) == wire._SIZE
                and payload.startswith(prefix)
                and len(descriptors) == 2,
                _CATEGORY,
            )
            end = len(payload) - wire._PLACEMENT_EXPIRY.size
            (placement_deadline,) = wire._PLACEMENT_EXPIRY.unpack_from(payload, end)
            _step_live(placement_deadline, deadline)
            deadline = placement_deadline
            claimed = wire.Placement.decode(
                payload[len(prefix) : end],
                browser=case.name,
                role=action.role,
                session=seat.session,
                display=seat.display,
            )
            target = claimed.scope.target
            _require(
                (target.pid, claimed.scope.server_pid, (target.root_x, target.root_y))
                == (seat.browser_pid, seat.xorg_pid, action.point),
                _NO_PLACEMENT,
            )
            wire.live_pidfds(descriptors[0], seat.xorg_pidfd, seat.xorg_pid)
            wire.live_pidfds(descriptors[1], seat.browser_pidfd, seat.browser_pid)
            files.close()  # Actor fd copies are never admitted as trace authority.
            with _remeasure(
                case, seat, action, claimed, self._deployment._boot, deadline
            ) as observed:
                self._check_actor()
                _require(
                    observed == claimed.scope
                    and wire.receive(self._control, expected) == (None, ()),
                    _NO_PLACEMENT,
                )
                expiry = min(deadline, monotonic_ns() + trace._MAX_SECONDS * trace._NS)
                self._serve_loan(self._supervisor(expiry), observed, seat, auth, expiry)
            _require(
                wire.expect(self._control, expected, deadline, liveness=actor.pidfd)
                == (wire._DONE + auth, ()),
                _CATEGORY,
            )
            self._check_actor()
            _require(wire.receive(self._control, expected) == (None, ()), _CATEGORY)
            self._seat = seat
            self._index += 1
            wire.send(self._control, wire._RETIRED + auth)
            return self._index

    def _serve_loan(self, child, observed, seat, auth, expiry):
        actor = self._actor
        parent, peer = wire.private_pair()
        with parent, peer:
            parent.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            peer.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            wire.send(
                self._control, wire._LOAN + auth + pack("!Q", expiry), (peer.fileno(),)
            )
            peer.close()
            child.serve(
                parent,
                scope=observed,
                actor_pid=actor.pid,
                actor_pidfd=actor.pidfd,
                xorg_pidfd=seat.xorg_pidfd,
                browser_pidfd=seat.browser_pidfd,
                browser_sha256=seat.browser_sha256,
                deadline=expiry,
            )

    def finish(self, *, deadline):
        """Require the completed schedule and EOF after actor endpoint closure."""
        self._owned()
        try:
            with self._step(deadline):
                _require(
                    self._actor is not None and self._index == len(self._actions),
                    _CATEGORY,
                )
                actor, case = self._actor, self._case
                self._deployment._boot.current()
                _require(
                    wire.expect(
                        self._control,
                        (actor.pid, case.uid, case.gid),
                        deadline,
                        liveness=None,
                    )
                    == (b"", ()),
                    _CATEGORY,
                )
        finally:
            self.close()


class ActorActionBroker(_Endpoint):
    """The exact installed exercise's control endpoint, never forwarded."""

    def __init__(
        self,
        control,
        *,
        inputs,
        case,
        boot,
        supervisor_pid,
        supervisor_pidfd,
        deadline,
        owner_role="primary",
    ):
        super().__init__(control)
        try:
            with _fixed_errors():
                _case_live(deadline)
                self._digest = _case_digest(inputs, case, boot, owner_role=owner_role)
                self._owner_role = owner_role
                uid, gid = _same_case_account(case)
                _require(
                    os.getuid() == os.geteuid() == uid
                    and os.getgid() == os.getegid() == gid,
                    _CATEGORY,
                )
                _require(
                    current_thread() is main_thread() and _read(_BOOT_ID, 64) == boot,
                    _CATEGORY,
                )
                wire.check_wire(control, supervisor_pid)
                loader._live_pidfd(supervisor_pidfd, supervisor_pid)
                self._case, self._boot, self._deadline = case, boot, deadline
                self._supervisor, self._supervisor_fd = supervisor_pid, supervisor_pidfd
        except BaseException:
            self.close()
            raise

    @contextmanager
    def loan(self, placement, *, deadline):
        """Hold one positively measured action; yield its arm deadline in seconds."""
        with self._step(deadline), ExitStack() as files:
            _require(
                type(placement) is scope_probe._BoundClick
                and self._index < _MAX_ACTIONS
                and _read(_BOOT_ID, 64) == self._boot,
                _CATEGORY,
            )
            claimed = wire.Placement.from_bound(placement)
            _require(claimed.scope.browser == self._case.name, _NO_PLACEMENT)
            deadline = min(deadline, int(placement._deadline * trace._NS))
            _step_live(deadline, self._deadline)
            expected = (self._supervisor, 0, 0)
            challenge, _ = wire.expect(
                self._control, expected, deadline, liveness=self._supervisor_fd
            )
            _require(
                len(challenge) == 4 + wire._AUTH.size
                and challenge.startswith(wire._CHALLENGE),
                _CATEGORY,
            )
            auth = challenge[4:]
            digest, index, role, nonce, root_deadline = wire._AUTH.unpack(auth)
            _require(
                (digest, index, role)
                == (self._digest, self._index, supervisor._ROLES[claimed.scope.role][0])
                and nonce != bytes(16)
                and monotonic_ns() < root_deadline <= self._deadline,
                _CATEGORY,
            )
            until = min(deadline, root_deadline)
            _require(
                placement.recheck(deadline=until / trace._NS) is claimed.scope,
                _NO_PLACEMENT,
            )
            wire.send(
                self._control,
                wire._PLACE
                + auth
                + claimed.encode()
                + wire._PLACEMENT_EXPIRY.pack(until),
                (placement.xorg_pidfd, placement.browser_pidfd),
            )
            payload, fds = wire.expect(
                self._control,
                expected,
                until,
                liveness=self._supervisor_fd,
                rights=1,
                own=files,
            )
            prefix = wire._LOAN + auth
            _require(
                len(payload) == len(prefix) + 8
                and payload.startswith(prefix)
                and len(fds) == 1,
                _CATEGORY,
            )
            expiry = int.from_bytes(payload[-8:], "big")
            loader._live_deadline(expiry)
            _require(expiry <= until, _CATEGORY)
            with socket.socket(fileno=os.dup(fds[0])) as endpoint:
                files.close()
                with supervisor.approved_actor(
                    endpoint,
                    supervisor_pid=self._supervisor,
                    supervisor_pidfd=self._supervisor_fd,
                    placement=placement,
                    deadline=expiry,
                ):
                    yield expiry / trace._NS
            _require(_read(_BOOT_ID, 64) == self._boot, _CATEGORY)
            wire.send(self._control, wire._DONE + auth)
            _require(
                wire.expect(
                    self._control, expected, until, liveness=self._supervisor_fd
                )
                == (wire._RETIRED + auth, ()),
                _CATEGORY,
            )
            self._index += 1

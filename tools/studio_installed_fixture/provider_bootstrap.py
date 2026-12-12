"""Fixture-only launch of one reserved provider with the original terminal bound."""

from contextlib import ExitStack, contextmanager, nullcontext
from dataclasses import dataclass
from hashlib import sha256
import os
import re
from secrets import token_hex
import signal
import socket
import stat
import subprocess
from subprocess import Popen
import sys
from time import monotonic

from oc_box import web_named_protocol, workspace_control
from oc_box import web_studio_guest_passive_stop as passive
from oc_box import web_manager_resident_terminal as terminal
from oc_box.web_manager_foreground import _ForegroundLaunch
from oc_box.web_studio_guest_prepared_carrier import (
    Custody,
    _TerminalBinding,
    _TerminalPin,
)
from oc_box.web_studio_guest_prepared_profile import NativeSendReview
from oc_box.web_studio_guest_resident_producer import HeldResidentOwner, _EnginePin

from . import provider_role_wire as wire
from .provider_exec_fd import CheckedPreservedFD, CredentialHandoff, GUEST_HANDOFF
from .provider_guest_process import GuestProcess, _UNBOUND, _UNREAPED
from .provider_receipts import (
    ProviderEvidenceRefused,
    _Slot,
    _bootstrapped_receipt,
    _require,
)
from .provider_role_pipe import AdmittedRoleChild, RoleProviderPipe


_UNVERIFIED = "fixture-provider-bootstrap-unverified"
_PROFILE = "fixture-provider-effective-profile-unverified"
_LOCAL_CLEANUP = "fixture-provider-local-cleanup-unverified"
_PINS = (
    "8abb34947a052bfcfa6cece6a04ca300095cfa66f95062edeb209a43f3306fab",
    "f02045f3e79c818ef9d131aa6cc1c355f5b235abbbf045cc8cdc2129d4262cce",
    "17408bf302187a6da88c43ebf3a0f10697b5625b0e498a6021c2df2def56ab28",
)
_PYTHON = "/usr/bin/python3"
_PATH = "/usr/bin:/bin"
_ENDPOINT = f"http://{wire.legacy._HOST}:{wire.legacy.GUEST_PORT}/v1"
_MAX_SOURCE = 64 * 1024
_ENV = ("/usr/bin/env", "-i", f"PATH={_PATH}", "LC_ALL=C.UTF-8")
_GUEST_ENTRY = (
    GUEST_HANDOFF
    + """\
import os
import resource
import socket
import sys
from hashlib import sha256
from time import monotonic
from types import ModuleType

def load(name, data, digest):
    if name in sys.modules or not 0 < len(data) <= 65536 or sha256(data).hexdigest() != digest:
        raise ValueError
    member = ModuleType(name)
    if "." in name:
        member.__package__ = name.rsplit(".", 1)[0]
    sys.modules[name] = member
    exec(compile(data, "<studio fixture>", "exec", dont_inherit=True), vars(member))
    return member

def main():
    if dict(os.environ) != {"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"} or os.getcwd() != "/":
        raise ValueError
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    legacy = load("studio_fixture_provider", *sources[0])
    legacy._guest_guard()
    if startup is not None:
        verify_provider_fd(*startup)
    if role == "primary":
        return legacy.main()
    package = sys.modules["_studio_guest_provider"] = ModuleType("_studio_guest_provider")
    package.__path__ = []
    wire = load(package.__name__ + ".provider_role_wire", *sources[1])
    wire.profile(role)
    child = load(package.__name__ + ".provider_role_child", *sources[2])
    deadline = monotonic() + legacy._LIFETIME
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((legacy._HOST, legacy.GUEST_PORT))
        listener.listen(2)
        listener.setblocking(False)
        return child.serve_admitted(listener, role=role, deadline=deadline)

try:
    status = main()
except (Exception, KeyboardInterrupt):
    status = 1
sys.exit(status)
"""
)


_SIBLING_NETNS_ENTRY = """\
import ctypes
from hashlib import sha256
import json
import os
import re
import resource
import select
import socket
import stat
import sys
from time import monotonic
from types import ModuleType

_CLONE_NEWNET = 1 << 30

def _resolve_native_host_pid(sibling_pid, native_guest_pid):
    sib_net = os.stat(f"/proc/{sibling_pid}/ns/net")
    sib_pid = os.stat(f"/proc/{sibling_pid}/ns/pid")
    found = []
    with os.scandir("/proc") as entries:
        for entry in entries:
            if not (entry.name.isascii() and entry.name.isdecimal()):
                continue
            pid = int(entry.name)
            if pid <= 1 or pid == sibling_pid:
                continue
            try:
                status = open(f"/proc/{pid}/status", "rb").read(8192)
                ppid = re.findall(rb"^PPid:\\s*([0-9]+)$", status, re.M)
                if ppid != [str(sibling_pid).encode("ascii")]:
                    continue
                nspid = re.findall(rb"^NSpid:\\s*([0-9\\t ]+)$", status, re.M)
                if len(nspid) != 1 or nspid[0].split()[-1] != str(native_guest_pid).encode("ascii"):
                    continue
                if not (
                    os.path.samestat(os.stat(f"/proc/{pid}/ns/net"), sib_net)
                    and os.path.samestat(os.stat(f"/proc/{pid}/ns/pid"), sib_pid)
                    and os.readlink(f"/proc/{pid}/exe") == "/memfd:oc-box-resident-native (deleted)"
                ):
                    continue
                found.append(pid)
            except OSError:
                continue
    if len(found) != 1:
        raise ValueError("native_host_pid_ambiguous")
    return found[0]

def _verify_native_tcp_peer(native_pid, peer_port, listen_port):
    loopback = int.from_bytes(socket.inet_aton("127.0.0.1"), sys.byteorder)
    local_hex = f"{loopback:08X}:{peer_port:04X}".encode("ascii")
    rem_hex = f"{loopback:08X}:{listen_port:04X}".encode("ascii")
    raw = open(f"/proc/{native_pid}/net/tcp", "rb").read(65537)
    if len(raw) > 65536:
        raise ValueError("tcp_table_limit")
    inode = None
    for line in raw.splitlines()[1:]:
        cols = line.split()
        if len(cols) >= 10 and cols[1] == local_hex and cols[2] == rem_hex and cols[3] == b"01":
            if inode is not None:
                raise ValueError("duplicate_tcp_endpoint")
            inode = int(cols[9])
    if inode is None or inode <= 0:
        raise PermissionError("peer_not_native_tcp")
    target = f"socket:[{inode}]"
    with os.scandir(f"/proc/{native_pid}/fd") as fds:
        for count, item in enumerate(fds, 1):
            if count > 1024:
                raise ValueError("fd_scan_limit")
            try:
                if os.readlink(item.path) == target and stat.S_ISSOCK(os.stat(item.path).st_mode):
                    return True
            except FileNotFoundError:
                continue
    raise PermissionError("peer_socket_not_owned_by_native")

def load(name, data, digest):
    if name in sys.modules or not 0 < len(data) <= 65536 or sha256(data).hexdigest() != digest:
        raise ValueError
    member = ModuleType(name)
    if "." in name:
        member.__package__ = name.rsplit(".", 1)[0]
    sys.modules[name] = member
    exec(compile(data, "<studio fixture>", "exec", dont_inherit=True), vars(member))
    return member

def main():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    native_host_pid = _resolve_native_host_pid(sibling_pid, native_guest_pid)
    net_fd = os.open(f"/proc/{sibling_pid}/ns/net", os.O_RDONLY | os.O_CLOEXEC)
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.setns(net_fd, _CLONE_NEWNET) != 0:
            raise OSError(ctypes.get_errno(), "setns_net_failed")
    finally:
        os.close(net_fd)
    if socket.if_nameindex() != [(1, "lo")]:
        raise ValueError("sibling_netns_not_loopback")
    legacy = load("studio_fixture_provider", *sources[0])
    package = sys.modules["_studio_guest_provider"] = ModuleType("_studio_guest_provider")
    package.__path__ = []
    wire = load(package.__name__ + ".provider_role_wire", *sources[1])
    child = load(package.__name__ + ".provider_role_child", *sources[2])
    deadline = monotonic() + legacy._LIFETIME
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((legacy._HOST, legacy.GUEST_PORT))
        listener.listen(2)
        listener.setblocking(False)
        original = tuple((os.fstat(fd).st_dev, os.fstat(fd).st_ino) for fd in (0, 1))
        os.set_blocking(1, False)
        if role == "primary":
            legacy._frame("ready", port=legacy.GUEST_PORT)
            completed = None
            finish = b""
            while True:
                readable, _, _ = select.select([0, listener], [], [], legacy._remaining(deadline))
                if not readable:
                    raise ValueError
                if 0 in readable:
                    part = os.read(0, len(legacy._FINISH) + 1 - len(finish))
                    if completed is None:
                        raise ValueError
                    if not part:
                        if finish != legacy._FINISH:
                            raise ValueError
                        try:
                            extra, _ = listener.accept()
                        except BlockingIOError:
                            break
                        with extra:
                            raise ValueError
                    finish += part
                    if not legacy._FINISH.startswith(finish):
                        raise ValueError
                if listener in readable:
                    peer, addr = listener.accept()
                    with peer:
                        if completed is not None or finish or addr[0] != legacy._HOST:
                            raise ValueError
                        _verify_native_tcp_peer(native_host_pid, addr[1], legacy.GUEST_PORT)
                        legacy.answer(
                            peer,
                            f"{legacy._HOST}:{legacy.GUEST_PORT}",
                            "SYNTHETIC_" + legacy.GUEST_SESSION,
                            deadline,
                        )
                        completed = True
            legacy._frame("result", status="complete", requests=1, completed=1)
            return 0
        scope = wire.profile(role)
        child._report(wire.ready_frame(scope), original, deadline)
        completed = None
        finish = b""
        while True:
            readable, _, _ = select.select([0, listener], [], [], legacy._remaining(deadline))
            wire.require(readable)
            if 0 in readable:
                part = os.read(0, len(legacy._FINISH) + 1 - len(finish))
                wire.require(completed is not None)
                if not part:
                    wire.require(finish == legacy._FINISH)
                    try:
                        extra, _ = listener.accept()
                    except BlockingIOError:
                        break
                    with extra:
                        wire.require(False)
                finish += part
                wire.require(legacy._FINISH.startswith(finish))
            if listener in readable:
                peer, addr = listener.accept()
                with peer:
                    wire.require(completed is None and not finish and addr[0] == legacy._HOST)
                    _verify_native_tcp_peer(native_host_pid, addr[1], legacy.GUEST_PORT)
                    completed = child._answer(peer, scope, deadline)
        child._report(wire.result_frame(scope, *completed), original, deadline)
        return 0

try:
    status = main()
except (Exception, KeyboardInterrupt):
    status = 1
sys.exit(status)
"""


def verify_native_tcp_peer(native_pid, peer_port, listen_port):
    """Verify loopback peer_port -> listen_port belongs exclusively to native_pid."""
    loopback = int.from_bytes(socket.inet_aton("127.0.0.1"), sys.byteorder)
    local_hex = f"{loopback:08X}:{peer_port:04X}".encode("ascii")
    rem_hex = f"{loopback:08X}:{listen_port:04X}".encode("ascii")
    with open(f"/proc/{native_pid}/net/tcp", "rb") as stream:
        raw = stream.read(1024 * 1024 + 1)
    _require(len(raw) <= 1024 * 1024, _UNVERIFIED)
    inode = None
    for line in raw.splitlines()[1:]:
        cols = line.split()
        if (
            len(cols) >= 10
            and cols[1] == local_hex
            and cols[2] == rem_hex
            and cols[3] == b"01"
        ):
            _require(inode is None, _UNVERIFIED)
            inode = int(cols[9])
    _require(inode is not None and inode > 0, _UNVERIFIED)
    target = f"socket:[{inode}]"
    with os.scandir(f"/proc/{native_pid}/fd") as fds:
        for count, item in enumerate(fds, 1):
            _require(count <= 1024, _UNVERIFIED)
            try:
                if os.readlink(item.path) == target and stat.S_ISSOCK(
                    os.stat(item.path).st_mode
                ):
                    return True
            except FileNotFoundError:
                continue
    raise ProviderEvidenceRefused(_UNVERIFIED)


@dataclass(frozen=True, slots=True, repr=False)
class ProviderSources:
    """Exact bytes from the runner's checked donor and fixture inputs."""

    legacy: bytes
    wire: bytes
    child: bytes

    def command(self, role, *, handoff=None):
        _require(type(role) is str, _UNVERIFIED)
        if role != "primary":
            wire.profile(role)
        members = (self.legacy, self.wire, self.child)
        pins = tuple(zip(members, _PINS, strict=True))
        _require(
            all(
                type(source) is bytes
                and 0 < len(source) <= _MAX_SOURCE
                and sha256(source).hexdigest() == digest
                for source, digest in pins
            ),
            _UNVERIFIED,
        )
        _require(
            handoff is None
            or (type(handoff) is CredentialHandoff and handoff.role == role),
            _UNVERIFIED,
        )
        startup = None if handoff is None else (handoff.fd, handoff.hello)
        # A fresh non-secret launch marker is included in the exact argv
        # checked against the guest PID; it is not a bearer grant or receipt.
        payload = (
            f"role = {role!r}\nsources = {pins!r}\nstartup = {startup!r}\n"
            f"# fixture launch {token_hex(16)}\n{_GUEST_ENTRY}"
        )
        _require(len(payload.encode("ascii")) <= _MAX_SOURCE, _UNVERIFIED)
        return _PYTHON, "-I", "-S", "-B", "-c", payload

    def sibling_command(self, role, *, sibling_pid, native_guest_pid):
        """Build the unshare-based native-only provider command for a protected sibling."""
        _require(
            type(role) is str
            and type(sibling_pid) is int
            and sibling_pid > 1
            and type(native_guest_pid) is int
            and native_guest_pid > 1,
            _UNVERIFIED,
        )
        if role != "primary":
            wire.profile(role)
        members = (self.legacy, self.wire, self.child)
        pins = tuple(zip(members, _PINS, strict=True))
        _require(
            all(
                type(source) is bytes
                and 0 < len(source) <= _MAX_SOURCE
                and sha256(source).hexdigest() == digest
                for source, digest in pins
            ),
            _UNVERIFIED,
        )
        payload = (
            f"role = {role!r}\nsources = {pins!r}\n"
            f"sibling_pid = {sibling_pid!r}\nnative_guest_pid = {native_guest_pid!r}\n"
            f"# sibling provider {token_hex(16)}\n{_SIBLING_NETNS_ENTRY}"
        )
        _require(len(payload.encode("ascii")) <= _MAX_SOURCE * 2, _UNVERIFIED)
        return _PYTHON, "-I", "-S", "-B", "-c", payload


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class CheckedFixtureProvider:
    """Independent host observation, not the intended config or browser readback.

    The external observer must check the effective provider on the exact native
    child, the model's fixed text-only policy and image/mount/config/auth scope.
    No credentials, native passwords, request bodies or raw config are returned.
    """

    owner: object
    review: NativeSendReview
    terminal: _TerminalBinding
    endpoint: str
    synthetic_text_only: bool
    credential_free: bool


DECLINED_TERMINAL = object()


def _bound_terminal(run, custody, identity, root):
    """Return original shared custody evidence, never adopt a native readback."""
    binding = run._terminal_binding
    if (
        type(binding) is _TerminalBinding
        and binding is custody._first_terminal
        and custody._terminal_uncertain is False
        and type(pin := binding.pin) is _TerminalPin
        and pin.foreground is run
        and pin.root == root
        and type(created := binding.created) is terminal.NativeTerminal
        and created.identity is run._identity is identity
        and created.session_id == root
        and created.directory == custody._held._scope.cwd
        and type(created.pty_id) is str
        and terminal._PTY.fullmatch(created.pty_id) is not None
        and type(created.pty_pid) is int
        and 1 < created.pty_pid <= 2**31 - 1
        and created.pty_pid != identity.native_pid
    ):
        return binding
    if (
        binding is None
        and custody._first_terminal is None
        and custody._terminal_uncertain is False
        and run._identity is identity
        and custody._first_terminal_decision(root) is False
    ):
        return DECLINED_TERMINAL
    return None


class ProviderBootstrap:
    """Own one fixed guest exec and join local/guest reap before advancing.

    ``observe_profile(owner, until)`` independently checks the installed
    native process. An independently qualified ``preserved_fd`` binds this
    launch through one kernel-credentialed socket. Alternatively, the
    independent ``resolve_guest_pid(child, owner, until, *, engine, env)``
    capability must obtain the host PID and prove same-exec attached status
    propagation itself. Exactly one binding is selected before spawn.
    """

    def __init__(
        self,
        slot,
        *,
        sources,
        image_id,
        deadline,
        observe_profile,
        resolve_guest_pid=None,
        preserved_fd=None,
    ):
        self._slot = slot
        self._sources, self._image = sources, image_id
        self._deadline = deadline
        self._observe_profile, self._resolve_guest_pid = (
            observe_profile,
            resolve_guest_pid,
        )
        self._preserved_fd = preserved_fd
        self._resources = ExitStack()
        self._driver = self._guest = self._transport = self._guest_reap = None
        self._started = self._spent = self._guest_reap_attempted = False

    @property
    def _is_protected_sibling(self):
        return bool(getattr(self._owner.custody, "_protected", False))

    @property
    def cleanup_confirmed(self):
        return (
            self._driver is not None
            and self._driver.cleanup_confirmed
            and self._guest_reap is not None
        )

    def _foreground_current(self):
        run, owner, identity = self._run, self._owner, self._identity
        custody = owner.custody
        return (
            self._slot._current()
            and owner._control_withheld()
            and run.owner is owner
            and run._identity is owner.identity is identity
            and run.outcome is None
            and _bound_terminal(run, custody, identity, self._slot.plan.root)
            is self._terminal
            and owner.native_send_review is self._review
        )

    def _check(self, deadline):
        owner, identity = self._owner, self._identity
        producer = owner._producer
        _require(monotonic() < deadline and self._foreground_current(), _UNVERIFIED)
        fence_until = min(deadline, monotonic() + 9)
        owner.run.check_live_borrow(identity, deadline=fence_until)
        _require(producer._active(fence_until) is identity, _UNVERIFIED)
        _require(producer._engine() == self._engine, _UNVERIFIED)
        info = web_named_protocol._inspect_one(
            producer._box,
            "container",
            identity.container_id,
            env=dict(self._engine_env),
            engine=self._engine,
            deadline=deadline,
        )
        state, host, network = (
            info["State"],
            info["HostConfig"],
            info["NetworkSettings"],
        )
        _require(
            info.get("Id") == identity.container_id
            and type(image := info.get("Image")) is str
            and image.removeprefix("sha256:") == self._image
            and state.get("StartedAt") == identity.started_at
            and state.get("Status") == "running"
            and state.get("Running") is True
            and state.get("Paused") is False
            and state.get("Restarting") is False
            and type(pid := state.get("Pid")) is int
            and pid > 1
            and host.get("NetworkMode") == "none"
            and host.get("PublishAllPorts") is False
            and "PortBindings" in host
            and host["PortBindings"] in (None, {})
            and "Ports" in network
            and network["Ports"] in (None, {}),
            _UNVERIFIED,
        )
        if self._preserved_fd is not None:
            _require(
                info.get("OCIRuntime") == "crun" and host.get("Privileged") is False,
                _UNBOUND,
            )
        if self._init is None:
            self._init = passive._Init(
                self._resources, pid, approved_init=owner.custody._held._approved_init
            )
        _require(self._init._pid == pid, _UNVERIFIED)
        self._init.current()
        owner.run.check_live_borrow(identity, deadline=min(deadline, monotonic() + 9))
        _require(
            monotonic() < deadline
            and self._foreground_current()
            and producer._engine() == self._engine,
            _UNVERIFIED,
        )

    def _check_profile(self, deadline):
        try:
            observed = self._observe_profile(self._identity, deadline)
        except Exception:
            raise ProviderEvidenceRefused(_PROFILE) from None
        _require(
            monotonic() < deadline
            and type(observed) is CheckedFixtureProvider
            and observed.owner is self._identity
            and observed.review is self._review
            and observed.terminal is self._terminal
            and observed.endpoint == _ENDPOINT
            and observed.synthetic_text_only is True
            and observed.credential_free is True
            and self._foreground_current(),
            _PROFILE,
        )

    def _admitted_current(self, deadline):
        self._check(deadline)
        if not self._driver._closed[0]:
            if not self._is_protected_sibling:
                self._guest.live()
            if self._preserved_fd is not None:
                self._check_exec_transport()
        return self._binding

    def _prepare(self):
        slot = self._slot
        _require(
            type(slot) is _Slot and slot._current() and not slot._spent, _UNVERIFIED
        )
        series, plan = slot._sequence, slot.plan
        _require(
            slot._bootstrap is None
            and not series._witness._busy
            and plan.role not in series._witness._receipts,
            _UNVERIFIED,
        )
        slot._bootstrap = self  # No retry or replacement, including after refusal.
        run, identity = series._witness._run, series._identity
        protected_mode = (
            type(run) is _ForegroundLaunch
            and type(getattr(run, "owner", None)) is HeldResidentOwner
            and type(getattr(run.owner, "custody", None)) is Custody
            and bool(getattr(run.owner.custody, "_protected", False))
        )
        _require(
            (
                protected_mode
                or (self._preserved_fd is None and callable(self._resolve_guest_pid))
                or (
                    type(self._preserved_fd) is CheckedPreservedFD
                    and self._resolve_guest_pid is None
                )
            )
            and hasattr(os, "pidfd_open"),
            _UNBOUND,
        )
        _require(callable(self._observe_profile), _PROFILE)
        now = monotonic()
        _require(
            type(self._deadline) in (float, int)
            and now < self._deadline <= now + wire.legacy._LIFETIME
            and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL
            and type(self._image) is str
            and re.fullmatch(r"[a-f0-9]{64}", self._image)
            and type(self._sources) is ProviderSources,
            _UNVERIFIED,
        )
        if not plan._v1_matches():
            profile = wire.profile(plan.role)
            _require(
                (plan.root, plan.transcript, plan.reply)
                == (profile.root, profile.transcript, profile.reply),
                _UNVERIFIED,
            )
        run, identity = series._witness._run, series._identity
        _require(
            type(run) is _ForegroundLaunch
            and type(owner := run.owner) is HeldResidentOwner
            and type(custody := owner.custody) is Custody
            and custody._fixture is None
            and run._workspace_only is True
            and run._send_only_chat is True
            and (bound := _bound_terminal(run, custody, identity, plan.root))
            is not None
            and type(review := owner.native_send_review) is NativeSendReview
            and (review.root, review.provider_id, review.model_id)
            == (plan.root, "fixture", wire.legacy.MODEL)
            and type(custody._held._approved_init) is passive.CatatonitInit,
            _UNVERIFIED,
        )
        self._run, self._owner, self._identity, self._terminal, self._review = (
            run,
            owner,
            identity,
            bound,
            review,
        )
        producer = owner._producer
        _require(type(producer._engine) is _EnginePin, _UNVERIFIED)
        self._engine, self._engine_env = (
            producer._engine(),
            producer._plan.engine_environment,
        )
        self._init = None

    def _check_preserved(self, deadline):
        approval = self._preserved_fd
        if approval is not None:
            try:
                _require(
                    monotonic() < deadline
                    and approval.owner is self._identity
                    and approval.engine_pin is self._owner._producer._engine
                    and approval.current(deadline) is approval
                    and monotonic() < deadline,
                    _UNBOUND,
                )
            except Exception:
                raise ProviderEvidenceRefused(_UNBOUND) from None

    def _check_exec_transport(self):
        self._driver._child_check()
        pid = self._transport.pid
        _require(
            self._transport.args == self._exec_command
            and os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None
            and os.path.samestat(os.stat(self._engine[0]), os.stat(f"/proc/{pid}/exe")),
            _UNBOUND,
        )

    def _spawn(self):
        until = min(self._deadline, monotonic() + 15)
        self._check(until)
        if self._is_protected_sibling:
            self._check_profile(until)
            self._check(until)
            cand = self._owner.custody._protected_candidate
            _require(cand is not None and cand.sibling_pid > 1, _UNBOUND)
            argv = self._sources.sibling_command(
                self._slot.plan.role,
                sibling_pid=cand.sibling_pid,
                native_guest_pid=self._identity.native_pid,
            )
            self._launch_sibling(argv, until)
            return
        self._check_preserved(until)
        self._check_profile(until)
        self._check(until)
        channel = nullcontext()
        if self._preserved_fd is not None:
            try:
                channel = CredentialHandoff(self._slot.plan.role)
            except Exception:
                raise ProviderEvidenceRefused(_UNBOUND) from None
        with channel as handoff:
            argv = self._sources.command(self._slot.plan.role, handoff=handoff)
            self._launch(argv, handoff, until)
            self._bind_guest(argv, handoff, until)

    def _launch_sibling(self, argv, until):
        slot, identity = self._slot, self._identity
        producer = self._owner._producer
        with workspace_control.admission(
            producer._path, timeout=max(0, min(5, until - monotonic()))
        ):
            _require(
                monotonic() < until
                and self._foreground_current()
                and workspace_control.unchanged(producer._path, self._owner.stop_token)
                and producer._engine() == self._engine,
                _UNVERIFIED,
            )
            self._exec_command = (*self._engine, "unshare", *argv)
            self._started = True
            self._transport = Popen(
                self._exec_command,
                cwd="/",
                env=dict(self._engine_env),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                bufsize=0,
                close_fds=True,
                shell=False,
                text=False,
            )
            self._binding = AdmittedRoleChild(
                self._transport,
                identity,
                slot._sequence._admission_sha,
                slot.plan.role,
                slot.plan.root,
                self._admitted_current,
            )
            self._driver = RoleProviderPipe(
                slot, self._binding, deadline=self._deadline
            )

    def _launch(self, argv, handoff, until):
        slot, identity = self._slot, self._identity
        producer = self._owner._producer
        with workspace_control.admission(
            producer._path, timeout=max(0, min(5, until - monotonic()))
        ):
            _require(
                monotonic() < until
                and self._foreground_current()
                and workspace_control.unchanged(producer._path, self._owner.stop_token)
                and producer._engine() == self._engine,
                _UNVERIFIED,
            )
            flags, kwargs = (), {}
            if handoff is not None:
                fd = handoff.launch_fd()
                flags = ("--detach-keys=", "--privileged=false", f"--preserve-fd={fd}")
                kwargs = {"pass_fds": (fd,)}
            self._exec_command = (
                *self._engine,
                "exec",
                "-i",
                *flags,
                "--workdir",
                "/",
                identity.container_id,
                *_ENV,
                *argv,
            )
            self._started = True
            self._transport = Popen(
                self._exec_command,
                cwd="/",
                env=dict(self._engine_env),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                bufsize=0,
                close_fds=True,
                shell=False,
                text=False,
                **kwargs,
            )
            if handoff is not None:
                handoff.launched()
            self._binding = AdmittedRoleChild(
                self._transport,
                identity,
                slot._sequence._admission_sha,
                slot.plan.role,
                slot.plan.root,
                self._admitted_current,
            )
            self._driver = RoleProviderPipe(
                slot, self._binding, deadline=self._deadline
            )

    def _bind_guest(self, argv, handoff, until):
        identity = self._identity
        _require(monotonic() < until, _UNBOUND)
        try:
            scope = dict(
                transport=self._transport,
                init=self._init,
                argv=argv,
                native_pid=identity.native_pid,
            )
            if handoff is None:
                pid = self._resolve_guest_pid(
                    self._transport,
                    identity,
                    until,
                    engine=self._engine,
                    env=dict(self._engine_env),
                )
                _require(monotonic() < until, _UNBOUND)
                self._guest = GuestProcess(self._resources, pid=pid, **scope)
            else:
                self._check_exec_transport()
                with handoff.claim(until) as (pid, pidfd):
                    self._guest = GuestProcess(
                        self._resources,
                        pid=pid,
                        pidfd=pidfd,
                        endpoint=(handoff.fd, handoff.stamp),
                        **scope,
                    )
                self._check(until)
                self._check_preserved(until)
                self._check_exec_transport()
                self._guest.live()
                handoff.release(until)
            _require(monotonic() < until, _UNBOUND)
        except Exception:
            raise ProviderEvidenceRefused(_UNBOUND) from None

    @contextmanager
    def open(self):
        """Verify readiness before entering; spend one attempt even on failure."""
        _require(not self._spent, _UNVERIFIED)
        self._spent = True
        slot = self._slot
        completed = False
        try:
            self._prepare()
            self._spawn()
            with self._driver:
                self._driver.ready()
                if not self._is_protected_sibling:
                    self._guest.endpoint_dropped()
                yield self
                _require(
                    slot._receipt is not None and self._foreground_current(),
                    _UNVERIFIED,
                )
            _require(self.cleanup_confirmed, _UNVERIFIED)
            self._resources.close()
            completed = True
        except (KeyboardInterrupt, ProviderEvidenceRefused):
            raise
        except Exception:
            raise ProviderEvidenceRefused(_UNVERIFIED) from None
        finally:
            try:
                if self._driver is not None and not self._driver.cleanup_confirmed:
                    self._driver.cancel()
                if (
                    self._guest is not None
                    and not self._guest_reap_attempted
                    and self._driver.cleanup_confirmed
                ):
                    try:
                        self._reap_guest(monotonic() + 1)
                    except (OSError, ProviderEvidenceRefused):
                        pass  # Keep the original pins on uncertainty.
                if not completed and (not self._started or self.cleanup_confirmed):
                    self._resources.close()
            finally:
                if type(slot) is _Slot:
                    if completed:
                        slot._sequence._receipts.append(slot._receipt)
                        slot._sequence._pending = None
                    else:
                        slot._sequence._failed = True

    def _reap_guest(self, deadline):
        _require(not self._guest_reap_attempted, _UNREAPED)
        self._guest_reap_attempted = True
        try:
            self._guest_reap = self._guest.reaped(deadline)
        except (OSError, ProviderEvidenceRefused):
            raise ProviderEvidenceRefused(_UNREAPED) from None

    def finish(self):
        """One native-verified FINISH and exact EOF, local wait and guest reap."""
        slot, driver = self._slot, self._driver
        try:
            _require(
                slot._current()
                and driver is not None
                and slot._receipt is None
                and not slot._finishing,
                _UNVERIFIED,
            )
            self._check_profile(min(self._deadline, monotonic() + 9))
            self._check_preserved(min(self._deadline, monotonic() + 9))
            observed = driver.finish()
            _require(driver.cleanup_confirmed, _LOCAL_CLEANUP)
            deadline = min(self._deadline, monotonic() + 9)
            if self._is_protected_sibling:
                _require(self._transport.returncode == 0, _UNREAPED)
                self._guest_reap = [self._transport.pid, self._transport.returncode]
            else:
                self._reap_guest(deadline)
            self._check(deadline)
            if not self._is_protected_sibling:
                self._check_preserved(deadline)
            slot._receipt = _bootstrapped_receipt(
                slot, driver, observed, self._guest_reap
            )
            return slot._receipt
        except (ProviderEvidenceRefused, KeyboardInterrupt):
            slot._sequence._failed = True
            raise
        except Exception:
            slot._sequence._failed = True
            raise ProviderEvidenceRefused(_UNVERIFIED) from None

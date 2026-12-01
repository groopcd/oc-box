"""Fixture-only launcher for one reserved synthetic provider, after terminal PIN."""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from hashlib import sha256
import os
import re
from secrets import token_hex
import signal
import subprocess
from subprocess import Popen
from time import monotonic

from oc_box import web_named_protocol, workspace_control
from oc_box import web_studio_guest_passive_stop as passive
from oc_box.web_manager_foreground import _ForegroundLaunch
from oc_box.web_studio_guest_prepared_carrier import Custody, _TerminalPin
from oc_box.web_studio_guest_prepared_profile import NativeSendReview
from oc_box.web_studio_guest_resident_producer import HeldResidentOwner, _EnginePin

from . import provider_role_wire as wire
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
_GUEST_ENTRY = """\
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


@dataclass(frozen=True, slots=True, repr=False)
class ProviderSources:
    """Exact bytes from the runner's checked donor and fixture inputs."""

    legacy: bytes
    wire: bytes
    child: bytes

    def command(self, role):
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
        # A fresh non-secret launch marker is included in the exact argv
        # checked against the guest PID; it is not a bearer grant or receipt.
        payload = (
            f"role = {role!r}\nsources = {pins!r}\n"
            f"# fixture launch {token_hex(16)}\n{_GUEST_ENTRY}"
        )
        _require(len(payload.encode("ascii")) <= _MAX_SOURCE, _UNVERIFIED)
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
    endpoint: str
    synthetic_text_only: bool
    credential_free: bool


class ProviderBootstrap:
    """Own one fixed guest exec and join local/guest reap before advancing.

    ``observe_profile(owner, until)`` independently checks the installed
    native process. ``resolve_guest_pid(child, owner, until, *, engine, env)``
    must obtain the host-namespace PID of this exact OCI exec from the same
    pinned engine and prove its status is propagated by the original attached
    foreground exec. These are bounded external fixture capabilities. Without
    the PID capability there is no spawn and no local-pipe-only receipt.
    """

    def __init__(
        self, slot, *, sources, image_id, deadline, observe_profile, resolve_guest_pid
    ):
        self._slot = slot
        self._sources, self._image = sources, image_id
        self._deadline = deadline
        self._observe_profile, self._resolve_guest_pid = (
            observe_profile,
            resolve_guest_pid,
        )
        self._resources = ExitStack()
        self._driver = self._guest = self._transport = self._guest_reap = None
        self._started = self._spent = self._guest_reap_attempted = False

    @property
    def cleanup_confirmed(self):
        return (
            self._driver is not None
            and self._driver.cleanup_confirmed
            and self._guest_reap is not None
        )

    def _foreground_current(self):
        run, owner, pin = self._run, self._owner, self._pin
        custody = owner.custody
        return (
            self._slot._current()
            and owner._control_withheld()
            and run.owner is owner
            and run._identity is owner.identity is self._identity
            and run.outcome is None
            and run._terminal_pin is pin is custody._first_terminal
            and not custody._terminal_uncertain
            and owner.native_send_review is self._review
        )

    def _check(self, deadline):
        owner, identity = self._owner, self._identity
        producer = owner._producer
        _require(monotonic() < deadline and self._foreground_current(), _UNVERIFIED)
        owner.run.check_live_borrow(identity, deadline=deadline)
        _require(producer._active(deadline) is identity, _UNVERIFIED)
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
        if self._init is None:
            self._init = passive._Init(
                self._resources, pid, approved_init=owner.custody._held._approved_init
            )
        _require(self._init._pid == pid, _UNVERIFIED)
        self._init.current()
        owner.run.check_live_borrow(identity, deadline=deadline)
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
            and observed.endpoint == _ENDPOINT
            and observed.synthetic_text_only is True
            and observed.credential_free is True
            and self._foreground_current(),
            _PROFILE,
        )

    def _admitted_current(self, deadline):
        self._check(deadline)
        if not self._driver._closed[0]:
            self._guest.live()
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
        _require(
            callable(self._resolve_guest_pid) and hasattr(os, "pidfd_open"), _UNBOUND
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
            and type(pin := run._terminal_pin) is _TerminalPin
            and pin.foreground is run
            and pin.root == plan.root
            and type(review := owner.native_send_review) is NativeSendReview
            and (review.root, review.provider_id, review.model_id)
            == (plan.root, "fixture", wire.legacy.MODEL)
            and type(custody._held._approved_init) is passive.CatatonitInit,
            _UNVERIFIED,
        )
        self._run, self._owner, self._identity, self._pin, self._review = (
            run,
            owner,
            identity,
            pin,
            review,
        )
        producer = owner._producer
        _require(type(producer._engine) is _EnginePin, _UNVERIFIED)
        self._engine, self._engine_env = (
            producer._engine(),
            producer._plan.engine_environment,
        )
        self._init = None
        return self._sources.command(plan.role)

    def _spawn(self, argv):
        until = min(self._deadline, monotonic() + 5)
        slot, identity = self._slot, self._identity
        producer = self._owner._producer
        self._check(until)
        self._check_profile(until)
        self._check(until)
        with workspace_control.admission(
            producer._path, timeout=max(0, min(1, until - monotonic()))
        ):
            _require(
                monotonic() < until
                and self._foreground_current()
                and workspace_control.unchanged(producer._path, self._owner.stop_token)
                and producer._engine() == self._engine,
                _UNVERIFIED,
            )
            self._started = True
            self._transport = Popen(
                (
                    *self._engine,
                    "exec",
                    "-i",
                    "--workdir",
                    "/",
                    identity.container_id,
                    *_ENV,
                    *argv,
                ),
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
        _require(monotonic() < until, _UNBOUND)
        try:
            pid = self._resolve_guest_pid(
                self._transport,
                identity,
                until,
                engine=self._engine,
                env=dict(self._engine_env),
            )
            _require(monotonic() < until, _UNBOUND)
            self._guest = GuestProcess(
                self._resources,
                pid=pid,
                transport=self._transport,
                init=self._init,
                argv=argv,
                native_pid=identity.native_pid,
            )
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
            self._spawn(self._prepare())
            with self._driver:
                self._driver.ready()
                self._guest.live()
                yield self
                _require(slot._receipt is not None and slot._current(), _UNVERIFIED)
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
            self._check_profile(min(self._deadline, monotonic() + 3))
            observed = driver.finish()
            _require(driver.cleanup_confirmed, _LOCAL_CLEANUP)
            deadline = min(self._deadline, monotonic() + 3)
            self._reap_guest(deadline)
            self._check(deadline)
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

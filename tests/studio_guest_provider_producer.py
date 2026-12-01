"""Fixture-only admission to the receipt driver; no engine or staging backend."""

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import signal
import subprocess
from threading import current_thread
from time import monotonic
from types import SimpleNamespace

from oc_box import opencode_v2_io, web_named_protocol
from oc_box import web_studio_guest_prepared_carrier as prepared_carrier
from oc_box import web_studio_guest_prepared_supervisor as prepared_supervisor
from oc_box.web_studio_guest_owner import GuestOwnerIdentity
from oc_box.web_studio_guest_resident_producer import HeldResidentOwner
from studio_guest_provider_driver import GuestProviderDriver
from studio_prepared_provider_policy import FIXTURE_CONTENT_SHA256, fixture_content


# Exact reviewed Git bytes of tests/studio_fixture_provider.py. A new provider
# revision needs a fresh review and the same digest in the caller's source pin.
_SOURCE_SHA256 = "8abb34947a052bfcfa6cece6a04ca300095cfa66f95062edeb209a43f3306fab"
_SOURCE_LIMIT = 64 * 1024
_WORKDIR = "/tmp/oc-box-studio-guest-provider"
_SCRIPT = _WORKDIR + "/studio_fixture_provider.py"
_OBSERVE_SECONDS = 3
_SPAWN_SECONDS = 5


@dataclass(frozen=True, slots=True, repr=False)
class GuestProviderObservation:
    """Trusted, normalized observation of the original run and private stage.

    The producer checks values, not the observer's implementation. Empty
    binding/port tuples and credential_free=True require positive inspection,
    not defaults when data is missing. The file stamp is (device, inode,
    ctime_ns) from a checked, unchanged private regular-file read at stage_path.
    """

    container_id: str
    started_at: str
    status: str
    running: bool
    paused: bool
    restarting: bool
    network_mode: str
    publish_all: bool
    port_bindings: tuple
    published_ports: tuple
    credential_free: bool
    stage_path: str
    stage_stamp: tuple
    stage_bytes: bytes
    # Prepared-only: SHA-256 observed from the exact native child's effective
    # OPENCODE_CONFIG_CONTENT, not the config the fixture intended to pass.
    native_config_sha256: str | None = None


class ProviderAdmissionError(ValueError):
    """Fixed fixture errors only; never expose callback or inspect details."""


_REFUSED = "Studio guest provider admission was refused."
_UNCERTAIN = "Studio guest provider launch or local cleanup could not be verified."


def _require(condition):
    if not condition:
        raise ProviderAdmissionError(_REFUSED)


def _before(deadline):
    _require(monotonic() < deadline)


def _stage(seen, original, config_sha256):
    _require(
        type(seen) is GuestProviderObservation
        and type(seen.container_id) is str
        and seen.container_id == original.container_id
        and type(seen.started_at) is str
        and seen.started_at == original.started_at
        and type(seen.status) is str
        and seen.status == "running"
        and seen.running is True
        and seen.paused is False
        and seen.restarting is False
        and type(seen.network_mode) is str
        and seen.network_mode == "none"
        and seen.publish_all is False
        and type(seen.port_bindings) is tuple
        and not seen.port_bindings
        and type(seen.published_ports) is tuple
        and not seen.published_ports
        and seen.credential_free is True
        and type(seen.stage_path) is str
        and seen.stage_path == _SCRIPT
        and type(stamp := seen.stage_stamp) is tuple
        and len(stamp) == 3
        and all(type(value) is int and value >= 0 for value in stamp)
        and stamp[1] > 0
        and stamp[2] > 0
        and type(data := seen.stage_bytes) is bytes
        and 0 < len(data) <= _SOURCE_LIMIT
        and hashlib.sha256(data).hexdigest() == _SOURCE_SHA256
        and (
            config_sha256 is None
            or (
                type(seen.native_config_sha256) is str
                and seen.native_config_sha256 == config_sha256
            )
        )
    )
    return stamp


@contextmanager
def permit_prepared_provider(retained, *, source_sha256, image_id, observe_guest):
    """Request the fixed overlay for one original start inside this context.

    The trusted, bounded startup observer takes the full container ID and
    absolute deadline, plus the pinned `engine` and `env` as keyword arguments.
    Before native exists it verifies the clean synthetic image, private store,
    mounts, auth/config and staged file; it must not start a provider or leave
    an observation process running. The live observer remains independent.
    """
    _require(
        type(source_sha256) is str
        and source_sha256 == _SOURCE_SHA256
        and callable(observe_guest)
    )
    fixture_content_verified = fixture_content(
        prepared_supervisor._environment(
            # The fixed policy is independent of selectors; no real paths.
            SimpleNamespace(cwd="/synthetic/project", home="/synthetic/home"),
            None,
        )["OPENCODE_CONFIG_CONTENT"]
    )
    _require(fixture_content_verified == prepared_supervisor._fixture_content())

    def observe(target, deadline, **execution):
        until = min(deadline, monotonic() + _OBSERVE_SECONDS)
        _before(until)
        seen = observe_guest(target.container_id, until, **execution)
        stamp = _stage(seen, target, None)
        _require(seen.native_config_sha256 is None)
        _before(until)
        return stamp

    with prepared_carrier._permit_fixture_provider(
        retained, image_id=image_id, observe=observe
    ):
        yield


class GuestProviderAttempt:
    """One local fixture attempt bound to the exact original owner identity.

    There are no default callbacks. The external fixture would have to supply
    trusted, deadline-aware callbacks over its verified private store:

    * current_owner(until) returns the same host-held GuestOwnerIdentity object,
      not a copy or evidence reconstructed from a native or browser reply.
    * observe_guest(container_id, until) checks that full ID in the same store
      and reads the already staged provider at the fixed path. Its credential
      witness must cover the fixture's image, mounts, copied auth/config and
      effective launch/forwarding environment, not just a token-name scan.
    * spawn(argv, deadline=until, **pipes) accepts only this fixed plan, uses the
      same verified engine/store selectors, and hands over only its original
      direct Popen and pipes. It must not inherit ambient or forward workspace
      credentials, substitute another target, or retry on uncertainty.
    * verify_send(owner, until) is the driver's independent native turn witness
      against the pinned owner, not a provider receipt or browser reply.

    All callbacks must implement their own bounded I/O; deadline checks here
    reject late evidence but cannot interrupt a blocking callback.
    """

    def __init__(
        self,
        owner,
        *,
        source_sha256,
        deadline,
        current_owner,
        observe_guest,
        spawn,
        verify_send,
    ):
        now = monotonic()
        match = web_named_protocol._match
        _require(
            type(owner) is GuestOwnerIdentity
            and match(web_named_protocol._HEX32, owner.workspace_id)
            and match(web_named_protocol._HEX32, owner.generation)
            and match(web_named_protocol._HEX64, owner.container_id)
            and match(web_named_protocol._STARTED, owner.started_at)
            and type(owner.version) is str
            and owner.version == opencode_v2_io.GUEST_OWNER_VERSION
            and type(source_sha256) is str
            and source_sha256 == _SOURCE_SHA256
            and type(deadline) in (int, float)
            and now < deadline <= now + 90
            and all(map(callable, (current_owner, observe_guest, spawn, verify_send)))
        )
        self._owner, self._deadline = owner, deadline
        self._current_owner, self._observe_guest = current_owner, observe_guest
        self._spawn, self._verify_send = spawn, verify_send
        self._thread = current_thread()
        self._stamp = self._driver = None
        self._spent = self._lost = False
        self._native_config_sha256 = None
        self._prepared_claim = None

    @classmethod
    def for_prepared(
        cls, resident, *, source_sha256, deadline, observe_guest, spawn, verify_send
    ):
        """Bind one provider to the original prepared resident, after readiness.

        The fixture's observer independently attests isolation, absence of
        credentials, staged bytes and the *effective* native config digest.
        This does not install the overlay. A resident using the ordinary
        deny-all config cannot start the provider through this binding.
        `spawn` gets only the fixed command on the pinned local engine, with
        the original engine environment and explicit cwd.
        """
        _require(
            type(resident) is HeldResidentOwner
            and type(resident.custody) is prepared_carrier.Custody
            and resident._control_withheld()
            and all(map(callable, (observe_guest, spawn, verify_send)))
        )
        producer = resident._producer
        held = resident.custody._held
        plan = producer._plan
        identity = resident.identity
        startup = getattr(resident.custody, "_fixture", None)
        _require(
            held._owner is producer
            and producer._engine is not None
            and type(startup) is prepared_carrier._FixtureStartup
            and startup._held is held
            and startup._stamp is not None
        )

        def current(until):
            _require(resident._control_withheld() and producer._plan is plan)
            resident.run.check_live_borrow(identity, deadline=until)
            _require(producer._active(until) is identity)
            resident.run.check_live_borrow(identity, deadline=until)
            _require(resident._control_withheld())
            return identity

        def spawn_pinned(argv, *, deadline, **pipes):
            _require(current(deadline) is identity)
            engine = producer._engine()
            _before(deadline)
            return spawn(
                (
                    *engine,
                    *argv[1:6],
                    "/usr/bin/env",
                    "-i",
                    "PATH=/usr/bin:/bin",
                    *argv[6:],
                ),
                cwd="/",
                env=dict(plan.engine_environment),
                deadline=deadline,
                **pipes,
            )

        try:
            baseline = prepared_supervisor._environment(held._scope, None)[
                "OPENCODE_CONFIG_CONTENT"
            ]
            _require(
                fixture_content(baseline) == prepared_supervisor._fixture_content()
            )
        except (ValueError, KeyError, TypeError):
            raise ProviderAdmissionError(_REFUSED) from None
        attempt = cls(
            identity,
            source_sha256=source_sha256,
            deadline=deadline,
            current_owner=current,
            observe_guest=observe_guest,
            spawn=spawn_pinned,
            verify_send=verify_send,
        )
        attempt._native_config_sha256 = FIXTURE_CONTENT_SHA256
        attempt._stamp = startup._stamp
        # A refusal does not authorize another provider on this held resident.
        claim = object()
        _require(vars(producer).setdefault("_fixture_provider_attempt", claim) is claim)
        attempt._prepared_claim = (resident, claim)
        return attempt

    def owns_prepared_driver(self, resident, driver, verify_send):
        """Check already-transferred custody without acquiring another claim."""
        return (
            current_thread() is self._thread
            and self._prepared_claim is not None
            and self._prepared_claim[0] is resident
            and vars(resident._producer).get("_fixture_provider_attempt")
            is self._prepared_claim[1]
            and resident.identity is self._owner
            and self._spent
            and not self._lost
            and type(driver) is GuestProviderDriver
            and self._driver is driver
            and self._verify_send is verify_send
        )

    @property
    def cleanup_confirmed(self):
        """Only verified local child/pipe cleanup after an acquired handoff."""
        return self._driver is not None and self._driver.cleanup_confirmed

    def _current(self, deadline):
        verified = False
        until = min(deadline, self._deadline, monotonic() + _OBSERVE_SECONDS)
        try:
            _require(not self._lost and current_thread() is self._thread)
            _before(until)
            _require(self._current_owner(until) is self._owner)
            _before(until)
            seen = self._observe_guest(self._owner.container_id, until)
            _before(until)
            stamp = _stage(seen, self._owner, self._native_config_sha256)
            _require(self._stamp is None or stamp == self._stamp)
            _before(until)
            _require(self._current_owner(until) is self._owner)
            _before(until)
            self._stamp = stamp
            verified = True
            return True
        except Exception:
            return False
        finally:
            if not verified:
                self._lost = True

    def bind(self):
        """Make at most one spawn request, then give exclusive I/O to the driver."""
        _require(current_thread() is self._thread and not self._spent)
        self._spent = True
        _require(signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL)
        _require(self._current(self._deadline))
        until = min(self._deadline, monotonic() + _SPAWN_SECONDS)
        _before(until)
        argv = (
            "podman",
            "exec",
            "-i",
            "--workdir",
            _WORKDIR,
            self._owner.container_id,
            "/usr/bin/python3",
            "-I",
            "-S",
            "-B",
            _SCRIPT,
        )
        try:
            child = self._spawn(
                argv,
                deadline=until,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                bufsize=0,
                close_fds=True,
                shell=False,
                text=False,
            )
            now = monotonic()
            late = now >= until
            self._driver = GuestProviderDriver(
                child,
                # Already late: acquire compatible pipes for cancellation only.
                deadline=now + 1 if late else self._deadline,
                current=self._current,
                verify_send=lambda deadline: self._verify_send(self._owner, deadline),
            )
            _require(not late and self._current(self._deadline))
        except KeyboardInterrupt:
            if self._driver is not None:
                self._driver.cancel()
            raise
        except Exception:
            cleaned = self._driver is not None and self._driver.cancel()
            raise ProviderAdmissionError(_REFUSED if cleaned else _UNCERTAIN) from None
        return self._driver

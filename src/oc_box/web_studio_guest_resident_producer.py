"""Unserved original-owner producer for a separately verified resident carrier."""

from contextlib import contextmanager, ExitStack
from dataclasses import dataclass, field, replace
import os
from pathlib import Path
import secrets
import shutil
import signal
import stat
import subprocess
from threading import Lock, current_thread, main_thread
from time import monotonic
from types import MappingProxyType
from typing import Callable

if __package__:
    from . import entrypoint_migration as migration
    from . import (
        runtime_safeguard,
        web_named_protocol,
        workspace_control,
        workspace_podman,
        workspace_service,
    )
    from . import web_studio_guest_durable_fence as fence
    from . import web_studio_guest_native_host as host
    from . import web_studio_guest_prepared_profile as prepared
    from .history_recovery import passive_workspace_mounts
    from .web_studio_guest_owner import GuestOwnerError, GuestOwnerProof
else:
    import entrypoint_migration as migration
    import runtime_safeguard
    import web_named_protocol
    import workspace_control
    import workspace_podman
    import workspace_service
    import web_studio_guest_durable_fence as fence
    import web_studio_guest_native_host as host
    import web_studio_guest_prepared_profile as prepared
    from history_recovery import passive_workspace_mounts
    from web_studio_guest_owner import GuestOwnerError, GuestOwnerProof


def _require(ok):
    if not ok:
        raise GuestOwnerError()


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _EnginePin:
    environment: tuple[tuple[str, str], ...]
    _prefix: Callable[[], tuple[str, str]]

    def __call__(self):
        return self._prefix()


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _PreparedHomeBinding:
    """Keep the original named home and its host directory through boot."""

    volume: tuple[str, str, str]
    directory: workspace_podman._Pin

    def check(self, volume):
        _require(
            volume == self.volume
            and type(self.directory) is workspace_podman._Pin
            and self.directory.directory is True
            and self.directory.path == self.volume[1]
        )
        self.directory.recheck()


@contextmanager
def _pin_engine(environment):
    """Keep the original local Podman executable for the carrier and its borrows."""
    environment = tuple(sorted(dict(environment).items()))
    found = shutil.which("podman", path=dict(environment).get("PATH", os.defpath))
    _require(found is not None)
    path = Path(found).resolve(strict=True)
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    held = True
    try:
        info = os.fstat(fd)
        stamp = runtime_safeguard._signature(info)
        pid = os.getpid()
        _require(
            stat.S_ISREG(info.st_mode)
            and not info.st_mode & (stat.S_ISUID | stat.S_ISGID | 0o022)
            and info.st_mode & 0o111
            and os.pread(fd, 4, 0) == b"\x7fELF"
        )

        def prefix():
            _require(
                held
                and os.getpid() == pid
                and runtime_safeguard._signature(os.fstat(fd)) == stamp
            )
            return (f"/proc/{pid}/fd/{fd}", "--remote=false")

        yield _EnginePin(environment, prefix)
    finally:
        held = False
        os.close(fd)


@dataclass(frozen=True, slots=True, repr=False)
class ResidentExecPlan:
    target: fence.RunningGuest
    workdir: str
    native_binary: str
    engine_environment: tuple[tuple[str, str], ...]
    seal: bytes
    native_send_review: prepared.NativeSendReview | None = None


@dataclass(frozen=True, slots=True, repr=False)
class ResidentCarrier:
    """Trusted bridge, not an argv/source hook.

    `current` independently verifies the approved resident carrier on this
    exact runtime and returns the same plan. `spawn` uses only that fixed
    carrier, including its independent startup/retirement witnesses, and
    registers the original direct exec before returning. It must itself
    retain any partial spawn it cannot register; no legacy exec is eligible.
    Registration transfers exclusive IO and wait custody; `current` must
    work without polling or reaping, even after expected exec exit.
    The fixed authority protocol requires `authority_wire`; older unserved
    holders with their own witnesses do not negotiate or fall back to it.
    No installed launcher supplies this bridge yet.
    """

    current: Callable[[ResidentExecPlan, float], ResidentExecPlan | None]
    spawn: Callable[[ResidentExecPlan, float, Callable[[subprocess.Popen], None]], None]
    authority_wire: bool = False


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class HeldResidentOwner:
    """Original resident custody, not a connection or a legacy Owner child."""

    ready: host.Ready
    run: fence._HeldRun
    custody: host.ResidentExecCustody
    _producer: "ResidentOwnerProducer | None" = None
    _terminal_claim: Lock = field(default_factory=Lock, init=False)

    @property
    def identity(self):
        return self.ready.identity

    @property
    def native_send_review(self):
        """The review granted on this exact custody, not permission to Send."""
        producer = self._producer
        if producer is None:
            return None
        review = producer._plan.native_send_review
        if (
            type(review) is prepared.NativeSendReview
            and self._same_custody()
            and self.custody._result is None
            and getattr(self.custody, "_native_send_granted", None) is review
            and self.custody._held._scope.native_send_review is review
        ):
            return review
        return None

    @property
    def stop_token(self):
        return self._producer._baseline

    @property
    def owner(self):
        return self._producer._owner

    @property
    def data(self):
        return self._producer._proof.data

    def pinned_data(self):
        return self._producer._proof.pinned_data()

    def _in_original_scope(self):
        producer = self._producer
        return (
            producer is not None
            and producer._foreground()
            and workspace_service._original_lifecycle_context()
            and self._same_custody()
        )

    def _same_custody(self):
        producer = self._producer
        return (
            producer is not None
            and producer._prepared_owner is self
            and producer._ready is self.ready is self.custody._ready
            and producer._run is self.run is self.custody._run
            and producer._custody is self.custody
            and producer._child is self.custody._child
            and producer._plan is self.custody._scope
            and self.run._identity is self.identity
        )

    def _control_withheld(self):
        return self._in_original_scope() and (
            self._producer._owner._guest_control_withheld(self._producer._proof)
        )

    def _reserve_gateway(self, gateway):
        """One private handoff; do not populate any ordinary Owner slots."""
        if not self._control_withheld() or self._producer._managed_gateway is not None:
            return False
        self._producer._managed_gateway = gateway
        return True

    def _review_gateway_arm(self, gateway, *, deadline):
        """Re-observe the pre-spawn arm, never reconstruct or arm it twice.

        This witnesses the original *carrier* exec, not continuous liveness of
        the native listener inside it. It grants no browser or engine worker.
        """
        _require(
            self._control_withheld() and self._producer._managed_gateway is gateway
        )
        self.run.review_active(self.identity, deadline=deadline)
        _require(self._control_withheld())
        self._producer._reviewed_gateway = gateway
        return self.run

    def _borrow(self, gateway, identity, deadline, *, inspect=False):
        """Check only the exact, pre-reviewed owner on the original Gateway."""
        state = self._producer
        _require(
            state is not None
            and state._managed_gateway is state._reviewed_gateway is gateway
            and self._same_custody()
            and identity is self.identity
            and state._engine is not None
        )
        check_until = min(deadline, monotonic() + fence._MAX_SECONDS)
        self.run.check_live_borrow(identity, deadline=check_until)
        state._local(foreground=False)
        self.custody._observe_borrow(self.ready, check_until)
        state._engine()
        if inspect:
            held = self.custody._held
            held._pins.check_roots(check_until)
            _require(
                state._prepared_mounts(check_until, initial=False, foreground=False)
                == held._mounts
            )
            check_until = min(deadline, monotonic() + fence._MAX_SECONDS)
            self.run.check_live_borrow(identity, deadline=check_until)
            self.custody._observe_borrow(self.ready, check_until)
        return identity


class _PreparedWorkspace:
    """Keep the original host pins until an independent carrier can adopt."""

    def __init__(self, owner, mounts, pins):
        self._owner, self._mounts, self._pins = owner, mounts, pins
        self._current = True
        self._approved_init = None
        self._provider_review = None
        plan = owner._plan
        run = plan.target
        signature, _ = mounts
        self._scope = prepared.PreparedScope(
            (run.workspace_id, run.container_id, run.started_at, run.generation),
            plan.seal,
            signature[1],
            signature[3],
            pins.evidence,
            plan.native_send_review,
        )

    def current(self, deadline):
        _require(self._current and self._owner._foreground())
        self._current = False  # Refusal and interruption are sticky.
        try:
            self._owner._local()
            self._pins.check(deadline)
            _require(self._owner._prepared_mounts(deadline) == self._mounts)
        except Exception:
            raise GuestOwnerError() from None
        self._current = True
        return self._scope

    def runtime(self, deadline):
        """Witness the same captured generation/roots, not mutable DB bytes."""
        _require(self._current and self._owner._foreground())
        self._current = False
        self._owner._local()
        self._pins.check_roots(deadline)
        _require(self._owner._prepared_mounts(deadline, initial=False) == self._mounts)
        self._current = True
        return self._owner._plan


class ResidentOwnerProducer:
    """One already-running owner attempt, outside Owner's ordinary unwind."""

    def __init__(self, proof):
        _require(type(proof) is GuestOwnerProof and proof._in_original_scope())
        self._proof, self._owner, self._box = proof, proof.owner, proof.owner.box
        self._path, self._baseline = self._owner.path, proof.stop_token
        self._held = workspace_service.LIFECYCLE_LOCK.get()
        self._thread, self._pid = current_thread(), os.getpid()
        instance, started = proof._run
        self._plan = ResidentExecPlan(
            fence.RunningGuest(proof.data["id"], instance, started, proof._generation),
            self._box.container_project(proof.data),
            self._box.CONTAINER_OPENCODE,
            tuple(sorted(proof._engine_env.items())),
            secrets.token_bytes(16),
        )
        self._carrier = self._child = self._custody = self._ready = self._run = None
        self._attempted = self._claimed = self._registering = False
        self._prepared_requested = False
        self._startup = self._boot_mounts = None
        self._boot_home = None
        self._prepared_resources = None
        self._floor_host = None
        self._prepared_owner = self._managed_gateway = None
        self._reviewed_gateway = self._engine = None
        self._gateway_connection = None

    @property
    def retained_exec(self):
        """Original captured child, including an unconfirmed spawn; never a lease."""
        return self._child

    def _foreground(self):
        return (
            current_thread() is self._thread
            and os.getpid() == self._pid
            and workspace_service.LIFECYCLE_LOCK.get() is self._held
            and self._proof._in_original_scope()
        )

    def _local(self, *, foreground=True):
        owner, proof, plan = self._owner, self._proof, self._plan
        live = workspace_service.live_connection() if foreground else None
        _require(
            (not foreground or self._foreground())
            and proof.owner is owner
            and owner.path == self._path
            and owner.box is self._box
            and owner._guest_stop_token == proof.stop_token == self._baseline
            and owner._named_stop_token is None
            and owner._guest_proof is (proof if self._claimed else None)
            and proof._resident_claimed is self._claimed
            and proof._run == (plan.target.container_id, plan.target.started_at)
            and proof._generation == plan.target.generation
            and not proof._gateway_claimed
            and proof._identity is None
            and proof._child is None
            and owner.child is None
            and owner.listener is None
            and not (owner.ready or owner.bound or owner.closing or owner.clients)
            and not owner.address.exists()
            and not owner.address.is_symlink()
            and owner._guest_control_withheld(proof) is self._claimed
            and (live is None or live.get("workspace") != plan.target.workspace_id)
            and self._box.container_project(proof.data) == plan.workdir
            and self._box.CONTAINER_OPENCODE == plan.native_binary
            and tuple(sorted(proof._engine_env.items())) == plan.engine_environment
            and not proof.data.get("restore_incomplete")
            and (not foreground or runtime_safeguard.current() is None)
            and (
                not migration.durable_registry(proof.data)
                and runtime_safeguard.load(self._box, self._path) is None
                if proof._engine is None
                else self._engine is proof._engine
            )
        )
        proof._check_local()
        if proof._floor is not None:
            _require(
                self._floor_host is not None
                and self._floor_host.digest == proof._floor.digest
            )
            self._floor_host.command(self._box)

    def _runtime_current(self, deadline, *, prepared_mounts=False, foreground=True):
        fence._remaining(deadline)
        self._local(foreground=foreground)
        engine = self._engine() if self._engine is not None else None
        observed = web_named_protocol._running_instance(
            self._box,
            self._proof.data,
            self._plan.target.container_id,
            env=dict(self._plan.engine_environment),
            require_passive=True,
            deadline=deadline,
            prepared_mounts=prepared_mounts,
            engine=engine,
        )
        _require(
            observed[:2]
            == (self._plan.target.container_id, self._plan.target.started_at)
        )
        _require(self._engine is None or self._engine() == engine)
        self._local(foreground=foreground)
        fence._remaining(deadline)
        return observed[2] if prepared_mounts else self._plan

    def _prepared_mounts(self, deadline, *, initial=True, foreground=True):
        _require(self._prepared_requested and (not foreground or self._foreground()))
        if initial:
            _require(foreground and not self._attempted)
            if self._startup is None:
                observation = fence.lookup(self._path, self._plan.target.workspace_id)
                _require(
                    observation.status is fence.Status.ABSENT
                    and not observation.stop_requested
                )
            else:
                self._startup.check(deadline=deadline)
        signature = self._runtime_current(
            deadline, prepared_mounts=True, foreground=foreground
        )
        _require(self._boot_mounts is None or signature == self._boot_mounts)
        volume = web_named_protocol._prepared_home(
            self._box,
            self._proof.data,
            signature[2],
            env=dict(self._plan.engine_environment),
            deadline=deadline,
            engine=self._engine() if self._engine is not None else None,
        )
        if self._boot_home is not None:
            self._boot_home.check(volume)
        if self._proof._floor is not None:
            _require(
                migration.volume_stamp(signature[2])
                == self._proof.data[migration.RECEIPT]["volume"]
            )
        self._local(foreground=foreground)
        fence._remaining(deadline)
        return signature, volume

    def _verify_converted_mounts(self, mounts, deadline):
        """Check the converted-resource predicates on the same local engine."""
        proof, plan = self._proof, self._plan
        engine, env = self._engine(), dict(plan.engine_environment)
        target, started = proof._run
        info = web_named_protocol._inspect_one(
            self._box, "container", target, env=env, engine=engine, deadline=deadline
        )
        volume = web_named_protocol._inspect_one(
            self._box,
            "volume",
            proof._floor.volume,
            env=env,
            engine=engine,
            deadline=deadline,
        )
        _require(
            target == proof._floor.container == info.get("Id")
            and info.get("Name") == proof.data["container"]
            and migration.running_replacement(info)
            and info["State"]["StartedAt"] == started
            and migration.no_copy_binding(proof.data, info)
            and passive_workspace_mounts(self._box, proof.data, info) == mounts
            and volume.get("Name") == proof._floor.volume
            and volume.get("Mountpoint") == mounts[2]
            and volume.get("Driver") == "local"
            and not volume.get("Options")
            and volume["Labels"].get(self._box.LABEL) == proof.data["id"]
            and migration.initialized_volume(volume)
            and migration.volume_stamp(mounts[2])
            == proof.data[migration.RECEIPT]["volume"]
            and self._engine() == engine
        )

    def _open_prepared(self, stack, deadline):
        _require(
            not self._attempted and not self._prepared_requested and self._foreground()
        )
        self._prepared_requested = True
        try:
            _require(workspace_service.live_connection() is None)
            mounts = self._prepared_mounts(deadline)
            signature, _ = mounts
            if self._proof._floor is not None:
                self._verify_converted_mounts(signature, deadline)
            prepared._locations(signature[1], signature[3], guest=True)
            pins = stack.enter_context(
                prepared.pin(signature[0], signature[2], deadline=deadline)
            )
            if self._boot_home is not None:
                # The prepared capture must adopt the original stopped root,
                # even if the engine still reports the same name and path.
                home = (*pins.evidence.roots[1][:2], pins._mounts[1])
                _require(home == self._boot_home.directory.stamp[:3])
            held = _PreparedWorkspace(self, mounts, pins)
            held.current(deadline)
            return held
        except (OSError, ValueError, TypeError, KeyError):
            raise GuestOwnerError() from None

    @contextmanager
    def prepare_workspace(self, *, deadline):
        """One read-only prepared path, never retried as a fresh store."""
        _require(self._proof._engine is None)
        with ExitStack() as stack:
            held = self._open_prepared(stack, deadline)
            try:
                yield held
            finally:
                held._current = False

    def _current(self, deadline):
        plan = self._runtime_current(deadline)
        _require(self._carrier.current(plan, deadline) is plan)
        self._local()
        fence._remaining(deadline)
        return plan

    def _active(self, deadline):
        # Custody's witness is _current, never GuestOwnerProof.current/poll.
        self._custody._check_outer(deadline)
        _require(
            self._custody._ready is self._ready
            and self._custody._result is None
            and self._custody._wait(peek=True) is None
            and not self._custody._readable.poll(0)
        )
        return self._ready.identity

    def _retain(self, child):
        _require(self._registering and self._foreground() and self._child is None)
        _require(type(child) is subprocess.Popen)
        # Retain first, even if the carrier subsequently refuses or times out.
        self._child = child

    def start_prepared(
        self,
        *,
        deadline,
        require_graceful_stop=False,
        approved_init=None,
        startup=None,
        boot_mounts=None,
        boot_home=None,
        boot_init=None,
        boot_measured=None,
        boot_crun_root=None,
        native_send_review=None,
        terminal_root=None,
        _provider_review=None,
    ):
        """Caller must retain this producer, the lock, and any supplied engine pin.

        A missing result after an attempted spawn is not release permission.
        """
        if (
            self._attempted
            or self._prepared_requested
            or type(require_graceful_stop) is not bool
            or (
                (approved_init is not None or boot_init is not None)
                and not require_graceful_stop
            )
            or (self._proof._engine is not None and not require_graceful_stop)
            or (
                native_send_review is not None
                and (
                    type(native_send_review) is not prepared.NativeSendReview
                    or self._proof._engine is None
                    or _provider_review is not None
                )
            )
            or (
                terminal_root is not None
                and (
                    type(native_send_review) is not prepared.NativeSendReview
                    or native_send_review.root != terminal_root
                    or not require_graceful_stop
                )
            )
            or (
                self._proof._engine is not None
                and (
                    type(startup) is not fence._StartupReservation
                    or type(boot_mounts) is not tuple
                    or len(boot_mounts) != 4
                    or type(boot_home) is not _PreparedHomeBinding
                    or boot_init is None
                )
            )
            or (
                self._proof._engine is None
                and (
                    startup is not None
                    or boot_mounts is not None
                    or boot_home is not None
                    or boot_init is not None
                    or boot_measured is not None
                    or boot_crun_root is not None
                )
            )
            or ((boot_measured is None) != (boot_crun_root is None))
            or not self._foreground()
            or not workspace_service._original_lifecycle_context()
            or current_thread() is not main_thread()
        ):
            return None
        self._startup, self._boot_mounts, self._boot_home = (
            startup,
            boot_mounts,
            boot_home,
        )
        if native_send_review is not None:
            self._plan = replace(self._plan, native_send_review=native_send_review)
        if __package__:
            from . import web_studio_guest_prepared_carrier as carrier
        else:
            import web_studio_guest_prepared_carrier as carrier
        resources = self._prepared_resources = ExitStack()
        spawn_unconfirmed = False
        interrupted = False

        def defer_interrupt(*_):
            nonlocal interrupted
            interrupted = True

        try:
            # The installed caller supplies its original exact passive-start pin.
            # Never resolve Podman again on that path, even if the new lookup
            # would report the same container ID.
            self._engine = self._proof._engine
            if self._engine is None:
                self._engine = resources.enter_context(
                    _pin_engine(self._plan.engine_environment)
                )
            if self._proof._floor is not None:
                fence._remaining(deadline)
                self._floor_host = resources.enter_context(
                    runtime_safeguard.pinned_host(self._box)
                )
                _require(self._floor_host.digest == self._proof._floor.digest)
            held = self._open_prepared(resources, deadline)
            if _provider_review is not None:
                # Private composition only. Pin the independently reviewed
                # bytes on this exact stage before the one native attempt.
                # This cannot change the prepared carrier's provider policy.
                if __package__:
                    from . import web_studio_provider_endpoint as endpoint
                else:
                    import web_studio_provider_endpoint as endpoint

                _require(type(_provider_review) is endpoint._ApprovedProfile)
                held._provider_review = resources.enter_context(
                    endpoint.pin_prestart_review(
                        held,
                        approved_profile_digest=_provider_review.profile_digest,
                        approved_native_digest=_provider_review.native_digest,
                        deadline=min(deadline, monotonic() + endpoint._WINDOW),
                    )
                )
            if require_graceful_stop:
                if __package__:
                    from . import web_studio_guest_passive_stop as passive
                else:
                    import web_studio_guest_passive_stop as passive

                passive.require_graceful_init(
                    held,
                    deadline=deadline,
                    approved_init=approved_init,
                    held_init=boot_init,
                )
            protected_scope = None
            if terminal_root is not None:
                review_deadline = max(deadline, monotonic() + 28.0)
                reviewed_terminal = carrier._review_terminal_intent(
                    held, terminal_root, deadline=review_deadline
                )
                if reviewed_terminal is None:
                    _require(
                        getattr(self._owner, "_terminal_review_declined", None)
                        is held._scope
                    )
                else:
                    _require(
                        boot_measured is not None
                        and boot_crun_root is not None
                        and boot_init is not None
                        and approved_init is not None
                    )
                    protected_scope = reviewed_terminal
                deadline = monotonic() + min(fence._MAX_SECONDS, 8)
            # Refuse known pending work before any durable effect. The
            # exact native-spawn grant repeats this check after scope delivery.
            carrier.work.prove(held._pins, deadline)
            candidate = (
                None
                if protected_scope is not None
                else carrier.build(held, deadline=deadline)
            )
            self._attempted = True
            self._proof._claim_resident()
            self._claimed = True
            _require(self._owner._guest_control_withheld(self._proof))
            target = self._plan.target
            self._run = fence.arm(
                self._path,
                target,
                baseline=self._baseline,
                verify_running=lambda until: (
                    target if held.runtime(until) is self._plan else None
                ),
                current=self._active,
                deadline=deadline,
                startup=startup,
            )
            with workspace_control.admission(
                self._path, timeout=min(2.0, fence._remaining(deadline))
            ):
                held._pins.check(deadline)
                _require(held.runtime(deadline) is self._plan)
                if boot_init is not None:
                    boot_init.current()
                self._run.check_exec_custody(deadline=deadline)
                old_handler = signal.signal(signal.SIGINT, defer_interrupt)
                try:
                    if interrupted:
                        raise KeyboardInterrupt
                    spawn_unconfirmed = True
                    if protected_scope is not None:
                        if __package__:
                            from . import web_studio_guest_terminal_issuer as issuer
                        else:
                            import web_studio_guest_terminal_issuer as issuer

                        held._scope = protected_scope

                        def retain_child(proc):
                            self._child = proc

                        self._child, candidate = issuer.start_protected_issuer(
                            engine_prefix=self._engine(),
                            engine_env=self._plan.engine_environment,
                            scope=protected_scope,
                            boot_init=boot_init,
                            measured_oci=boot_measured,
                            approved_init=approved_init,
                            crun_root=boot_crun_root,
                            resources=resources,
                            deadline=monotonic() + 25.0,
                            on_spawn=retain_child,
                        )
                    else:
                        self._child = subprocess.Popen(
                            candidate.argv,
                            env=dict(candidate.environment),
                            stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL,
                            bufsize=0,
                            cwd="/",
                        )
                finally:
                    signal.signal(signal.SIGINT, old_handler)
                if interrupted:
                    raise KeyboardInterrupt
                self._custody = carrier.Custody(self, held, candidate)
            ready_deadline = (
                max(deadline, monotonic() + 25.0)
                if protected_scope is not None or deadline - monotonic() >= 2.0
                else deadline
            )
            self._ready = self._custody.ready(deadline=ready_deadline)
            _require(type(self._ready) is host.Ready)
            channel = None
            if protected_scope is not None:
                if __package__:
                    from . import web_studio_guest_terminal_loan as terminal_loan
                else:
                    import web_studio_guest_terminal_loan as terminal_loan

                channel = terminal_loan.OwnerSocketClient(
                    candidate.host_loan,
                    pid=candidate.sibling_pid,
                    pidfd=candidate.sibling_pidfd,
                    uid=os.getuid(),
                    gid=os.getgid(),
                    seal=self._plan.seal,
                    port=host.named_native_port(self._ready.identity.endpoint),
                    deadline=monotonic() + terminal_loan._WINDOW,
                )
            active_deadline = (
                monotonic() + min(fence._MAX_SECONDS, 8)
                if ready_deadline > deadline
                else deadline
            )
            self._run.review_active(self._ready.identity, deadline=active_deadline)
            if channel is not None:
                self._custody.hold_terminal_socket_client(channel)
            _require(self._owner._guest_control_withheld(self._proof))
            self._gateway_connection = MappingProxyType(
                {"url": self._ready.identity.endpoint}
            )
            self._prepared_owner = HeldResidentOwner(
                self._ready, self._run, self._custody, self
            )
        except KeyboardInterrupt:
            if startup is not None:
                raise
            return None
        except Exception:
            return None  # No replay, process cleanup, EOF or fallback.
        finally:
            if not spawn_unconfirmed:
                resources.close()
        return self._prepared_owner

    def start(self, carrier, *, deadline):
        """Arm, admit one exact spawn, and seal the resident readiness."""
        if (
            self._attempted
            or self._prepared_requested
            or self._proof._engine is not None
            or not self._foreground()
        ):
            return None
        self._attempted = True
        if (
            type(carrier) is not ResidentCarrier
            or not callable(carrier.current)
            or not callable(carrier.spawn)
            or type(carrier.authority_wire) is not bool
            or type(deadline) not in (int, float)
        ):
            return None
        self._carrier = carrier
        try:
            self._current(deadline)
            self._proof._claim_resident()
            self._claimed = True
            target = self._plan.target
            self._run = fence.arm(
                self._path,
                target,
                baseline=self._baseline,
                verify_running=lambda until: (
                    target if self._current(until) is self._plan else None
                ),
                current=self._active,
                deadline=deadline,
            )
            with workspace_control.admission(
                self._path, timeout=min(2.0, fence._remaining(deadline))
            ):
                self._current(deadline)
                self._run.check_exec_custody(deadline=deadline)
                self._registering = True
                try:
                    carrier.spawn(self._plan, deadline, self._retain)
                finally:
                    self._registering = False  # Do not unwind any process or IO.
                _require(self._child is not None)
                self._custody = host.ResidentExecCustody(
                    self._child,
                    original_pid=self._child.pid,
                    seal=self._plan.seal,
                    run=self._run,
                    scope=self._plan,
                    current=self._current,
                    authority_wire=carrier.authority_wire,
                )
            self._ready = self._custody.ready(deadline=deadline)
            _require(type(self._ready) is host.Ready)
            self._run.review_active(self._ready.identity, deadline=deadline)
        except (KeyboardInterrupt, Exception):
            return None  # Keep the original proof, arm, and every acquired handle.
        return HeldResidentOwner(self._ready, self._run, self._custody)

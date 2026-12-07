"""Original installed foreground approval for one authenticated ordered case."""

from contextlib import ExitStack
from dataclasses import dataclass
import math
import os
import select
import socket
import stat
from time import monotonic
from types import SimpleNamespace
from uuid import UUID

from oc_box import entrypoint_migration as migration
from oc_box import oc_box as box
from oc_box import studio_approval as protocol

from . import conversion_case_provision as provision
from . import conversion_case_supervisor as supervisor
from . import conversion_owner as transport
from . import conversion_placement as placement


_CASE = "conversion-approve"
_CLEANUP_SECONDS = 20
_READINESS_PENDING = frozenset(
    (
        "conversion-native-foreground-unverified",
        "conversion-native-readiness-unverified",
        "conversion-native-controller-unverified",
        "conversion-native-lock-unverified",
        "conversion-native-selection-unverified",
    )
)


class ApprovalRefused(ValueError):
    """A fixed result without process output, paths, boot or owner data."""


class ApprovalUnreaped(ApprovalRefused):
    def __init__(self, owner, nursery):
        super().__init__("conversion-approval-owner-retained")
        self.owner, self.nursery = owner, nursery


def _require(ok, category="conversion-approval-observation-unverified"):
    if not ok:
        raise ApprovalRefused(category)


def _answered(readback):
    return (
        type(readback) is transport.OwnerReadback
        and readback.offer_matched is True
        and readback.answer_written is True
        and readback.duplicate_offer is False
        and readback.observation_lost is False
        and readback.interrupt_attempted is False
    )


def _ready(owner, seed, nursery, deadline):
    while monotonic() < deadline:
        progress = owner.wait(deadline=min(deadline, monotonic() + 0.20))
        _require(
            _answered(progress)
            and progress.exit_code is None
            and not progress.pty_eof
            and owner._retirement_count <= 1,
            "conversion-approval-owner-readiness-lost",
        )
        nursery.wire.live()
        if not progress.retirement_reported_after_answer:
            continue
        try:
            result = owner.observe_native_ready(
                box,
                seed.session,
                inspect=seed.inspect,
                request=seed.request,
                deadline=deadline,
            )
        except transport.ConversionRefused as error:
            if str(error) not in _READINESS_PENDING:
                raise
            continue
        _require(
            type(result) is transport.NativeReady
            and result.selected_root == seed.session
            and result.container.container != seed.target.original_id
            and result.container.image != seed.target.image
            and result.container.workspace == seed.target.identity[0]
            and result.guarded_digest == seed.native_digest,
            "conversion-approval-resident-binding-unverified",
        )
        return result
    raise ApprovalRefused("conversion-approval-owner-readiness-expired")


def _ordinary(result):
    return (
        _answered(result)
        and result.retirement_reported_after_answer is True
        and result.ordinary_exit
        and type(result.exit_code) is int
        and result.exit_code == 0
        and result.pty_eof is True
        and result.quit_dispatched is True
    )


def _shutdown(owner, seed, ready, deadline):
    with owner.arm_native_reap(
        box,
        ready,
        top=seed.top,
        inspect=seed.inspect,
        request=seed.request,
        deadline=deadline,
    ) as witness:
        _require(type(witness) is transport._NativeReapWitness)
        owner.dispatch_native_quit(
            box,
            ready,
            inspect=seed.inspect,
            request=seed.request,
            deadline=deadline,
        )
        reaped = owner.observe_native_reap(witness, deadline=deadline)
        _require(type(reaped) is transport.NativeServiceReap and reaped.ready is ready)
        readback = owner.wait(deadline=deadline)
        _require(_ordinary(readback), "conversion-approval-owner-exit-unverified")
        _require(
            owner.stopped_after_native(box, inspect=seed.inspect, deadline=deadline)
            == readback
        )
        init = witness.bindings[0][0].pidfd
        poll = select.poll()
        poll.register(init, select.POLLIN)
        _require(
            poll.poll(0) == [(init, select.POLLIN | select.POLLHUP)],
            "conversion-approval-init-retirement-unverified",
        )
    return readback


def _retire_refusal(owner, nursery, deadline):
    try:
        owner.interrupt()
        result = owner.wait(deadline=deadline)
    except (Exception, KeyboardInterrupt):
        result = owner.readback()
    if result.exit_code is None or not result.pty_eof:
        raise ApprovalUnreaped(owner, nursery) from None


@dataclass(frozen=True, slots=True, repr=False)
class ApprovalObservation:
    """Closed case evidence; the ordered runner measures its own process exits."""

    store_sha256: str
    podman_version: str
    _owner: transport.OwnerReadback
    _proof: supervisor.StagedProof

    def case(self):
        _require(
            type(self) is ApprovalObservation
            and _ordinary(self._owner)
            and type(self._proof) is supervisor.StagedProof
            and transport._ID.fullmatch(self.store_sha256)
            and self._proof.original != self._proof.replacement,
            "conversion-approval-result-unverified",
        )
        self._proof.pack(bytes(32))
        return {
            "name": _CASE,
            "store_sha256": self.store_sha256,
            "checks": {
                "private_empty_local_rootless_overlay_and_boot": True,
                "offline_image_binding": True,
                "actual_installed_conversion_offer_and_approval": True,
                "original_parked_during_passive_start_and_both_mount_checks": True,
                "approved_init_graceful_stop": True,
                "retired_exact_original_after_mount_and_stop_checks": True,
                "canonical_replacement_same_project_home_os_and_history": True,
                "original_foreground_owner_reached_verified_resident": True,
                "verified_replacement_shutdown": True,
                "exact_processes_reaped": True,
                "final_workspace_lock_released": True,
                "private_store_custody_confirmed": True,
                "conversion_preflight_official_registry_only": True,
                "conversion_egress_revoked_after_preflight": True,
            },
            "owner_exits": {"owner": self._owner.exit_code},
            # The seed/test does not configure a provider or deliver an input.
            "provider_requests": 0,
        }


def run(handoff, *, disk_mount, deadline, context, nursery=None, warm_sdk=None):
    """Ordered exercise callback after its separately authenticated root loan.

    The primary exercise may pass this result to its normal closed observation
    encoder. Missing deployment authority must refuse before a native command,
    any store preparation, or a foreground owner is started.
    """
    try:
        _require(
            type(deadline) in (int, float)
            and math.isfinite(deadline)
            and os.getuid() != 0
            and os.getuid() == os.geteuid()
            and type(nursery) is supervisor.Nursery
            and type(warm_sdk) is provision.WarmSDK
            and nursery.identity
            == supervisor.CaseIdentity(
                UUID(context.boot.strip().decode("ascii")).bytes,
                context.admission_sha256,
                context.launcher_sha256,
                context.store_sha256,
                os.getuid(),
                os.getgid(),
                warm_sdk.digest,
            ),
            "conversion-approval-supervisor-unavailable",
        )
        transport.require_native_reap_support()
        until = min(
            deadline, nursery.cutoff / 1_000_000_000, monotonic() + transport._MAX_WAIT
        )
        cutoff = until - _CLEANUP_SECONDS
        transport._bounded(cutoff)
        with provision.prepare(
            handoff,
            disk_mount=disk_mount,
            context=context,
            nursery=nursery,
            warm_sdk=warm_sdk,
            deadline=cutoff,
        ) as seed:
            start = transport.InstalledStart(
                handoff.args.batch,
                handoff.args.oc_box,
                handoff.args.podman,
                seed.environment,
                seed.target,
                True,
            )
            owner = start.launch(
                recheck=seed.recheck, deadline=cutoff, approval_wire=nursery.loan()
            )
            try:
                seed.isolation.check(owner._child.pid)
                _require(
                    _answered(owner.answer_offer(deadline=cutoff)),
                    "conversion-approval-review-unverified",
                )
                nursery.accepted(owner)
                ready = _ready(owner, seed, nursery, cutoff)
                proof = nursery.staged(
                    seed.target.original_id, ready.container.container
                )
                _require(
                    migration._generation(seed.target.finished_at)
                    <= migration._generation(proof.running)
                    < migration._generation(proof.stopped)
                    <= migration._generation(ready.container.started_at)
                )
                readback = _shutdown(owner, seed, ready, cutoff)
                _require(seed.final(ready, deadline=cutoff) == proof.replacement)
                nursery.retire()
                return ApprovalObservation(
                    seed.engine.digest, seed.engine.version, readback, proof
                )
            except BaseException:
                nursery.cancel()
                _retire_refusal(owner, nursery, until)
                raise
    except ApprovalRefused:
        raise
    except (Exception, KeyboardInterrupt):
        raise ApprovalRefused("conversion-approval-observation-unverified") from None


def collect(
    handoff, contract, *, disk_mount, deadline, context, nursery=None, warm_sdk=None
):
    """Prepare ordered observation bytes; the carrier must finish cleanup."""
    import json

    result = run(
        handoff,
        disk_mount=disk_mount,
        deadline=deadline,
        context=context,
        nursery=nursery,
        warm_sdk=warm_sdk,
    )
    _require(
        handoff.profile == contract.WORKSPACE_ONLY_V2_PROFILE
        and result.store_sha256 == context.store_sha256
    )
    observation = {
        "format": contract.WORKSPACE_ONLY_FORMATS[handoff.profile]["observations"],
        "profile": handoff.profile,
        "admission_sha256": handoff.receipt_sha,
        "browser_control": contract._BROWSER_CONTROL,
        "podman_version": result.podman_version,
        "cases": [result.case()],
    }
    return (
        json.dumps(observation, separators=(",", ":"), ensure_ascii=True).encode(
            "ascii"
        ),
        result.store_sha256,
        result.podman_version,
        None,
        None,
    )


def collect_loan(
    handoff,
    contract,
    *,
    disk_mount,
    deadline,
    context,
    control_fd,
    approval_fd,
    sdk_fd,
    placement_digest,
    cutoff_ns,
):
    """Consume the exact approval-only descriptor loans from the ordered carrier."""
    _require(
        type(deadline) in (int, float)
        and math.isfinite(deadline)
        and all(type(fd) is int and fd > 2 for fd in (control_fd, approval_fd, sdk_fd))
        and len({control_fd, approval_fd, sdk_fd}) == 3
        and os.getuid() != 0
        and os.getuid() == os.geteuid(),
        "conversion-approval-supervisor-unavailable",
    )
    with ExitStack() as files:
        control = files.enter_context(socket.socket(fileno=control_fd))
        approval = files.enter_context(socket.socket(fileno=approval_fd))
        control.set_inheritable(False)
        approval.set_inheritable(False)
        archive = files.enter_context(os.fdopen(sdk_fd, "rb"))
        os.set_inheritable(sdk_fd, False)
        _require(type(cutoff_ns) is int)
        cutoff_ns = min(cutoff_ns, int(deadline * protocol.SECOND))
        protocol.Wire.remaining(cutoff_ns)
        info = os.fstat(sdk_fd)
        _require(
            stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022
        )
        digest = provision._digest(sdk_fd, 256 * 1024**2, cutoff_ns / protocol.SECOND)
        identity = supervisor.CaseIdentity(
            UUID(context.boot.strip().decode("ascii")).bytes,
            context.admission_sha256,
            context.launcher_sha256,
            context.store_sha256,
            os.getuid(),
            os.getgid(),
            digest,
        )
        _require(identity.digest() == placement_digest)
        _announce(files, control, approval, identity, cutoff_ns)
        nursery = files.enter_context(
            supervisor.Nursery(control, approval, identity, deadline_ns=cutoff_ns)
        )
        subject = SimpleNamespace(
            **{
                name: getattr(context, name)
                for name in (
                    "boot",
                    "runner_commit",
                    "parent_pid",
                    "admission_sha256",
                    "launcher_sha256",
                    "store_sha256",
                    "store_root",
                )
            }
        )
        return collect(
            handoff,
            contract,
            disk_mount=disk_mount,
            deadline=deadline,
            context=subject,
            nursery=nursery,
            warm_sdk=provision.WarmSDK(archive.fileno(), digest),
        )


def _announce(files, control, approval, identity, cutoff_ns):
    # The nursery creator opts in to receiving creds before the one-way
    # arrival announcement. This sender has not enabled PASSCRED yet, so
    # Linux cannot autobind the client side before the root startup greeting.
    root = protocol.root_peer(control, ready_sender=True)
    _require(protocol.root_peer(approval) == root)
    (pidfd,) = placement._FD.unpack(
        control.getsockopt(
            socket.SOL_SOCKET, protocol._SO_PEERPIDFD, placement._FD.size
        )
    )
    files.callback(os.close, pidfd)
    os.set_inheritable(pidfd, False)
    placement.pid_live(pidfd, root[0])
    frame = placement.ARRIVAL + identity.digest()
    _require(
        control.sendmsg(
            [frame],
            [
                (
                    socket.SOL_SOCKET,
                    socket.SCM_CREDENTIALS,
                    placement._CRED.pack(os.getpid(), os.getuid(), os.getgid()),
                )
            ],
            socket.MSG_DONTWAIT,
        )
        == len(frame)
        and select.select([control, pidfd], [], [], protocol.Wire.remaining(cutoff_ns))[
            0
        ]
        == [control]
        and control.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) == 1
    )

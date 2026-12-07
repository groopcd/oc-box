"""Wire endpoint for the verified disposable Studio approval supervisor.

The root supervisor creates an anonymous seqpacket pair with SO_PASSCRED
on the owner's endpoint only. It gives the installed owner exclusive custody of its endpoint,
retains the original owner pidfd, and checks the real affirmative PTY review.
Its network must already be isolated before the owner starts. No names,
credentials, or transport descriptors travel in this exchange.

`arm_stage(request, debian, wire=..., deadline_ns=...)` must independently
inspect the exact newly created container in the pinned reviewed engine and
derive its image, scratch mount and full create/attach operands from the
verified installation. It supplies an ArmedStage only after arming the
original owner's attach trace before the attach can run and installing the
fence on the isolated link, with the guardian ready on that same cutoff.

`ArmedStage.activate(deadline_ns=...)` must service owner/wire loss, capture
the first signed pasta exec before releasing it, retain its daemonizing fork
pidfd, bind the actual stage and activate the same fence. It yields the
original binding until removal and revocation are observed. The scope must
leave kernel default deny in place through the offline probe and later cleanup.
The established-flow witness requires a live path observed before cutoff and
independent packet evidence of its denial at withdrawal. The new-flow witness
requires a fresh attempt on that same enforced path. Closed process descriptors,
an empty stage or the retained nftables rules are not either packet witness.
There is no separate network teardown at R. The supervisor withdraws while the
real stage is at its completion barrier, then waits for exact stage removal.
P/F completes only after the original no-network probe and scratch cleanup.

The live entry remains closed until a supervisor can supply that custody and
effective established/new-flow witnesses. This module has no case verdict.
"""

from dataclasses import dataclass
import hashlib
import os
import select
import socket
from typing import Callable

from oc_box import native_preflight, studio_approval as protocol

from . import conversion_registry_fence as registry, conversion_stage_egress as egress
from .conversion_owner import StoppedLegacy


@dataclass(frozen=True, slots=True, repr=False)
class ArmedStage:
    reference: str
    image: str
    create: tuple[str, ...]
    attach: tuple[str, ...]
    fence: registry._Fence
    activate: Callable
    removed: Callable
    established_denied: Callable
    new_denied: Callable
    release: Callable
    probe_removed: Callable
    finish: Callable


def _require_same_boot(boot):
    protocol.require(protocol.boot_identity() == boot)


def _review(
    wire,
    *,
    owner,
    target,
    boot,
    outer_cutoff,
    ready_cutoff=None,
    elf,
    store,
    storage,
    recheck,
):
    raw = wire.receive(1 + protocol._REVIEW.size, ready_cutoff or outer_cutoff)
    claimed_boot, claimed_review, offered = protocol._REVIEW.unpack(raw[1:])
    cutoff = min(outer_cutoff, offered)
    protocol.Wire.remaining(cutoff)
    expected = protocol.review_digest(
        target.identity[0],
        target.project,
        target.original_id,
        target.image,
        target.started_at,
        target.finished_at,
        elf,
        store,
        storage,
    )
    protocol.require(
        raw[:1] == b"B"
        and (claimed_boot, claimed_review) == (boot, expected)
        and recheck(owner, deadline_ns=cutoff) == target
    )
    _require_same_boot(boot)
    wire.idle()
    wire.send(b"S" + protocol._REVIEW.pack(boot, expected, cutoff), cutoff)
    return cutoff


def _hold_probe(wire, fence, armed, stage_frame, cutoff, boot, before_continue):
    """Keep verifying retained deny until the owner's exact probe is removed."""
    while True:
        _require_same_boot(boot)
        fence.verify_denied()
        protocol.Wire.remaining(cutoff)
        ready = select.select(
            [wire.endpoint, wire.pidfd],
            [],
            [],
            min(0.25, protocol.Wire.remaining(cutoff)),
        )[0]
        if ready:
            protocol.require(ready == [wire.endpoint])
            break
    raw = wire.receive(1 + len(stage_frame) + 32, cutoff)
    probe = raw[-32:].hex()
    protocol.require(
        raw[:-32] == b"P" + stage_frame
        and armed.probe_removed(probe, deadline_ns=cutoff) is True
    )
    _require_same_boot(boot)
    fence.verify_denied()
    wire.idle()
    armed.finish(deadline_ns=cutoff)
    if before_continue is not None:
        before_continue()
    wire.idle()
    wire.send(b"F" + raw[1:], cutoff)
    wire.endpoint.shutdown(socket.SHUT_WR)
    wire.receive(0, cutoff)


def _stage(
    wire, *, boot, owner, cutoff, debian, store, arm_stage, before_continue=None
):
    raw = wire.receive(1 + protocol._STAGE.size, cutoff)
    request = protocol.StageRequest.unpack(raw[1:])
    protocol.require(
        raw[:1] == b"A"
        and request.cutoff <= cutoff
        and protocol.Wire.remaining(request.cutoff) <= native_preflight._STAGE_SECONDS
    )
    deadline = request.cutoff
    frame = request.pack()
    _require_same_boot(boot)
    with arm_stage(request, debian, wire=wire, deadline_ns=deadline) as armed:
        protocol.require(
            type(armed) is ArmedStage and type(armed.fence) is registry._Fence
        )
        fence = armed.fence
        try:
            prefix = armed.attach[:5]
            protocol.require(
                fence._deadline_ns == deadline
                and armed.reference
                == native_preflight.STAGE_IMAGES.get(os.uname().machine)
                and native_preflight.SHA256.fullmatch(armed.image)
                and prefix[0].startswith(f"/proc/{owner.pid}/fd/")
                and prefix[1:]
                == (
                    "--remote=false",
                    *(
                        option + str(row[0])
                        for option, row in zip(
                            ("--root=", "--runroot=", "--volumepath="),
                            store,
                            strict=True,
                        )
                    ),
                )
                and armed.attach[-3:] == ("start", "--attach", request.container)
                and armed.create[:5] == prefix
                and protocol.stage_digest(
                    armed.reference, armed.image, armed.create, armed.attach
                )
                == request.digest
            )
            fence.verify_denied()
            _require_same_boot(boot)
            wire.idle()
            wire.send(b"T" + frame, deadline)
            with armed.activate(deadline_ns=deadline) as binding:
                protocol.require(
                    type(binding) is egress._Binding
                    and binding.expected.container_id == request.container
                    and binding.expected._debian_pasta is debian
                    and binding.expected._commands()[0]
                    == tuple(map(os.fsencode, armed.attach))
                    and armed.create[-1] == "2.4.1"
                    and hashlib.sha256(os.fsencode(armed.create[-2])).hexdigest()
                    == binding.expected.script_sha256
                    and binding.owner.pid == owner.pid
                    and os.path.samestat(
                        os.fstat(binding.owner.pidfd), os.fstat(owner.pidfd)
                    )
                )
                fence.active_binding(binding)
                binding.recheck()
                _require_same_boot(boot)
                wire.idle()
                fence.withdraw_live(binding, deadline_ns=deadline)
                protocol.require(
                    armed.established_denied(deadline_ns=deadline) is True
                    and armed.new_denied(deadline_ns=deadline) is True
                )
                binding.recheck()
                fence._guardian._live()
                wire.idle()
                fence.close()
                status = fence.reap_guardian()
                protocol.require(
                    status.si_code == os.CLD_EXITED and status.si_status == 0
                )
                fence.verify_denied()
                armed.release(deadline_ns=deadline)
                protocol.require(wire.receive(1 + len(frame), deadline) == b"R" + frame)
                binding.require_stage_exit()
                protocol.require(armed.removed(deadline_ns=deadline) is True)
                _require_same_boot(boot)
                fence.verify_denied()
                wire.idle()
                wire.send(b"K" + frame, deadline)
                wire.send(b"G" + frame, deadline)
                protocol.require(wire.receive(1 + len(frame), deadline) == b"Q" + frame)
                fence.verify_denied()
                wire.idle()
                wire.send(b"q" + frame, deadline)
            _hold_probe(wire, fence, armed, frame, cutoff, boot, before_continue)
        finally:
            fence.close_and_reap()


def serve(
    control,
    *,
    owner,
    uid,
    gid,
    target,
    boot,
    deadline_ns,
    podman_elf,
    pasta_elf,
    store,
    storage,
    recheck_review,
    arm_stage,
    before_continue=None,
):
    """Serve one installed conversion; refuse before touching an unqualified wire."""
    registry._require_verified_supervisor(registry.FenceUnverified)
    try:
        with control:
            registry._require_guest_root()
            protocol.require(
                type(owner) is egress.HeldProcess
                and type(target) is StoppedLegacy
                and type(uid) is int
                and type(gid) is int
                and uid > 0
                and gid > 0
                and protocol.root_peer(control, ready_sender=True)
                == (os.getpid(), 0, 0)
                and len(store) == 3
            )
            _require_same_boot(boot)
            owner._live()
            wire = protocol.Wire(
                control,
                peer=(owner.pid, uid, gid),
                pidfd=owner.pidfd,
                ready_sender=True,
            )
            protocol.Wire.remaining(deadline_ns)
            debian = egress._identify_debian_pasta(
                podman_elf,
                pasta_elf,
                deadline=deadline_ns / protocol.SECOND,
            )
            ready_cutoff = wire.server_start(boot, deadline_ns)
            cutoff = _review(
                wire,
                owner=owner,
                target=target,
                boot=boot,
                outer_cutoff=deadline_ns,
                ready_cutoff=ready_cutoff,
                elf=protocol.file_stamp(os.fstat(podman_elf)),
                store=store,
                storage=storage,
                recheck=recheck_review,
            )
            _stage(
                wire,
                boot=boot,
                owner=owner,
                cutoff=cutoff,
                debian=debian,
                store=store,
                arm_stage=arm_stage,
                before_continue=before_continue,
            )
    except (OSError, ValueError, TypeError, LookupError, AttributeError):
        raise registry.FenceUnverified(registry._REFUSAL) from None

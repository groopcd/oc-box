"""Exact per-approval supervisor handoff for the ordered conversion worker.

The ordered root deployment and the user exercise are separate authorities.
The deployment owns namespace topology, hard lifetime, leak custody and the
guest kernel's stock-exec/TERM observations. The exercise owns the foreground
PTY and the one actual installed owner's acceptance. There is no CLI, socket
path, environment selector or receipt-file fallback for this handoff.
"""

from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import socket
import stat
import struct
import re

from oc_box import entrypoint_migration as migration, studio_approval as protocol

from . import conversion_approval, conversion_attach_supervisor, conversion_guest_io
from . import conversion_owner as owner_transport
from . import conversion_registry_link, conversion_stage_egress as egress


_BIND = struct.Struct("!c32s16sIIQ")
_TASK = struct.Struct("!c32sIQ")
_RECEIPT = struct.Struct("!c32s32s32s40s40s")
_REFUSAL = "conversion-approval-supervisor-unavailable"


class SupervisorRefused(ValueError):
    def __init__(self, _category=None):
        super().__init__(_REFUSAL)


def _require(condition):
    if not condition:
        raise SupervisorRefused()


def _new_channels(files):
    """Create both pairs in the final root tracer, before any bytes are sent."""
    pairs = []
    for _ in range(2):
        supervisor, worker = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        files.enter_context(supervisor)
        files.enter_context(worker)
        worker.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        pairs.append((supervisor, worker))
    return tuple(pairs)


def _enter_owned_scope(topology, cgroup_fd):
    """Move only the dedicated approver into its pre-opened lifetime scope."""
    import fcntl

    _require(type(topology) is conversion_registry_link.Topology)
    topology.identities()
    row = os.fstat(cgroup_fd)
    _require(stat.S_ISDIR(row.st_mode) and row.st_uid == 0 and not row.st_mode & 0o022)
    path = Path(os.readlink(f"/proc/thread-self/fd/{cgroup_fd}"))
    root = Path("/sys/fs/cgroup")
    _require(
        path.parent == root
        and re.fullmatch(r"ocbox-studio-approve-[0-9a-f]{32}", path.name)
        and os.path.samestat(path.lstat(), row)
    )
    from . import conversion_registry_fence as registry

    _require(not registry._leaf_read(cgroup_fd, "cgroup.procs"))
    with os.fdopen(
        os.open(
            "cgroup.procs", os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=cgroup_fd
        ),
        "wb",
        buffering=0,
    ) as leaf:
        value = str(os.getpid()).encode("ascii")
        _require(leaf.write(value) == len(value))
    _require(registry._leaf_read(cgroup_fd, "cgroup.procs").split() == [value])
    conversion_guest_io.join_network(topology.approval)
    topology.namespaces()
    _require(
        fcntl.ioctl(topology.approval, egress._NS_GET_NSTYPE) == egress._CLONE_NEWNET
    )
    return path


def owned_worker(supervisor, bridge, *, identity, cgroup_fd, deadline_ns, sdk_fd=None):
    """Install default deny, then serve only the approved ordered exercise."""
    from . import conversion_registry_fence as registry
    from .conversion_carrier import Bridge

    registry._require_verified_supervisor(SupervisorRefused)
    registry._require_guest_root()
    _require(
        type(supervisor) is Supervisor and type(bridge) is Bridge and identity.uid > 0
    )
    path = _enter_owned_scope(supervisor.topology, cgroup_fd)
    with ExitStack() as files:
        files.enter_context(supervisor.link.initial_deny(deadline_ns=deadline_ns))
        (control, worker_wire), (approval, owner_wire) = _new_channels(files)
        ancestry, peers = bridge.accept(control, worker_wire, owner_wire, sdk_fd)
        files.enter_context(peers)
        supervisor.serve(
            control,
            approval,
            ancestry=ancestry,
            identity=identity,
            deadline_ns=deadline_ns,
            scope=path,
        )


def _in_scope(task, path):
    return egress._read(task._live() / "cgroup", 4096) == (
        b"0::/" + path.name.encode("ascii") + b"\n"
    )


@dataclass(frozen=True, slots=True, repr=False)
class CaseIdentity:
    boot: bytes
    admission: str
    launcher: str
    store: str
    uid: int
    gid: int
    warm_sdk: str

    def __post_init__(self):
        _require(
            type(self.boot) is bytes
            and len(self.boot) == 16
            and all(
                type(value) is str and owner_transport._ID.fullmatch(value)
                for value in (self.admission, self.launcher, self.store, self.warm_sdk)
            )
            and all(
                type(value) is int and 0 <= value < 2**32 - 1
                for value in (self.uid, self.gid)
            )
        )

    def digest(self):
        return sha256(
            b"studio-conversion-approve-nursery-v1\0"
            + self.boot
            + struct.pack("!II", self.uid, self.gid)
            + b"".join(
                bytes.fromhex(value)
                for value in (self.admission, self.launcher, self.store, self.warm_sdk)
            )
        ).digest()


@dataclass(frozen=True, slots=True, repr=False)
class StagedProof:
    """Verified passive generations; ready launch must be a later generation."""

    original: str
    replacement: str
    running: str
    stopped: str

    def pack(self, digest):
        _require(
            owner_transport._ID.fullmatch(self.original)
            and owner_transport._ID.fullmatch(self.replacement)
            and self.original != self.replacement
            and _generation(self.running) < _generation(self.stopped)
        )
        return _RECEIPT.pack(
            b"C",
            digest,
            bytes.fromhex(self.original),
            bytes.fromhex(self.replacement),
            self.running.encode("ascii"),
            self.stopped.encode("ascii"),
        )


def _generation(value):
    _require(
        type(value) is str
        and re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z",
            value,
        )
    )
    return migration._generation(value)


class Nursery:
    """Worker-side custody; adopt only the two endpoints from the root deployment."""

    def __init__(self, control, approval, identity, *, deadline_ns):
        _require(type(control) is socket.socket and type(approval) is socket.socket)
        _require(
            control.fileno() > 2
            and approval.fileno() > 2
            and control.fileno() != approval.fileno()
            and not os.path.samestat(
                os.fstat(control.fileno()), os.fstat(approval.fileno())
            )
        )
        _require(
            type(identity) is CaseIdentity
            and identity.uid == os.getuid()
            and identity.gid == os.getgid()
        )
        _require(protocol.boot_identity() == identity.boot)
        root = protocol.root_peer(control, starting_owner=True)
        _require(protocol.root_peer(approval) == root)
        self._files = ExitStack()
        try:
            self._files.enter_context(control)
            self._files.enter_context(approval)
            (fd,) = protocol._FD.unpack(
                control.getsockopt(
                    socket.SOL_SOCKET, protocol._SO_PEERPIDFD, protocol._FD.size
                )
            )
            os.set_inheritable(fd, False)
            self._files.callback(os.close, fd)
            self.wire = protocol.Wire(control, peer=root, pidfd=fd, starting_owner=True)
            self.wire.client_start(identity.boot, deadline_ns)
            raw = self.wire.receive(_BIND.size, deadline_ns)
            kind, digest, boot, uid, gid, cutoff = _BIND.unpack(raw)
            _require(
                kind == b"N"
                and digest == identity.digest()
                and boot == identity.boot
                and (uid, gid) == (identity.uid, identity.gid)
                and cutoff == deadline_ns
            )
            protocol.Wire.remaining(cutoff)
            self.approval, self.cutoff, self.identity, self.digest = (
                approval,
                cutoff,
                identity,
                digest,
            )
            self._owner = None
            self._finished = False
            self._staged = False
        except BaseException:
            self._files.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self._files.close()

    @classmethod
    def adopt(cls, control_fd, approval_fd, identity, *, deadline_ns):
        """Adopt the two exact descriptors from the authenticated runner path."""
        _require(
            type(control_fd) is int
            and type(approval_fd) is int
            and min(control_fd, approval_fd) > 2
            and control_fd != approval_fd
        )
        with ExitStack() as files:
            control = files.enter_context(socket.socket(fileno=control_fd))
            approval = files.enter_context(socket.socket(fileno=approval_fd))
            for endpoint in (control, approval):
                endpoint.set_inheritable(False)
            result = cls(control, approval, identity, deadline_ns=deadline_ns)
            files.pop_all()
            return result

    def loan(self):
        _require(self._owner is None and self.approval is not None)
        wire, self.approval = self.approval, None
        return wire

    def cancel(self):
        if not self._finished:
            try:
                self.wire.endpoint.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def accepted(self, owner):
        """Prove the worker's direct foreground child and exact positive answer."""
        _require(self.approval is None and self._owner is None)
        report = owner.readback()
        _require(
            type(owner) is owner_transport._OwnerPTY
            and owner._approve is True
            and report.offer_matched is True
            and report.answer_written is True
            and report.duplicate_offer is False
            and report.retirement_reported_after_answer is False
            and report.exit_code is None
            and report.pty_eof is False
            and report.interrupt_attempted is False
            and report.observation_lost is False
        )
        self.wire.idle()
        pid = owner._child.pid
        fd = os.pidfd_open(pid)
        self._files.callback(os.close, fd)
        task = egress.HeldProcess(pid, fd)
        task._live()
        self.wire.send(_TASK.pack(b"Y", self.digest, pid, self.cutoff), self.cutoff)
        self._owner = task

    def staged(self, original, replacement):
        _require(self._owner is not None and not self._staged and not self._finished)
        raw = self.wire.receive(_RECEIPT.size, self.cutoff)
        kind, token, source, candidate, running, stopped = _RECEIPT.unpack(raw)
        _require(
            kind == b"C"
            and token == self.digest
            and source.hex() == original
            and candidate.hex() == replacement
        )
        self.wire.idle()
        proof = StagedProof(
            original,
            replacement,
            running.rstrip(b"\0").decode("ascii"),
            stopped.rstrip(b"\0").decode("ascii"),
        )
        _require(proof.pack(self.digest) == raw)
        self._staged = True
        return proof

    def retire(self):
        """Acknowledge the original owner exit; carrier cleanup remains pending."""
        _require(
            self._owner is not None
            and self._owner._exited()
            and self._staged
            and not self._finished
        )
        self.wire.idle()
        self.wire.send(
            _TASK.pack(b"D", self.digest, self._owner.pid, self.cutoff), self.cutoff
        )
        _require(
            self.wire.receive(_TASK.size, self.cutoff)
            == _TASK.pack(b"E", self.digest, self._owner.pid, self.cutoff)
        )
        self.wire.receive(0, self.cutoff)
        self.wire.endpoint.shutdown(socket.SHUT_WR)
        self._finished = True


def _pinned_owner(files, worker, pid, identity):
    _require(type(worker) is egress.HeldProcess and type(pid) is int and pid > 1)
    worker._live()
    fd = os.pidfd_open(pid)
    files.callback(os.close, fd)
    task = egress.HeldProcess(pid, fd)
    proc = task._live()
    status = egress._read(proc / "status", 16384).splitlines()
    egress._field(status, b"PPid:", worker.pid)
    for key, value in ((b"Uid:", identity.uid), (b"Gid:", identity.gid)):
        _require(
            [line for line in status if line.startswith(key)]
            == [key + b"\t" + b"\t".join([str(value).encode()] * 4)]
        )
    _require(task._live() == proc)
    return task


def _foreground(task, target, launcher, interpreter):
    """Verify this root loan named the exact direct installed foreground."""
    pid = task.pid
    proc = task._live()
    argv = egress._argv(proc, limit=8192)
    tail = tuple(
        map(os.fsencode, (launcher, "start", "--project", target.project, "--no-vault"))
    )
    terminal = os.stat(proc / "fd/0")
    fields = egress._read(proc / "stat", 4096).rpartition(b") ")[2].split()
    _require(
        len(argv) == len(tail) + 1
        and argv[1:] == tail
        and os.getsid(pid) == os.getpgid(pid) == pid
        and egress._executable_stamp((proc / "exe").stat()) == interpreter
        and len(fields) > 5
        and int(fields[4]) & 0xFFFFFFFF == terminal.st_rdev
        and int(fields[5]) == pid
        and re.fullmatch(r"/dev/pts/[0-9]+", os.readlink(proc / "fd/0"))
        and all(
            os.path.samestat(terminal, os.stat(proc / f"fd/{number}"))
            for number in (1, 2)
        )
        and stat.S_ISCHR(terminal.st_mode)
        and (proc / "cwd").resolve(strict=True) == Path(target.project)
    )
    task._live()


class Supervisor:
    """One measured root tracer and guardian for the exact unprivileged owner.

    The deployment supplies an independent lifecycle monitor that is armed
    before the approval protocol opens. It must retain the original parked/stopped
    generation, candidate init/pidfd, both exact mount-access child waits, one
    successful TERM-only stop and exact original removal in that order. It
    continues monitoring after the stage wire closes. Unsupported observation
    remains a refusal; neither the driver's title nor a PTY message supplies it.
    """

    def __init__(
        self,
        *,
        topology,
        link,
        podman_elf,
        pasta_elf,
        box,
        launcher,
        interpreter,
        runtime,
        store,
        storage,
        recheck,
        inspect,
        exists,
        review,
        lifecycle,
        released,
    ):
        self.topology = topology
        self.link = link
        self.podman_elf, self.pasta_elf = podman_elf, pasta_elf
        self.box, self.launcher, self.runtime = box, launcher, runtime
        self.interpreter = interpreter
        self.store, self.storage = store, storage
        self.recheck, self.inspect, self.exists, self.review = (
            recheck,
            inspect,
            exists,
            review,
        )
        self.lifecycle, self.released = lifecycle, released
        self._used = False

    def serve(self, control, approval, *, ancestry, identity, deadline_ns, scope):
        from . import conversion_registry_fence as registry
        from .conversion_placement import CASE
        from .conversion_carrier import _Ancestry

        registry._require_verified_supervisor(SupervisorRefused)
        registry._require_guest_root()
        _require(
            not self._used and type(self.topology) is conversion_registry_link.Topology
        )
        self._used = True
        _require(
            identity.boot == self.topology.boot
            and self.runtime.name == "r"
            and self.runtime.parent.name == "a"
            and type(ancestry) is _Ancestry
            and ancestry.identity is identity
            and ancestry.case == CASE
            and ancestry.scope == scope
            and ancestry.net == egress._net_identity(self.topology.approval)
            and type(control) is socket.socket
            and type(approval) is socket.socket
            and not os.path.samestat(
                os.fstat(control.fileno()), os.fstat(approval.fileno())
            )
            and protocol._unnamed(control, receive_credentials=False)
            and protocol._unnamed(approval, receive_credentials=False)
        )
        # The worker has not yet initialized the reserved Podman store.
        self.topology.namespaces()
        _require(
            protocol.boot_identity() == identity.boot
            and len(self.store) == 3
            and ancestry.current() is True
        )
        worker = ancestry.exercise
        _require(egress._network(worker._live() / "ns/net") == ancestry.net)
        with ExitStack() as files:
            files.enter_context(control)
            files.enter_context(approval)
            wire = protocol.Wire(
                control,
                peer=(worker.pid, identity.uid, identity.gid),
                pidfd=worker.pidfd,
                ready_sender=True,
            )
            wire.server_start(identity.boot, deadline_ns)
            self.topology.namespaces()
            _require(
                protocol.boot_identity() == identity.boot
                and ancestry.current() is True
                and egress._network(worker._live() / "ns/net") == ancestry.net
            )
            protocol.Wire.remaining(deadline_ns)
            digest = identity.digest()
            wire.send(
                _BIND.pack(
                    b"N", digest, identity.boot, identity.uid, identity.gid, deadline_ns
                ),
                deadline_ns,
            )
            kind, stamp, pid, cutoff = _TASK.unpack(
                wire.receive(_TASK.size, deadline_ns)
            )
            _require(kind == b"Y" and stamp == digest and cutoff == deadline_ns)
            task = _pinned_owner(files, worker, pid, identity)

            def current(*, deadline_ns):
                _require(ancestry.current() is True and _in_scope(task, scope))
                return self.recheck(deadline_ns=deadline_ns)

            def review(candidate, *, deadline_ns):
                _require(current(deadline_ns=deadline_ns) is True and candidate is task)
                return self.review(task, deadline_ns=deadline_ns)

            _require(current(deadline_ns=deadline_ns) is True)
            storage = self.storage() if callable(self.storage) else self.storage
            target = review(task, deadline_ns=deadline_ns)
            _require(type(target) is owner_transport.StoppedLegacy)
            _foreground(task, target, self.launcher, self.interpreter)
            self.topology.namespaces()
            _require(
                egress._network(task._live() / "ns/net")
                == egress._net_identity(self.topology.approval)
                and egress._network(worker._live() / "ns/net")
                == egress._net_identity(self.topology.approval)
            )
            from .conversion_lifecycle_witness import PendingLifecycle

            lifecycle_files = files.enter_context(ExitStack())
            pending = []

            def before_continue():
                # The attach trace is over and F has not been sent. There is
                # no gap in which the original owner may start conversion.
                _require(not pending and current(deadline_ns=deadline_ns) is True)
                observation = self.lifecycle(
                    lifecycle_files, wire, task, target, deadline_ns=deadline_ns
                )
                _require(
                    type(observation) is PendingLifecycle
                    and observation.owner is task
                    and observation.target is target
                )
                pending.append(observation)

            def arm(request, debian, *, wire, deadline_ns):
                # Resolve at A, when the installed owner has accepted the
                # genuine review and holds its pinned engine descriptor.
                exact = conversion_attach_supervisor.StockAttach(
                    box=self.box,
                    owner=task,
                    uid=identity.uid,
                    boot=identity.boot,
                    prefix=_engine_prefix(task, self.podman_elf, self.store),
                    runtime=self.runtime,
                    podman_elf=self.podman_elf,
                    pasta_elf=self.pasta_elf,
                    check_store=current,
                    inspect=self.inspect,
                    exists=self.exists,
                    link=self.link,
                )
                return exact(request, debian, wire=wire, deadline_ns=deadline_ns)

            conversion_approval.serve(
                approval,
                owner=task,
                uid=identity.uid,
                gid=identity.gid,
                target=target,
                boot=identity.boot,
                deadline_ns=deadline_ns,
                podman_elf=self.podman_elf,
                pasta_elf=self.pasta_elf,
                store=self.store,
                storage=storage,
                recheck_review=review,
                arm_stage=arm,
                before_continue=before_continue,
            )
            _require(len(pending) == 1)
            proof = pending[0].collect(deadline_ns=deadline_ns)
            lifecycle_files.close()
            _require(
                type(proof) is StagedProof and proof.original == target.original_id
            )
            wire.idle()
            wire.send(proof.pack(digest), deadline_ns)
            _require(
                wire.receive(_TASK.size, deadline_ns)
                == _TASK.pack(b"D", digest, pid, deadline_ns)
                and task._exited()
                and ancestry.current() is True
                and self.released(proof, deadline_ns=deadline_ns) is True
            )
            wire.idle()
            # This acknowledges owner retirement only. The root carrier
            # consumes the ordered result after final deny and scope cleanup.
            wire.send(_TASK.pack(b"E", digest, pid, deadline_ns), deadline_ns)
            control.shutdown(socket.SHUT_WR)
            wire.receive(0, deadline_ns)


def _engine_prefix(owner, elf, store):
    """Bind the retained original owner descriptor rather than rediscover PATH."""
    directory = owner._live() / "fd"
    pinned = os.fstat(elf)
    matches = []
    with os.scandir(directory) as entries:
        for count, item in enumerate(entries):
            _require(count < 128 and item.name.isdecimal())
            if int(item.name) <= 2:
                continue
            try:
                row = item.stat()
            except FileNotFoundError:
                continue
            if stat.S_ISREG(row.st_mode) and protocol.file_stamp(
                row
            ) == protocol.file_stamp(pinned):
                matches.append(item.path)
    # Resolved at A, after the product pins its reviewed engine and before
    # any attach starts. Unrelated Podman helpers cannot lend a descriptor.
    _require(len(matches) == 1)
    return (
        matches[0],
        "--remote=false",
        *(
            key + str(entry[0])
            for key, entry in zip(
                ("--root=", "--runroot=", "--volumepath="),
                store,
                strict=True,
            )
        ),
    )

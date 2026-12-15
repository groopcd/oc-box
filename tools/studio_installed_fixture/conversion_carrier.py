"""Keep ordered child waits with their original root carrier during approval."""

from contextlib import ExitStack, suppress
import ctypes
from dataclasses import dataclass, replace
import os
from pathlib import Path
import select
import signal
import socket
import struct
from threading import active_count, current_thread, main_thread

from oc_box import studio_approval as protocol

from . import conversion_guest_io as guest
from . import conversion_placement as placement
from . import conversion_registry_fence as registry
from . import conversion_stage_egress as egress


_PLACED = struct.Struct("!cII4I")
_READY = b"L"
_CLEANUP_SECONDS = 3
_RUNNER_SLOT = "--ordered-case-runner-fd"
_EXERCISE_SLOT = "--ordered-case-exercise-fd"


@dataclass(frozen=True, slots=True, repr=False)
class OrderedPlan:
    """Exact commands already admitted by the ordered runner."""

    interpreter: Path
    worker: Path
    runner: Path
    runner_sha: str
    runner_argv: tuple
    exercise_argv: tuple
    common: tuple
    batch: Path
    environment: dict

    def bind(self, batch, identity, *, deadline_ns):
        protocol.require(
            self.batch == batch
            and type(self.common) is tuple
            and self.common
            == (
                placement.CASE,
                str(identity.uid),
                str(identity.gid),
                *self.common[3:11],
                "--",
                *self.runner_argv,
                "--",
                *self.exercise_argv,
            )
            and tuple(self.common[8:11])
            == (identity.admission, identity.launcher, identity.store)
            and self.common[6] == self.runner_sha
            and bytes.fromhex(self.common[4].replace("-", "")) == identity.boot
            and placement.SLOT not in self.common
        )
        cutoff = deadline_ns / protocol.SECOND
        return replace(self, common=(*self.common[:3], repr(cutoff), *self.common[4:]))

    def argv(self, role, result_fd, loans):
        common = (*self.common, *placement.words_for(loans))
        if role == "worker":
            tail = (self.worker, result_fd, self.runner, self.runner_sha, *common)
        elif role == "runner":
            tail = (self.runner, *self.runner_argv, _RUNNER_SLOT, result_fd, *common)
        else:
            protocol.require(role == "exercise")
            tail = (*self.exercise_argv, _EXERCISE_SLOT, result_fd, *common)
        return tuple(map(str, (self.interpreter, "-I", "-S", "-B", *tail)))

    def verify(self, task, role, loans, *, result_fd=None):
        proc = task._live()
        actual = tuple(map(os.fsdecode, egress._argv(proc, limit=32768)))
        if result_fd is None:
            slot = _RUNNER_SLOT if role == "runner" else _EXERCISE_SLOT
            protocol.require(actual.count(slot) == 1)
            fd = actual[actual.index(slot) + 1]
            protocol.require(fd.isascii() and fd.isdecimal() and len(fd) <= 10)
            result_fd = int(fd)
        protocol.require(
            2 < result_fd < 2**31
            and result_fd not in loans
            and actual == self.argv(role, result_fd, loans)
            and os.path.samestat((proc / "exe").stat(), self.interpreter.stat())
            and (proc / "cwd").resolve(strict=True) == self.batch
            and os.getsid(task.pid) == task.pid
        )
        task._live()


def _send(wire, data, *fds):
    rights = [
        (socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack(f"={len(fds)}i", *fds))
    ]
    protocol.require(wire.sendmsg([data], rights, socket.MSG_DONTWAIT) == len(data))


def _await(wire, peer, deadline):
    protocol.require(
        select.select([wire, peer.pidfd], [], [], protocol.Wire.remaining(deadline))[0]
        == [wire]
    )
    peer._live()


class Bridge:
    """Two private root-only messages; the ordered result sockets stay separate."""

    def __init__(self, files, plan, identity, topology, scope, cgroup, deadline):
        self.plan, self.identity, self.topology = plan, identity, topology
        self.scope, self.cgroup, self.deadline = scope, cgroup, deadline
        self.carrier = os.getpid()
        self.parent, self.child = [], []
        for parent_reads in (True, False):
            left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            self.parent.append(files.enter_context(left))
            self.child.append(files.enter_context(right))
            (left if parent_reads else right).setsockopt(
                socket.SOL_SOCKET, socket.SO_PASSCRED, 1
            )

    def child_fds(self):
        return tuple(wire.fileno() for wire in self.child)

    def dispatch(self, approver, dispatch):
        for endpoint in self.child:
            endpoint.close()
        source, response = self.parent
        with ExitStack() as files:
            _await(source, approver, self.deadline)
            raw, fds = registry._control_packet(
                source, len(_READY), approver.pid, files=files, rights=4
            )
            protocol.require(raw == _READY)
            holder = _Worker(self, response, tuple(fds), files.close)
            try:
                result = dispatch(holder.spawn, self.deadline)
                holder.require_reaped()
            finally:
                holder.close()
            return result

    def accept(self, control, loan, approval, sdk_fd):
        """Bind the actual exercise after the approved worker descended naturally."""
        source, response = self.child
        with ExitStack() as files:
            carrier_fd = os.pidfd_open(self.carrier)
            files.callback(os.close, carrier_fd)
            carrier = egress.HeldProcess(self.carrier, carrier_fd)
            protocol.require(os.getppid() == carrier.pid)
            token = self.scope.name.removeprefix("ocbox-studio-approve-").encode(
                "ascii"
            )
            net = egress._net_identity(self.topology.approval)
            ctl_fds = (loan.fileno(), approval.fileno(), sdk_fd)
            certificate = placement.seal(
                digest=self.identity.digest(),
                boot_id=self.identity.boot,
                cutoff=self.deadline,
                carrier=carrier.pid,
                approver=os.getpid(),
                uid=self.identity.uid,
                gid=self.identity.gid,
                token=token,
                ifindex=self.topology.approval_index,
                namespace=net,
                cgroup=placement._stamp(os.fstat(self.cgroup)),
                descriptors=tuple(placement._stamp(os.fstat(fd)) for fd in ctl_fds),
            )
            try:
                loan.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 0)
                control.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
                _send(source, _READY, *ctl_fds, certificate)
            finally:
                os.close(certificate)
                approval.close()
                source.close()
            _await(response, carrier, self.deadline)
            frame, (worker_fd,) = registry._control_packet(
                response, _PLACED.size, carrier.pid, files=files, rights=1
            )
            kind, worker_pid, result_fd, *worker_loans = _PLACED.unpack(frame)
            protocol.require(kind == b"W" and os.getppid() == carrier.pid)
            worker = egress.HeldProcess(worker_pid, worker_fd)
            worker._live()
            protocol.require(
                placement.process_status(worker.pid)[b"PPid"] == (carrier.pid,)
            )
            self.plan.verify(worker, "worker", worker_loans, result_fd=result_fd)
            _await(control, worker, self.deadline)
            pid = _exercise_arrival(control, self.identity)
            chain = _exercise_chain(
                files,
                self.plan,
                self.identity,
                worker,
                pid,
                self.scope,
                net,
                worker_loans,
            )
            # Only the real exercise gets the authenticated nursery greeting.
            # Enabling credentials on this duplicate before completing the
            # greeting keeps the unnamed socket's other end from autobinding.
            loan.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            loan.close()
            control.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 0)
            # The approved owner half of this pair belongs to the exercise,
            # not Bridge; the supervisor will supply its own end separately.
            return chain, files.pop_all()


def _exercise_arrival(control, identity):
    with ExitStack() as files:
        raw, ancillary, flags, source = control.recvmsg(
            34,
            socket.CMSG_SPACE(placement._CRED.size),
            socket.MSG_DONTWAIT | socket.MSG_CMSG_CLOEXEC,
        )
        for level, kind, value in ancillary:
            if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
                for (fd,) in placement._FD.iter_unpack(value):
                    files.callback(os.close, fd)
        protocol.require(
            raw == placement.ARRIVAL + identity.digest()
            and not flags & ~socket.MSG_CMSG_CLOEXEC
            and source is None
            and len(ancillary) == 1
            and ancillary[0][:2] == (socket.SOL_SOCKET, socket.SCM_CREDENTIALS)
        )
        pid, uid, gid = placement._CRED.unpack(ancillary[0][2])
        protocol.require(pid > 1 and (uid, gid) == (identity.uid, identity.gid))
        return pid


@dataclass(frozen=True, slots=True, repr=False)
class _Ancestry:
    tasks: tuple
    carrier: int
    scope: Path
    net: tuple
    identity: object
    case: str

    @property
    def exercise(self):
        return self.tasks[0]

    def current(self):
        protocol.require(os.getppid() == self.carrier)
        for index, task in enumerate(self.tasks):
            task._live()
            parent = self.tasks[index + 1].pid if index < 2 else self.carrier
            fields = placement.process_status(task.pid)
            protocol.require(
                fields[b"PPid"] == (parent,)
                and fields[b"Uid"] == (self.identity.uid,) * 4
                and fields[b"Gid"] == (self.identity.gid,) * 4
            )
            placement.current_scope(task.pid, self.scope, self.net)
            task._live()
        return True


def _exercise_chain(files, plan, identity, worker, pid, scope, net, loans):
    chain = []
    for role in ("exercise", "runner", "worker"):
        if role == "worker":
            protocol.require(pid == worker.pid)
            task = worker
        else:
            fd = os.pidfd_open(pid)
            files.callback(os.close, fd)
            task = egress.HeldProcess(pid, fd)
        task._live()
        placement.current_scope(pid, scope, net)
        fields = placement.process_status(pid)
        protocol.require(
            fields[b"Uid"] == (identity.uid,) * 4
            and fields[b"Gid"] == (identity.gid,) * 4
        )
        if role != "worker":
            plan.verify(task, role, loans)
        chain.append(task)
        (pid,) = fields[b"PPid"]
    protocol.require(len({task.pid for task in chain}) == 3 and pid == os.getppid())
    for task in chain:
        task._live()
    return _Ancestry(tuple(chain), pid, scope, net, identity, plan.common[0])


@dataclass(slots=True)
class ScopedWorkerProcess:
    """The direct fork whose exact wait remains with the ordered carrier."""

    pid: int
    pidfd: int | None = None
    returncode: int | None = None


_CLONE_NEWNS = 0x00020000
_MS_RDONLY = 1
_MS_REMOUNT = 32
_MS_BIND = 4096
_MS_REC = 16384
_MS_PRIVATE = 1 << 18


def _mount_guardian_resolver():
    """Bind-mount exact guardian resolv.conf in a private mount namespace."""
    libc = ctypes.CDLL(None, use_errno=True)
    protocol.require(libc.unshare(ctypes.c_int(_CLONE_NEWNS)) == 0)
    protocol.require(
        libc.mount(
            None,
            b"/",
            None,
            ctypes.c_ulong(_MS_REC | _MS_PRIVATE),
            None,
        )
        == 0
    )
    holder = Path("/run/oc-box-studio-resolv")
    holder.mkdir(mode=0o755, exist_ok=True)
    os.chmod(holder, 0o755)
    target = holder / f"resolv-{os.getpid()}.conf"
    fd = os.open(
        target,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o444,
    )
    try:
        payload = f"nameserver {registry._PEER}\n".encode("ascii")
        protocol.require(os.write(fd, payload) == len(payload))
        os.fchmod(fd, 0o444)
    finally:
        os.close(fd)
    src = os.fsencode(target)
    protocol.require(
        libc.mount(src, b"/etc/resolv.conf", None, ctypes.c_ulong(_MS_BIND), None) == 0
    )
    protocol.require(
        libc.mount(
            None,
            b"/etc/resolv.conf",
            None,
            ctypes.c_ulong(_MS_BIND | _MS_REMOUNT | _MS_RDONLY),
            None,
        )
        == 0
    )
    os.unlink(target)


class _Worker:
    def __init__(self, bridge, response, loans, retire_loans):
        self.bridge, self.response, self.loans = bridge, response, loans
        self.retire_loans = retire_loans
        self.process = self.pidfd = None
        self._started = False
        self._exec_verified = False

    def spawn(self, case, result_fd, deadline):
        bridge = self.bridge
        identity = bridge.identity
        protocol.require(
            not self._started
            and current_thread() is main_thread()
            and active_count() == 1
            and case.name == placement.CASE
            and (case.uid, case.gid) == (identity.uid, identity.gid)
            and (case.admission_sha256, case.launcher_sha256, case.store_sha256)
            == (identity.admission, identity.launcher, identity.store)
            and repr(deadline) == bridge.plan.common[3]
            and result_fd not in self.loans
            and not os.get_inheritable(result_fd)
        )
        self._started = True
        protocol.Wire.remaining(bridge.deadline)
        cgroup, net = bridge.cgroup, bridge.topology.approval

        def place():
            protocol.require(os.getppid() == bridge.carrier)
            guest.join_network(net)
            _mount_guardian_resolver()
            registry._require(os.path.samestat(os.fstat(cgroup), bridge.scope.lstat()))
            with os.fdopen(
                os.open(
                    "cgroup.procs",
                    os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                    dir_fd=cgroup,
                ),
                "wb",
                buffering=0,
            ) as destination:
                pid = str(os.getpid()).encode("ascii")
                protocol.require(destination.write(pid) == len(pid))
            placement.current_scope(
                os.getpid(), bridge.scope, egress._net_identity(net)
            )
            os.close(cgroup)
            os.close(net)
            os.setgroups([])
            os.setresgid(identity.gid, identity.gid, identity.gid)
            os.setresuid(identity.uid, identity.uid, identity.uid)

        self._fork_worker(
            bridge.plan.argv("worker", result_fd, self.loans),
            place,
            (result_fd, *self.loans, cgroup, net),
            self.loans + (result_fd,),
            bridge.deadline,
        )
        _send(
            self.response,
            _PLACED.pack(b"W", self.process.pid, result_fd, *self.loans),
            self.pidfd,
        )
        return self.process

    def _fork_worker(self, argv, place, keep, forwarded, deadline_ns):
        """Retain the original PID before placement or exec can block."""
        bridge = self.bridge
        interrupted = False

        def interrupt(*_):
            nonlocal interrupted
            interrupted = True

        with (
            ExitStack() as files,
            guest.fork_gate(deadline_ns) as (child_ready, parent_ready),
        ):
            reader, status = os.pipe2(os.O_CLOEXEC)
            files.callback(os.close, reader)
            writer = files.enter_context(os.fdopen(status, "wb", buffering=0))
            entries = os.listdir("/proc/self/fd")
            protocol.require(len(entries) <= 256)
            inherited = {status, *keep, 0, 1, 2}
            previous = signal.signal(signal.SIGINT, interrupt)
            try:
                pid = os.fork()
                if pid == 0:
                    try:
                        signal.signal(signal.SIGINT, signal.SIG_DFL)
                        protocol.require(
                            guest._LIBC.prctl(1, signal.SIGKILL, 0, 0, 0) == 0
                            and os.getppid() == bridge.carrier
                        )
                        child_ready()
                        for fd in map(int, entries):
                            if fd not in inherited:
                                with suppress(OSError):
                                    os.close(fd)
                        os.setsid()
                        os.chdir(bridge.plan.batch)
                        place()
                        # Changing credentials clears parent-death custody.
                        protocol.require(
                            guest._LIBC.prctl(1, signal.SIGKILL, 0, 0, 0) == 0
                            and os.getppid() == bridge.carrier
                        )
                        with open("/dev/null", "r+b", buffering=0) as null:
                            for fd in (0, 1, 2):
                                os.dup2(null.fileno(), fd)
                        for fd in forwarded:
                            os.set_inheritable(fd, True)
                        protocol.Wire.remaining(deadline_ns)
                        os.execve(argv[0], argv, bridge.plan.environment)
                    except BaseException:
                        with suppress(OSError):
                            writer.write(b"X")
                    os._exit(1)
                self.process = ScopedWorkerProcess(pid)
                try:
                    self.pidfd = parent_ready(pid, admit=not interrupted)
                except (OSError, ValueError):
                    self.process.returncode = guest.reap_unreleased(pid)
                    raise protocol.Unverified() from None
                self.process.pidfd = self.pidfd
            finally:
                try:
                    writer.close()
                    self.retire_loans()
                finally:
                    signal.signal(signal.SIGINT, previous)
            if interrupted:
                raise KeyboardInterrupt
            _await(reader, egress.HeldProcess(pid, self.pidfd), deadline_ns)
            protocol.require(os.read(reader, 1) == b"")
            protocol.Wire.remaining(deadline_ns)
            self._exec_verified = True

    def require_reaped(self):
        protocol.require(
            self._exec_verified
            and self.process is not None
            and self.process.returncode == 0
        )
        protocol.require(select.select([self.pidfd], [], [], 0)[0] == [self.pidfd])
        try:
            os.waitid(os.P_PIDFD, self.pidfd, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        except ChildProcessError:
            return  # Existing ordered exchange did the authoritative child wait.
        raise protocol.Unverified()

    def close(self):
        if self.process is None:
            return
        try:
            if self.process.returncode is None:
                fd = self.pidfd
                if fd is None:
                    raise protocol.Unverified()
                if (
                    os.waitid(os.P_PIDFD, fd, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                    is None
                ):
                    with suppress(ProcessLookupError):
                        signal.pidfd_send_signal(
                            fd, signal.SIGINT if self._exec_verified else signal.SIGKILL
                        )
                protocol.require(
                    select.select([fd], [], [], _CLEANUP_SECONDS)[0] == [fd]
                )
                status = os.waitid(os.P_PIDFD, fd, os.WEXITED | os.WNOHANG)
                protocol.require(
                    status is not None and status.si_pid == self.process.pid
                )
                self.process.returncode = (
                    status.si_status
                    if status.si_code == os.CLD_EXITED
                    else -status.si_status
                )
        finally:
            if self.pidfd is not None:
                os.close(self.pidfd)

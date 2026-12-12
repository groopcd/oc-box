"""Bounded Linux ptrace custody for one reviewed Studio attach.

The owner is waiting on the authenticated admission wire. Seize every thread
behind that barrier, before acknowledging it. A non-thread child stays stopped
until its kernel exec operands have been classified. The stock rootless re-exec
is a single same-binary, same-argv child; neither process is rediscovered by
polling for its name. Detach the owner and Podman threads after the first pasta
exec: Podman can then operate normally while pasta's original fork is traced.
"""

from contextlib import ExitStack, contextmanager
import ctypes
import errno
import os
from pathlib import Path
import select
import signal
from threading import get_native_id
from time import monotonic_ns

from oc_box import studio_approval as protocol

from . import conversion_registry_fence as registry
from . import conversion_stage_egress as egress


_CONT, _DETACH = 7, 17
_GETEVENTMSG = 0x4201
_SEIZE, _INTERRUPT = 0x4206, 0x4207
_FORK, _VFORK, _CLONE, _EXEC, _STOP = 1, 2, 3, 4, 128
_EXITKILL = 1 << 20
_OPTIONS = (1 << _FORK) | (1 << _VFORK) | (1 << _CLONE) | (1 << _EXEC) | _EXITKILL
_WALL = 0x40000000
_MAX_TASKS = 512
_MAX_EVENTS = 65536
_QUIET_SIGNALS = frozenset(
    (signal.SIGURG, signal.SIGCHLD, signal.SIGWINCH, signal.SIGPIPE)
)
_PTRACE = ctypes.CDLL(None, use_errno=True).ptrace
_PTRACE.argtypes = (ctypes.c_uint, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p)
_PTRACE.restype = ctypes.c_long


def _ptrace(operation, tid, value=0):
    if _PTRACE(operation, tid, None, value if value else None) != 0:
        raise OSError(ctypes.get_errno(), "Studio trace operation failed")


def _event_id(tid):
    value = ctypes.c_ulong()
    _ptrace(_GETEVENTMSG, tid, ctypes.byref(value))
    protocol.require(1 < value.value < 2**31)
    return value.value


def _task_group(tid):
    status = egress._read(Path(f"/proc/{tid}/status"), 16384)
    fields = [line[6:] for line in status.splitlines() if line.startswith(b"Tgid:\t")]
    protocol.require(len(fields) == 1 and fields[0].isdigit())
    return int(fields[0])


def _same_task(left, right):
    return left.pid == right.pid and os.path.samestat(
        os.fstat(left.pidfd), os.fstat(right.pidfd)
    )


_CONMON = Path("/usr/bin/conmon")
_CRUN = Path("/usr/bin/crun")


def _root_binary_stamp(path):
    try:
        if path.resolve(strict=True) != path:
            raise protocol.Unverified()
        info = path.stat(follow_symlinks=False)
    except OSError:
        raise protocol.Unverified() from None
    protocol.require(
        info.st_uid == 0
        and (info.st_mode & 0o170000) == 0o100000
        and bool(info.st_mode & 0o111)
        and not (info.st_mode & 0o7022)
    )
    return egress._executable_stamp(info)


def _crun_create_matches(argv, container_id):
    try:
        bundle = argv[argv.index(b"--bundle") + 1]
    except (ValueError, IndexError):
        return False
    return (
        argv[:1] == (b"/usr/bin/crun",) and b"create" in argv and container_id in bundle
    )


class _Trace:
    def __init__(self, files, owner, approval, deadline):
        self.files, self.owner, self.approval, self.deadline = (
            files,
            owner,
            approval,
            deadline,
        )
        self.tracer = get_native_id()
        self.tasks = {}
        self.stopped = set()
        self.stop_status = {}
        self.births = {}
        self.pinned = {owner.pid: owner}
        self.events = 0

    def check(self, *, draining=False):
        protocol.require(get_native_id() == self.tracer)
        if not draining:
            protocol.Wire.remaining(self.deadline)
            self.approval.idle()
            self.owner._live()

    def pin(self, pid):
        if pid not in self.pinned:
            protocol.require(len(self.pinned) < _MAX_TASKS)
            fd = os.pidfd_open(pid)
            self.files.callback(os.close, fd)
            self.pinned[pid] = egress.HeldProcess(pid, fd)
        process = self.pinned[pid]
        process._live()
        return process

    def _threads(self):
        with os.scandir(self.owner._live() / "task") as directory:
            threads = set()
            for index, item in enumerate(directory):
                protocol.require(index < _MAX_TASKS and item.name.isdecimal())
                threads.add(int(item.name))
            protocol.require(self.owner.pid in threads)
            return threads

    def seize(self):
        # Stabilize the complete owner thread set. No owner thread is resumed
        # until the authenticated T response has been sent.
        while True:
            self.check()
            new = self._threads() - self.tasks.keys()
            if not new:
                if self._threads() == self.tasks.keys():
                    return
                continue
            for tid in sorted(new):
                protocol.require(
                    len(self.tasks) < _MAX_TASKS and _task_group(tid) == self.owner.pid
                )
                _ptrace(_SEIZE, tid, _OPTIONS)
                self.tasks[tid] = self.owner.pid
                _ptrace(_INTERRUPT, tid)
                current, status = self._next(self.deadline, selected=(tid,))
                protocol.require(current == tid and self._event(status) == _STOP)

    @staticmethod
    def _event(status):
        return status >> 16 if os.WIFSTOPPED(status) else 0

    def _reap_dying_threads(self):
        """Reap orphaned zombie sibling threads whose PTRACE_EVENT_CLONE raced exit_group."""
        reaped = False
        for tid, group in tuple(self.tasks.items()):
            if tid != group or tid == self.owner.pid or tid in self.stopped:
                continue
            try:
                status = egress._read(Path(f"/proc/{tid}/status"), 16384)
            except (OSError, ValueError):
                continue
            if b"\nState:\tZ " not in status and not status.startswith(b"State:\tZ "):
                continue
            try:
                entries = os.listdir(f"/proc/{tid}/task")
            except OSError:
                continue
            for name in entries:
                if not name.isdecimal():
                    continue
                sub = int(name)
                if sub == tid or sub in self.tasks:
                    continue
                try:
                    if _task_group(sub) != tid:
                        continue
                    found, sub_status = os.waitpid(sub, _WALL | os.WNOHANG)
                except (OSError, ValueError):
                    continue
                if found == sub:
                    protocol.require(not os.WIFSTOPPED(sub_status))
                    reaped = True
        return reaped

    def _next(self, deadline, *, selected=None, draining=False):
        # Exact TIDs only: there is also a direct guardian child in this process.
        while monotonic_ns() < deadline:
            self.check(draining=draining)
            for tid in tuple(self.tasks) if selected is None else selected:
                if tid in self.stopped:
                    continue
                try:
                    found, status = os.waitpid(tid, _WALL | os.WNOHANG)
                except ChildProcessError:
                    group = self.tasks.get(tid)
                    if not draining and (
                        tid == self.owner.pid
                        or group in (None, self.owner.pid, tid)
                        or not self._confirm_exiting(tid)
                    ):
                        raise protocol.Unverified() from None
                    self.tasks.pop(tid, None)
                    continue
                if found:
                    self.events += 1
                    protocol.require(draining or self.events <= _MAX_EVENTS)
                    if os.WIFSTOPPED(status):
                        self.stopped.add(tid)
                        self.stop_status[tid] = status
                    else:
                        self.tasks.pop(tid, None)
                    return found, status
            if selected is None and self._reap_dying_threads():
                continue
            if draining and not self.tasks:
                break
            select.select(
                [],
                [],
                [],
                min(0.005, max(0, deadline - monotonic_ns()) / protocol.SECOND),
            )
        return None, None

    @staticmethod
    def _confirm_exiting(tid):
        """Confirm a non-owner tracee that returned ESRCH actually exited."""
        status_path = Path(f"/proc/{tid}/status")
        end = monotonic_ns() + 200_000_000
        while True:
            try:
                status = egress._read(status_path, 16384)
            except FileNotFoundError:
                return True
            except (OSError, ValueError):
                return False
            if (
                b"\nState:\tZ " in status
                or status.startswith(b"State:\tZ ")
                or b"\nState:\tX " in status
                or status.startswith(b"State:\tX ")
            ):
                return True
            if monotonic_ns() >= end:
                return False
            select.select([], [], [], 0.002)

    def _resume(self, tid, operation, sig=0):
        protocol.require(tid in self.stopped)
        try:
            _ptrace(operation, tid, sig)
        except OSError as error:
            group = self.tasks.get(tid)
            if (
                error.errno != errno.ESRCH
                or tid == self.owner.pid
                or group in (None, self.owner.pid)
                or not self._confirm_exiting(tid)
            ):
                raise
            # A non-owner thread (e.g. a Go Podman worker thread stopped on
            # SIGURG) can be woken from ptrace-stop and killed directly by its
            # group's exit_group() between waitpid() and ptrace(). Remove it
            # from stopped so _next() reaps its exact death status, or reap and
            # drop it when detaching during drain.
            self.stopped.remove(tid)
            del self.stop_status[tid]
            if operation == _DETACH:
                try:
                    found, status = os.waitpid(tid, _WALL | os.WNOHANG)
                except ChildProcessError:
                    found, status = 0, 0
                protocol.require(not found or not os.WIFSTOPPED(status))
                self.tasks.pop(tid, None)
            return
        self.stopped.remove(tid)
        del self.stop_status[tid]
        if operation == _DETACH:
            del self.tasks[tid]

    def _birth(self, tid):
        child = _event_id(tid)
        parent = self.tasks[tid]
        protocol.require(child not in self.tasks and len(self.tasks) < _MAX_TASKS)
        self.tasks[child] = None
        found, stopped = self._next(self.deadline, selected=(child,))
        protocol.require(found == child and self._event(stopped) == _STOP)
        group = _task_group(child)
        protocol.require(group in (parent, child))
        self.tasks[child] = group
        if group == child:
            self.births[child] = parent
            self.pin(child)
        return child, group == child

    @staticmethod
    def _ordinary_signal(status):
        sig = os.WSTOPSIG(status)
        protocol.require(sig in _QUIET_SIGNALS)
        return sig

    def release_owner(self):
        self.check()
        for tid in tuple(self.tasks):
            self._resume(tid, _CONT)

    def first_pasta(self, *, attach_argv, podman_stamp, pasta_stamp):
        launch = worker = None
        cid = attach_argv[-1]
        vfork_children = set()
        probed_parents = set()
        conmon_launch = conmon_daemon = crun_proc = crun_mid = crun_init = None
        crun_argv = None
        crun_reexeced = False
        conmon_stamp = crun_stamp = None
        while True:
            tid, status = self._next(self.deadline)
            protocol.require(tid is not None)
            if not os.WIFSTOPPED(status):
                if tid in self.pinned:
                    parent = self.births.get(tid)
                    protocol.require(
                        os.WIFEXITED(status)
                        and os.WEXITSTATUS(status) == 0
                        and tid not in {self.owner.pid, launch, worker}
                    )
                    if tid in {conmon_launch, crun_proc, crun_mid}:
                        continue
                    # Go 1.24's os.checkClonePidfd probes CLONE_VM|CLONE_VFORK|
                    # CLONE_PIDFD once before spawning conmon/pasta; the child
                    # exits 0 without exec or further process births.
                    protocol.require(
                        tid in vfork_children
                        and parent in {launch, worker}
                        and parent not in probed_parents
                    )
                    probed_parents.add(parent)
                continue
            group = self.tasks[tid]
            event = self._event(status)
            if event in (_FORK, _VFORK, _CLONE):
                child, process = self._birth(tid)
                if process:
                    parent = self.births[child]
                    if parent in {self.owner.pid, launch, worker}:
                        if event == _VFORK:
                            vfork_children.add(child)
                    elif parent == conmon_launch and conmon_daemon is None:
                        conmon_daemon = child
                    elif parent == conmon_daemon and crun_proc is None:
                        crun_proc = child
                    elif parent == crun_proc and crun_mid is None:
                        crun_mid = child
                    elif parent == crun_mid and crun_init is None:
                        crun_init = child
                    else:
                        raise protocol.Unverified()
                self._resume(child, _CONT)
                self._resume(tid, _CONT)
            elif event == _EXEC:
                protocol.require(tid == group and _event_id(tid) == tid)
                proc = self.pin(tid)._live()
                parent = self.births.get(tid)
                if tid == crun_proc and crun_argv is not None and not crun_reexeced:
                    # crun re-execs itself from an anonymous memfd (CVE-2019-5736)
                    # with identical create argv for this exact container.
                    protocol.require(egress._argv(proc) == crun_argv)
                    crun_reexeced = True
                    self._resume(tid, _CONT)
                    continue
                stamp = egress._executable_stamp((proc / "exe").stat())
                if stamp == podman_stamp:
                    protocol.require(egress._argv(proc) == attach_argv)
                    if launch is None and parent == self.owner.pid:
                        launch = tid
                    else:
                        protocol.require(worker is None and parent == launch)
                        worker = tid
                    self._resume(tid, _CONT)
                elif stamp == pasta_stamp:
                    active = worker if worker is not None else launch
                    expected = (
                        {launch, tid} if worker is None else {launch, worker, tid}
                    )
                    for extra in (
                        conmon_launch,
                        conmon_daemon,
                        crun_proc,
                        crun_mid,
                        crun_init,
                    ):
                        if extra is not None:
                            expected.add(extra)
                    for probe in vfork_children:
                        if (
                            probe not in expected
                            and self.births.get(probe) in probed_parents
                        ):
                            expected.add(probe)
                    protocol.require(
                        active is not None
                        and parent == active
                        and set(self.births) == expected
                        and registry._stock_exec_stop(tid, status)
                    )
                    return (
                        self.pin(launch),
                        self.pin(active),
                        self.pin(tid),
                        status,
                    )
                elif (
                    conmon_launch is None
                    and parent in {launch, worker}
                    and parent is not None
                    and stamp
                    == (conmon_stamp := conmon_stamp or _root_binary_stamp(_CONMON))
                ):
                    argv = egress._argv(proc)
                    protocol.require(
                        argv[:9]
                        == (
                            b"/usr/bin/conmon",
                            b"--api-version",
                            b"1",
                            b"-c",
                            cid,
                            b"-u",
                            cid,
                            b"-r",
                            b"/usr/bin/crun",
                        )
                    )
                    conmon_launch = tid
                    self._resume(tid, _CONT)
                elif (
                    tid == crun_proc
                    and crun_argv is None
                    and stamp == (crun_stamp := crun_stamp or _root_binary_stamp(_CRUN))
                ):
                    argv = egress._argv(proc)
                    protocol.require(_crun_create_matches(argv, cid))
                    crun_argv = argv
                    self._resume(tid, _CONT)
                else:
                    raise protocol.Unverified()
            else:
                protocol.require(event == 0)
                self._resume(tid, _CONT, self._ordinary_signal(status))

    def detach_others(self, pasta):
        """Leave only the held pasta exec under trace; nothing network-capable was let loose."""
        # Parent death after enrollment must stop pasta until its exact daemon
        # fork is held and both can be detached under the fence's lifetime.
        self._drain(exclude=pasta.pid)

    def daemon(self, fence, pasta):
        self._resume(pasta.pid, _CONT)
        avx2_switched = False
        clones = set()
        clone_count = 0
        while True:
            tid, status = self._next(self.deadline)
            protocol.require(tid is not None)
            if tid in clones:
                if not os.WIFSTOPPED(status):
                    protocol.require(
                        os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0
                    )
                    clones.remove(tid)
                    continue
                protocol.require(self._event(status) == 0)
                self._resume(tid, _CONT, self._ordinary_signal(status))
                continue
            protocol.require(tid == pasta.pid and os.WIFSTOPPED(status))
            event = self._event(status)
            if event == _FORK:
                protocol.require(not clones)
                child, process = self._birth(tid)
                protocol.require(process)
                daemon = fence.record_daemon_fork(wait_status=status)
                protocol.require(_same_task(self.pin(child), daemon))
                self._resume(child, _DETACH)
                self._resume(tid, _DETACH)
                return daemon
            if event in (_VFORK, _CLONE) and clone_count < 16:
                # pasta's NS_CALL / do_clone() runs short-lived non-exec'ing
                # netns setup helpers (CLONE_VM|CLONE_VFORK|SIGCHLD) that exit
                # 0 before daemonizing.
                child, process = self._birth(tid)
                protocol.require(process)
                clones.add(child)
                clone_count += 1
                self._resume(child, _CONT)
                self._resume(tid, _CONT)
                continue
            if event == _EXEC and not avx2_switched:
                # Debian /usr/bin/pasta re-execs /usr/bin/pasta.avx2 on AVX2 CPUs
                # before daemonizing; admit that single root-owned ELF transition.
                proc = pasta._live()
                protocol.require(
                    egress._PASTA_AVX2.resolve(strict=True) == egress._PASTA_AVX2
                    and egress._executable_stamp((proc / "exe").stat())
                    == egress._executable_stamp(
                        egress._PASTA_AVX2.stat(follow_symlinks=False)
                    )
                )
                avx2_switched = True
                self._resume(tid, _CONT)
                continue
            protocol.require(event == 0)
            self._resume(tid, _CONT, self._ordinary_signal(status))

    def _drain(self, *, exclude=None):
        # Cleanup has a separate short deadline, but never authorizes progress.
        # Preserve pending ordinary signals when detaching known borrowed tasks.
        deadline = monotonic_ns() + 2 * protocol.SECOND
        for tid in tuple(self.tasks):
            if tid != exclude and tid not in self.stopped:
                try:
                    _ptrace(_INTERRUPT, tid)
                except OSError as error:
                    if error.errno != errno.ESRCH:
                        raise
        while self.tasks.keys() - self.stopped - {exclude}:
            tid, status = self._next(
                deadline, selected=tuple(self.tasks.keys() - {exclude}), draining=True
            )
            protocol.require(tid is not None)
        # Nothing is detached until every outstanding stop is accounted for.
        # A newly reported fork may already have created an unclassified child;
        # leave kernel custody intact instead of resuming the parent or child.
        stops = {tid: self.stop_status[tid] for tid in self.stopped if tid != exclude}
        protocol.require(
            all(self._event(status) in (0, _STOP) for status in stops.values())
        )
        for tid, status in stops.items():
            sig = os.WSTOPSIG(status) if self._event(status) == 0 else 0
            self._resume(tid, _DETACH, sig)


@contextmanager
def seize_owner(owner, approval, deadline, *, abort=None):
    """Dedicated approver trace; a refusal retains EXITKILL custody until exit."""
    with ExitStack() as files:
        trace = _Trace(files, owner, approval, deadline)
        try:
            trace.seize()
            yield trace
        except BaseException:
            if abort is not None:
                abort()
            # Detaching an unadmitted exec would run it. The dedicated
            # one-attempt tracer exits on refusal; Linux terminates its exact
            # remaining tracees instead. Final scope retirement is separate.
            raise
        else:
            trace._drain()

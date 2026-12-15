"""Fixed fork, descriptor custody and bounded readback for the conversion guest."""

from contextlib import ExitStack, contextmanager, nullcontext, suppress
import ctypes
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
from threading import active_count, current_thread, get_native_id, main_thread
from time import monotonic_ns

from oc_box import studio_approval as protocol

from . import conversion_registry_fence as registry
from . import conversion_stage_egress as egress


_LIBC = ctypes.CDLL(None, use_errno=True)


def join_network(fd):
    expected = egress._net_identity(fd)
    if _LIBC.setns(fd, egress._CLONE_NEWNET):
        raise OSError(ctypes.get_errno(), "Cannot enter the pinned network namespace")
    protocol.require(egress._network(Path("/proc/thread-self/ns/net")) == expected)


@contextmanager
def fork_gate(deadline):
    """Keep the direct child idle until the parent holds its exact pidfd."""
    with ExitStack() as files:
        read, write = os.pipe2(os.O_CLOEXEC)
        incoming = files.enter_context(os.fdopen(read, "rb", buffering=0))
        outgoing = files.enter_context(os.fdopen(write, "wb", buffering=0))

        def child_ready():
            outgoing.close()
            protocol.require(
                select.select([incoming], [], [], protocol.Wire.remaining(deadline))[0]
                == [incoming]
                and incoming.read(1) == b"G"
            )
            incoming.close()
            protocol.Wire.remaining(deadline)

        def parent_ready(pid, *, admit=True):
            with outgoing:
                incoming.close()
                fd = os.pidfd_open(pid)
                try:
                    if admit:
                        protocol.Wire.remaining(deadline)
                        protocol.require(outgoing.write(b"G") == 1)
                except BaseException:
                    os.close(fd)
                    raise
            return fd

        yield child_ready, parent_ready


def reap_unreleased(pid):
    """Bounded direct-child wait after the gate closes; no signal or lookup."""
    deadline = monotonic_ns() + 3 * protocol.SECOND
    while monotonic_ns() < deadline:
        found, status = os.waitpid(pid, os.WNOHANG)
        if found == pid:
            return os.waitstatus_to_exitcode(status)
        select.select([], [], [], min(0.01, protocol.Wire.remaining(deadline)))
    raise protocol.Unverified()


@contextmanager
def child(function, *, keep=(), deadline_ns):
    """Run a fixed direct child with no inherited sockets except named FD custody."""
    protocol.require(
        active_count() == 1
        and current_thread() is main_thread()
        and get_native_id() == os.getpid()
    )
    protocol.Wire.remaining(deadline_ns)
    parent = os.getpid()
    # Snapshot before fork so the child does not accidentally retain the
    # supervisor's endpoint, packet monitor or other namespace descriptors.
    fd = None
    with fork_gate(deadline_ns) as (child_ready, parent_ready):
        entries = os.listdir("/proc/thread-self/fd")
        protocol.require(
            len(entries) <= 256 and all(item.isdecimal() for item in entries)
        )
        retained = {fd for fd in keep if fd is not None}
        interrupted = False

        def interrupt(*_):
            nonlocal interrupted
            interrupted = True

        previous = signal.signal(signal.SIGINT, interrupt)
        try:
            pid = os.fork()
            if pid == 0:
                try:
                    signal.signal(signal.SIGINT, previous)
                    if (
                        _LIBC.prctl(1, signal.SIGKILL, 0, 0, 0)
                        or os.getppid() != parent
                    ):
                        os._exit(1)
                    child_ready()
                    for fd in map(int, entries):
                        if fd not in retained:
                            with suppress(OSError):
                                os.close(fd)
                    function()
                except BaseException:
                    os._exit(1)
                os._exit(0)
            try:
                fd = parent_ready(pid, admit=not interrupted)
            except (OSError, ValueError):
                reap_unreleased(pid)
                raise protocol.Unverified() from None
        finally:
            if fd is None:
                signal.signal(signal.SIGINT, previous)
    task = egress.HeldProcess(pid, fd)
    try:
        signal.signal(signal.SIGINT, previous)
        if interrupted:
            raise KeyboardInterrupt
        yield task
    finally:
        try:
            # A consumer may already have reaped the exact guardian itself.
            state = os.waitid(os.P_PIDFD, fd, os.WEXITED | os.WNOHANG)
            if state is None:
                with suppress(ProcessLookupError):
                    signal.pidfd_send_signal(fd, signal.SIGKILL)
                if not select.select([fd], [], [], 1)[0]:
                    raise protocol.Unverified()
                state = os.waitid(os.P_PIDFD, fd, os.WEXITED | os.WNOHANG)
            protocol.require(state is not None and state.si_pid == pid)
        except ChildProcessError:
            pass
        finally:
            os.close(fd)


def reap(task, deadline):
    protocol.require(
        select.select([task.pidfd], [], [], protocol.Wire.remaining(deadline))[0]
    )
    status = os.waitid(os.P_PIDFD, task.pidfd, os.WEXITED | os.WNOHANG)
    protocol.require(
        status is not None
        and status.si_pid == task.pid
        and status.si_code == os.CLD_EXITED
        and status.si_status == 0
    )
    protocol.Wire.remaining(deadline)


def lock_network_configuration():
    """Drop the guardian's ability to configure routes after native readback."""
    # At this point the fixed child holds only its namespace and wire.
    for capability in (12, 21):  # CAP_NET_ADMIN and CAP_SYS_ADMIN
        if _LIBC.prctl(24, capability, 0, 0, 0):
            raise OSError(ctypes.get_errno(), "Cannot drop guardian administration")
    header = (ctypes.c_uint32 * 2)(0x20080522, 0)
    data = (ctypes.c_uint32 * 6)()
    if _LIBC.capget(ctypes.byref(header), ctypes.byref(data)):
        raise OSError(ctypes.get_errno(), "Cannot read guardian capabilities")
    for index in range(3):  # effective, permitted and inheritable lower word
        data[index] &= ~((1 << 12) | (1 << 21))
    if _LIBC.capset(ctypes.byref(header), ctypes.byref(data)) or _LIBC.prctl(
        38, 1, 0, 0, 0
    ):
        raise OSError(ctypes.get_errno(), "Cannot seal guardian capabilities")
    protocol.require(
        _LIBC.prctl(23, 12, 0, 0, 0) == 0
        and _LIBC.prctl(23, 21, 0, 0, 0) == 0
        and _LIBC.capget(ctypes.byref(header), ctypes.byref(data)) == 0
        and not any(value & ((1 << 12) | (1 << 21)) for value in data[:3])
    )


def send_fd(wire, kind, fd):
    credentials = registry._CREDENTIALS.pack(os.getpid(), os.getuid(), os.getgid())
    protocol.require(
        wire.sendmsg(
            [kind],
            [
                (socket.SOL_SOCKET, socket.SCM_CREDENTIALS, credentials),
                (socket.SOL_SOCKET, socket.SCM_RIGHTS, registry._FD.pack(fd)),
            ],
            socket.MSG_DONTWAIT,
        )
        == len(kind)
    )


def receive_fd(wire, pid, expected, deadline, check):
    while True:
        check()
        if select.select([wire], [], [], min(0.05, protocol.Wire.remaining(deadline)))[
            0
        ]:
            break
    with ExitStack() as files:
        frame, descriptors = registry._control_packet(
            wire, len(expected), pid, files=files, rights=1
        )
        protocol.require(frame == expected)
        protocol.Wire.remaining(deadline)
        files.pop_all()
        return descriptors[0]


def bounded_command(argv, *, deadline_ns, limit, pass_fds=(), input_bytes=None):
    """Keep stdout and subprocess lifetime bounded even on failed kernel reads."""
    return command_status(
        argv,
        deadline_ns=min(deadline_ns, monotonic_ns() + protocol.SECOND),
        limit=limit,
        pass_fds=pass_fds,
        input_bytes=input_bytes,
    )[1]


def command_status(
    argv,
    *,
    deadline_ns,
    limit,
    pass_fds=(),
    input_bytes=None,
    env=None,
    credentials=None,
    exits=(0,),
):
    with (
        _command_input(input_bytes)
        if input_bytes is not None
        else nullcontext() as source
    ):
        child = subprocess.Popen(
            argv,
            cwd="/",
            env={"PATH": os.defpath, "LC_ALL": "C"} if env is None else env,
            stdin=source if source is not None else subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            pass_fds=pass_fds,
            **({} if credentials is None else credentials),
        )
    try:
        raw = bytearray()
        while select.select(
            [child.stdout], [], [], protocol.Wire.remaining(deadline_ns)
        )[0]:
            part = os.read(child.stdout.fileno(), min(4096, limit + 1 - len(raw)))
            if not part:
                status = child.wait(timeout=protocol.Wire.remaining(deadline_ns))
                protocol.require(status in exits)
                return status, bytes(raw)
            raw.extend(part)
            protocol.require(len(raw) <= limit)
        raise protocol.Unverified()
    finally:
        child.stdout.close()
        if child.poll() is None:
            child.kill()
            child.wait(timeout=1)


@contextmanager
def _command_input(raw):
    protocol.require(len(raw) <= 8192)
    fd = os.memfd_create("studio-kernel-rules", os.MFD_CLOEXEC)
    try:
        protocol.require(os.write(fd, raw) == len(raw))
        os.lseek(fd, 0, os.SEEK_SET)
        yield fd
    finally:
        os.close(fd)

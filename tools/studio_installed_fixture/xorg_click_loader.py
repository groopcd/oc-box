"""Private worker boundary for the signed stock Xorg route proof.

The disposable-guest supervisor binds the original Xorg task, loader image
and one independently approved stock-browser action. An unbound actor or
worker cannot start a trace. Use one initially unnamed SEQPACKET pair. The
supervisor sends one plan plus its original Xorg pidfd, then awaits READY.
After the separate action/checks it sends STOP and half-closes. The worker
must observe that EOF before collecting. It closes the perf event and every
trace-related fd before sending the fixed result; it closes its endpoint
without shutdown and exits. The supervisor exposes the result only after
the exact child's verified zero exit, its socket EOF, and a real reap.
"""

from contextlib import contextmanager, ExitStack
from contextvars import ContextVar
from math import ceil
import os
from pathlib import Path
import select
import signal
import socket
import stat
from struct import Struct
from time import monotonic_ns

from . import _xorg_click_kernel as kernel
from . import stock_window, xorg_click_trace as trace
from .conversion_registry_guardian import GuardianUnverified, _arm_lifetime
from .send_coordination import HeldSendChild, SendCoordinationRefused
from .x11_delivery import DeliveryUnverified, _require
from .xorg_click_guest import GuestBoot, _WORKER_PACKAGE, require_disposable_vm


_CATEGORY = "xorg-trace-loader-unverified"
_UNAVAILABLE = "xorg-trace-supervisor-unavailable"
_XORG = Path("/usr/lib/xorg/Xorg")
_CRED = Struct("=iII")
_FD = Struct("=i")
_ACCOUNT = Struct("<II")
_PLAN, _READY, _STOP, _RESULT = b"XCP1", b"XCA1", b"XCT1", b"XCR1"
_MAX_FRAME = len(_RESULT) + trace.SNAPSHOT_SIZE
_ZERO_NONCE = bytes(16)
_ACTOR = ContextVar("studio-xorg-click-actor", default=None)
_RETIRE_NS = trace._NS


def _require_verified_supervisor(boot=None):
    _require(type(boot) is GuestBoot, _UNAVAILABLE)
    boot.current()


def arm_probe(plan, *, action_role=None):
    """Arm the loan only for the fixed role selected by the scoped click caller.

    Pass the caller's role independently of the reviewed scope, for example
    ``partial(arm_probe, action_role="show-panels")`` as the collector callback.
    Omitting the role refuses; it cannot select the loan's role implicitly.
    """
    actor = _ACTOR.get()
    _require(actor is not None, _UNAVAILABLE)
    from .xorg_click_supervisor import _ActorProbe

    _require(type(actor) is _ActorProbe, _UNAVAILABLE)
    return actor.arm(plan, action_role=action_role)


def _live_deadline(deadline):
    now = monotonic_ns()
    _require(
        type(deadline) is int
        and now < deadline <= now + trace._MAX_SECONDS * trace._NS,
        _CATEGORY,
    )


def _plan_values(config, uid, gid, deadline):
    _live_deadline(deadline)
    _require(
        type(config) is bytes
        and len(config) == trace._CONFIG.size
        and type(uid) is type(gid) is int
        and 0 < uid < 0xFFFFFFFF
        and 0 < gid < 0xFFFFFFFF,
        _CATEGORY,
    )
    expiry, nonce, pid, base, index, xid, root, x, y, wx, wy, opcode, device, source = (
        trace._CONFIG.unpack(config)
    )
    _require(
        monotonic_ns() < expiry <= deadline
        and nonce != _ZERO_NONCE
        and 1 < pid <= 0x7FFFFFFF
        and 0 < index < 0x8000
        and any(base == index << n and xid >> n == index for n in range(1, 29))
        and 3 < base <= xid <= 0x1FFFFFFF
        and 3 < root <= 0x1FFFFFFF
        and xid != root
        and all(value >= 0 and not value & 0xFFFF for value in (x, y, wx, wy))
        and 128 <= opcode <= 255
        and 1 < device <= 0xFFFF
        and 1 < source <= 0xFFFF
        and device != source,
        _CATEGORY,
    )
    return expiry, nonce, pid


def _receive(wire, expected, *, descriptor_into=None):
    """Return one authenticated bounded record, strict EOF, or no packet yet."""
    try:
        raw, controls, flags, _ = wire.recvmsg(
            _MAX_FRAME + 1,
            socket.CMSG_SPACE(_CRED.size) + socket.CMSG_SPACE(_FD.size),
            socket.MSG_DONTWAIT | socket.MSG_CMSG_CLOEXEC,
        )
    except BlockingIOError:
        return None, None
    with ExitStack() as held:
        credentials, descriptors = [], []
        unexpected = False
        for level, kind, value in controls:
            if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
                complete = len(value) // _FD.size * _FD.size
                unexpected |= complete != len(value)
                for (fd,) in _FD.iter_unpack(value[:complete]):
                    held.callback(os.close, fd)
                    descriptors.append(fd)
            elif (level, kind) == (socket.SOL_SOCKET, socket.SCM_CREDENTIALS):
                credentials.append(value)
            else:
                unexpected = True
        _require(
            len(raw) <= _MAX_FRAME
            and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
            and not unexpected,
            _CATEGORY,
        )
        if not (raw or controls):
            return b"", None
        _require(
            raw
            and credentials == [_CRED.pack(*expected)]
            and len(descriptors) == int(descriptor_into is not None),
            _CATEGORY,
        )
        if descriptors:
            descriptor_into.enter_context(held.pop_all())
        return raw, descriptors[0] if descriptors else None


def _wait(wire, deadline, liveness_fd=None):
    remaining = deadline - monotonic_ns()
    _require(remaining > 0, _CATEGORY)
    poll = select.poll()
    poll.register(wire, select.POLLIN)
    if liveness_fd is not None:
        poll.register(liveness_fd, select.POLLIN)
    ready = poll.poll(ceil(remaining / 1_000_000))
    _require(ready and monotonic_ns() < deadline, _CATEGORY)
    return ready


def _expect(wire, expected, deadline, *, liveness_fd=None, descriptor_into=None):
    number = wire.fileno()
    while True:
        events = _wait(wire, deadline, liveness_fd)
        _require(
            all(
                fd == number and not mask & (select.POLLERR | select.POLLNVAL)
                for fd, mask in events
            ),
            _CATEGORY,
        )
        raw, descriptor = _receive(wire, expected, descriptor_into=descriptor_into)
        if raw is not None:
            return raw, descriptor


def _send(wire, payload, descriptor=None):
    controls = (
        []
        if descriptor is None
        else [(socket.SOL_SOCKET, socket.SCM_RIGHTS, _FD.pack(descriptor))]
    )
    _require(
        wire.sendmsg([payload], controls, socket.MSG_NOSIGNAL) == len(payload),
        _CATEGORY,
    )


def _pidinfo(fd, pid):
    with open(f"/proc/self/fdinfo/{fd}", "rb") as info:
        raw = info.read(1025)
    fields = {b"Pid", b"NSpid"}
    values = [
        (field, value.strip())
        for line in raw.splitlines()
        for field, _, value in (line.partition(b":"),)
        if field in fields
    ]
    numeral = str(pid).encode("ascii")
    _require(
        len(raw) <= 1024
        and len(values) == 2
        and dict(values) == {key: numeral for key in fields},
        _CATEGORY,
    )


def _live_pidfd(fd, pid):
    _require(
        type(fd) is int
        and fd >= 3
        and not os.get_inheritable(fd)
        and os.readlink(f"/proc/thread-self/fd/{fd}") == "anon_inode:[pidfd]",
        _CATEGORY,
    )
    poll = select.poll()
    poll.register(fd, select.POLLIN)
    _require(not poll.poll(0), _CATEGORY)
    _pidinfo(fd, pid)
    _require(not poll.poll(0), _CATEGORY)


class _PinnedTask:
    def __init__(self, files, pid, uid, gid, original, boot=None):
        self.pid, self.original = pid, original
        self.uid, self.gid = uid, gid
        self.peer = (pid, uid, gid)
        self.executable = _XORG
        self._boot = boot
        self.proc = Path("/proc") / str(pid)
        _live_pidfd(original, pid)
        self.pidfd = os.pidfd_open(pid)
        files.callback(os.close, self.pidfd)
        self._poll = select.poll()
        self._poll.register(original, select.POLLIN)
        self._poll.register(self.pidfd, select.POLLIN)
        stock_window._safe_system_file(_XORG)
        self.exe = os.open(_XORG, os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW)
        files.callback(os.close, self.exe)
        self._stamp = stock_window._file_stamp(os.fstat(self.exe))
        self.current()
        trace._stock_elf(self.exe)
        self.current()

    def current(self):
        _require(not self._poll.poll(0), _CATEGORY)
        if self._boot is not None:
            self._boot.current(self.pid)
        _pidinfo(self.original, self.pid)
        _pidinfo(self.pidfd, self.pid)
        proc = self.proc.stat()
        _require(
            os.path.samefile(self.proc / "ns/pid", "/proc/1/ns/pid")
            and os.path.samefile("/proc/thread-self/ns/pid", "/proc/1/ns/pid")
            and (proc.st_uid, proc.st_gid) == (self.uid, self.gid)
            and (self.proc / "exe").readlink() == _XORG
            and self._stamp
            == stock_window._file_stamp((self.proc / "exe").stat())
            == stock_window._file_stamp(_XORG.lstat())
            == stock_window._file_stamp(os.fstat(self.exe))
            and not self._poll.poll(0),
            _CATEGORY,
        )

    def pmu_type(self):
        return self._boot.pmu_type()


def _object_bytes(fd):
    info = os.fstat(fd)
    size = info.st_size
    _require(stat.S_ISREG(info.st_mode) and 0 < size <= 128 * 1024, _CATEGORY)
    data = os.pread(fd, size + 1, 0)
    _require(len(data) == size, _CATEGORY)
    return data


def _worker_exchange(wire, object_fd, deadline, *, expected_boot=None):
    """Enter only from the pinned, fresh worker image on the admitted boot."""
    try:
        _require(
            expected_boot is not None and __package__ == _WORKER_PACKAGE, _UNAVAILABLE
        )
        with wire, ExitStack() as files:
            files.callback(os.close, object_fd)
            boot = GuestBoot(files, expected_boot, deadline)
            require_disposable_vm(deadline)
            _serve(files, wire, object_fd, deadline, boot)
    except (OSError, AttributeError, GuardianUnverified, stock_window.WindowUnverified):
        raise DeliveryUnverified(_CATEGORY) from None


def _serve(files, wire, object_fd, deadline, boot):
    _require_verified_supervisor(boot)
    parent = os.getppid()
    _live_deadline(deadline)
    _require(
        os.getuid() == os.geteuid() == 0
        and os.getgid() == os.getegid()
        and wire.family == socket.AF_UNIX
        and wire.type == socket.SOCK_SEQPACKET
        and wire.getsockname() == wire.getpeername() == ""
        and wire.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) == 1,
        _CATEGORY,
    )
    expected = (parent, os.getuid(), os.getgid())
    _require(
        wire.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _CRED.size)
        == _CRED.pack(*expected),
        _CATEGORY,
    )
    # This applies only to the fixture's dedicated worker process.
    _arm_lifetime(parent, deadline)
    raw, original = _expect(wire, expected, deadline, descriptor_into=files)
    header = len(_PLAN) + _ACCOUNT.size
    _require(
        raw.startswith(_PLAN) and len(raw) == header + trace._CONFIG.size, _CATEGORY
    )
    uid, gid = _ACCOUNT.unpack_from(raw, len(_PLAN))
    config = raw[header:]
    expiry, nonce, pid = _plan_values(config, uid, gid, deadline)
    task = _PinnedTask(files, pid, uid, gid, original, boot)
    data = _object_bytes(object_fd)

    def finish():
        _require(_receive(wire, expected) == (None, None), _CATEGORY)
        _send(wire, _READY + nonce)
        _require(
            _expect(wire, expected, expiry, liveness_fd=task.pidfd)
            == (_STOP + nonce, None)
            and _expect(wire, expected, expiry, liveness_fd=task.pidfd) == (b"", None),
            _CATEGORY,
        )

    snapshot = kernel._capture(task, config, data, finish)
    _require(
        len(snapshot) == trace.SNAPSHOT_SIZE
        and trace._RESULT.unpack_from(snapshot) == (nonce, 2, 0, 0, 2),
        _CATEGORY,
    )
    task.current()
    files.close()
    _require(monotonic_ns() < expiry, _CATEGORY)
    _send(wire, _RESULT + snapshot)


def _receive_reaped(wire, child, expected, nonce, deadline):
    """Keep the original PID unreaped during both authenticated reads."""
    while (status := child._peek()) is None:
        _wait(child._pidfd, deadline)
    try:
        _require(
            status.si_pid == expected[0]
            and status.si_uid == expected[1]
            and status.si_code == os.CLD_EXITED
            and status.si_status == 0,
            _CATEGORY,
        )
        raw, _ = _receive(wire, expected)
        _require(
            raw is not None
            and len(raw) == _MAX_FRAME
            and raw.startswith(_RESULT + nonce)
            and trace._RESULT.unpack_from(raw, len(_RESULT)) == (nonce, 2, 0, 0, 2)
            and _receive(wire, expected) == (b"", None),
            _CATEGORY,
        )
    finally:
        reap_by = (monotonic_ns() + _RETIRE_NS) / trace._NS
        _require(child.reap(deadline=reap_by) == 0, _CATEGORY)
    _require(monotonic_ns() < deadline, _CATEGORY)
    return raw[len(_RESULT) :]


def _retire(child):
    """After closing the socket, verify reap or report uncertain retirement."""
    child._owned()
    _require(not child.custody_lost, "xorg-trace-loader-retirement-unverified")
    if child.exit_code is not None:
        return
    deadline = monotonic_ns() + _RETIRE_NS
    poll = select.poll()
    poll.register(child._pidfd, select.POLLIN)
    if child._peek() is None and not poll.poll(100):
        # Signal only the independently held direct child. It normally exits
        # on socket EOF, including on cancellation before READY.
        try:
            signal.pidfd_send_signal(child._pidfd, signal.SIGKILL)
        except ProcessLookupError:
            pass
        _wait(child._pidfd, deadline)
    _require(
        child.reap(deadline=deadline / trace._NS) is not None,
        "xorg-trace-loader-retirement-unverified",
    )


@contextmanager
def _supervisor_exchange(plan, original, uid, gid, deadline, spawn, *, boot=None):
    """The private original loader protocol; `spawn` owns exclusive waits."""
    _require_verified_supervisor(boot)
    snapshot = None
    child = None

    def take():
        nonlocal snapshot
        _require(snapshot is not None, _CATEGORY)
        result, snapshot = snapshot, None
        return result

    try:
        _require(type(plan) is trace.ProbePlan, _CATEGORY)
        expiry, nonce, pid = _plan_values(plan.config, uid, gid, deadline)
        _require(plan.server_pid == pid, _CATEGORY)
        _live_pidfd(original, pid)
        parent, worker = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with parent, worker:
            for endpoint in (parent, worker):
                endpoint.setblocking(False)
            # Do not let Linux autobind the sending endpoint before the worker
            # can verify the initial unnamed pair and its creator's peer creds.
            worker.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            _send(parent, _PLAN + _ACCOUNT.pack(uid, gid) + plan.config, original)
            parent.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            child = spawn(worker.fileno(), deadline)
            worker.close()
            _require(type(child) is HeldSendChild and child._peek() is None, _CATEGORY)
            expected = (child._pid, os.getuid(), os.getgid())
            _require(
                _expect(parent, expected, expiry, liveness_fd=child._pidfd)
                == (_READY + nonce, None)
                and child._peek() is None,
                _CATEGORY,
            )
            yield take
            _require(child._peek() is None and monotonic_ns() < expiry, _CATEGORY)
            _require(_receive(parent, expected) == (None, None), _CATEGORY)
            _send(parent, _STOP + nonce)
            parent.shutdown(socket.SHUT_WR)
            result = _receive_reaped(parent, child, expected, nonce, expiry)
            _live_pidfd(original, pid)
        _require(monotonic_ns() < expiry, _CATEGORY)
        snapshot = result
    except (OSError, SendCoordinationRefused, stock_window.WindowUnverified):
        raise DeliveryUnverified(_CATEGORY) from None
    finally:
        if type(child) is HeldSendChild:
            try:
                _retire(child)
            except (DeliveryUnverified, OSError, SendCoordinationRefused):
                raise DeliveryUnverified(
                    "xorg-trace-loader-retirement-unverified"
                ) from None

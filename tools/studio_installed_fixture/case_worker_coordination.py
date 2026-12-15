"""Fixture-only result boundary for the installed Studio workspace-only v2 batch.

The guest supervisor must independently pin the boot, exact worker
deployment, and per-case admission and installed launcher before dispatch. It
loans one anonymous socket to one exact direct worker in the selected account.
The worker adopts it before launching anything else. The runner, exercise and
installed foreground still run locally in that account with their existing
parent and UID checks. Neither the runner nor its descendants get this socket.

Only a fully checked live worker may export a closed observation digest. Its
final local artifact readback must match the initial case binding, with cleanup
and independent local runner/exercise waits already verified. The channel
proves provenance and order of private receipts and their exact observation
bytes. It cannot produce a release result or admit live execution.
"""

from contextlib import ExitStack, contextmanager, suppress
from dataclasses import dataclass, fields
from hashlib import sha256
from math import ceil
import os
from pathlib import Path
import re
import secrets
import select
import signal
import socket
import stat
import struct
from subprocess import DEVNULL, Popen, TimeoutExpired
import sys
from threading import current_thread, main_thread
from time import monotonic, monotonic_ns
from types import ModuleType


_ORDER = ("brave", "firefox", "conversion-decline", "conversion-approve")
_BRAVE_ORDER = ("brave", "conversion-decline", "conversion-approve")
_BROWSERS = _ORDER[:2]
_BOOT = re.compile(rb"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\n")
_SHA = re.compile(r"[a-f0-9]{64}")
_COMMIT = re.compile(r"[a-f0-9]{40}")
_VERSION = re.compile(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}")
_CRED = struct.Struct("=iII")
_FD = struct.Struct("=i")
_CHALLENGE = b"OSC2"
_RESULT = b"OSR2"
_TOKEN_BYTES = 32
_BIND_SIZE = len(_CHALLENGE) + 2 * _TOKEN_BYTES
_BODY = struct.Struct("!BBB11s32s32sB32s")
_DIRECTORIES = 6  # case root, runtime, graphroot, runroot, volumes, engine tmp
_STORE = struct.Struct("!37s" + "QQ" * _DIRECTORIES)
_LIMIT = _BIND_SIZE + _BODY.size + _STORE.size
_SNAPSHOT_LIMIT = 64 * 1024
_WAIT = os.WEXITED | os.WNOHANG
_MAX_SECONDS = 4 * 60 * 60
_CANCEL_SECONDS = 240
_BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
_ORIGINAL_CAPTURE_SLOT = "original-capture-fd-v1"
_XORG_ACTOR_SLOT = "xorg-actor-fd-v1"
_OPERATOR_SLOT = "studio-operator-fd-v1"
_APPROVAL_SLOT = "--internal-studio-conversion-approval-fds"
_APPROVAL_CASE = _ORDER[-1]


class CaseWorkerRefused(ValueError):
    """Fixed category: never include received data, paths or account metadata."""


def _require(ok, category="case-worker-result-unverified"):
    if not ok:
        raise CaseWorkerRefused(category)


@contextmanager
def _fixed_errors():
    try:
        yield
    except CaseWorkerRefused:
        raise
    except Exception:
        raise CaseWorkerRefused("case-worker-channel-unverified") from None


def _deadline(value):
    now = monotonic()
    _require(type(value) in (float, int) and now < value <= now + _MAX_SECONDS)


def _remaining(deadline):
    remaining = deadline - monotonic()
    _require(remaining > 0, "case-worker-timeout")
    return remaining


def _uint(value, bits):
    return type(value) is int and 0 <= value < 2**bits


def _hex(value, pattern=_SHA):
    return type(value) is str and pattern.fullmatch(value) is not None


def _boot_id(value):
    return type(value) is bytes and _BOOT.fullmatch(value) is not None


def _read_boot_id():
    fd = os.open(_BOOT_ID, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(fd)
        _require(
            stat.S_ISREG(info.st_mode)
            and not info.st_mode & 0o022
            and os.path.samestat(info, os.stat(_BOOT_ID, follow_symlinks=False))
            and info.st_dev == os.stat("/proc/self").st_dev,
            "case-worker-boot-unverified",
        )
        value = source.read(64)
    _require(_boot_id(value), "case-worker-boot-unverified")
    return value


def _require_current_boot(expected):
    _require(_read_boot_id() == expected, "case-worker-boot-unverified")


@dataclass(frozen=True, repr=False, slots=True)
class BatchInputs:
    """Common verified inputs; the exact per-worker receipt pins the rest."""

    source_commit: str
    runner_commit: str
    worker_sha256: str
    exercise_sha256: str
    wheel_sha256: str
    sdist_sha256: str
    native_sha256: str
    podman_executable_sha256: str
    image_archive_sha256: str
    preflight_image_archive_sha256: str

    def __post_init__(self):
        _require(
            all(
                _hex(
                    getattr(self, field.name),
                    _COMMIT if field.name.endswith("_commit") else _SHA,
                )
                for field in fields(self)
            )
            and self.image_archive_sha256 != self.preflight_image_archive_sha256,
            "case-worker-inputs-unverified",
        )

    def _bytes(self):
        return b"".join(
            bytes.fromhex(getattr(self, field.name)) for field in fields(self)
        )


@dataclass(frozen=True, repr=False, slots=True)
class CaseBinding:
    """Independent expectations, never learned from a worker result or nonce."""

    name: str
    uid: int
    gid: int
    admission_sha256: str
    launcher_sha256: str
    store_sha256: str | None = None

    def __post_init__(self):
        _require(
            type(self.name) is str
            and self.name in _ORDER
            and _uint(self.uid, 32)
            and self.uid not in (0, 2**32 - 1)
            and _uint(self.gid, 32)
            and self.gid != 2**32 - 1
            and _hex(self.admission_sha256)
            and _hex(self.launcher_sha256)
            and (self.store_sha256 is None or _hex(self.store_sha256)),
            "case-worker-inputs-unverified",
        )


def _binding(inputs, case, boot):
    _require(
        type(inputs) is BatchInputs and type(case) is CaseBinding and _boot_id(boot)
    )
    return sha256(
        b"oc-box/installed-studio-workspace-only-v2/case-worker/v2\0"
        + inputs._bytes()
        + boot
        + struct.pack("!BII", _ORDER.index(case.name), case.uid, case.gid)
        + bytes.fromhex(case.admission_sha256)
        + bytes.fromhex(case.launcher_sha256)
        + (bytes(32) if case.store_sha256 is None else bytes.fromhex(case.store_sha256))
    ).digest()


@dataclass(frozen=True, repr=False, slots=True)
class _StockIdentity:
    boot: bytes
    directories: tuple[tuple[int, int], ...]

    def __post_init__(self):
        _require(
            _boot_id(self.boot)
            and len(self.directories) == _DIRECTORIES
            and all(
                _uint(dev, 64) and _uint(ino, 64) and ino
                for dev, ino in self.directories
            )
            and self.directories == tuple(sorted(set(self.directories))),
            "case-worker-stock-store-unverified",
        )

    def _bytes(self):
        return _STORE.pack(
            self.boot, *(part for pair in self.directories for part in pair)
        )


@dataclass(frozen=True, repr=False, slots=True)
class _Observation:
    observation_sha256: str
    store_sha256: str
    podman_version: str
    runner_exit: int
    exercise_exit: int
    cancelled: bool
    stock: _StockIdentity | None
    operator_original_receipt_sha256: str | None = None

    def _bytes(self, name, boot):
        operator = self.operator_original_receipt_sha256
        _require(
            _hex(self.observation_sha256)
            and _hex(self.store_sha256)
            and type(self.podman_version) is str
            and _VERSION.fullmatch(self.podman_version)
            and type(self.runner_exit) is int
            and self.runner_exit == 0
            and type(self.exercise_exit) is int
            and self.exercise_exit == 0
            and self.cancelled is False
            and (operator is None or (name in _BROWSERS and _hex(operator))),
            "case-worker-observations-incomplete",
        )
        if name in _BROWSERS or self.stock is not None:
            _require(
                type(self.stock) is _StockIdentity and self.stock.boot == boot,
                "case-worker-stock-store-unverified",
            )
        else:
            _require(self.stock is None)
        body = _BODY.pack(
            self.runner_exit,
            self.exercise_exit,
            self.cancelled,
            self.podman_version.encode("ascii"),
            bytes.fromhex(self.observation_sha256),
            bytes.fromhex(self.store_sha256),
            operator is not None,
            bytes(32) if operator is None else bytes.fromhex(operator),
        )
        return body if self.stock is None else body + self.stock._bytes()


def _observation(packet, challenge, name, boot, *, snapshot_required=False):
    start = _RESULT + challenge[len(_CHALLENGE) :]
    size = _BODY.size + (_STORE.size if name in _BROWSERS or snapshot_required else 0)
    end = len(start) + size
    _require(packet.startswith(start) and len(packet) >= end)
    body, snapshot = packet[len(start) : end], packet[end:]
    _require(
        0 < len(snapshot) <= _SNAPSHOT_LIMIT if snapshot_required else not snapshot
    )
    runner, exercise, cancelled, version, observation, store, present, operator = (
        _BODY.unpack_from(body)
    )
    stock = None
    if name in _BROWSERS or snapshot_required:
        stock_boot, *stamps = _STORE.unpack_from(body, _BODY.size)
        stock = _StockIdentity(stock_boot, tuple(zip(stamps[::2], stamps[1::2])))
    _require(cancelled in (0, 1) and present in (0, 1))
    result = _Observation(
        observation.hex(),
        store.hex(),
        version.rstrip(b"\0").decode("ascii"),
        runner,
        exercise,
        bool(cancelled),
        stock,
        operator.hex() if present else None,
    )
    _require(
        result._bytes(name, boot) == body
        and (not snapshot_required or sha256(snapshot).digest() == observation)
    )
    return (result, snapshot) if snapshot_required else result


def _receive(sock, credentials, maximum=_LIMIT):
    raw, controls, flags, _ = sock.recvmsg(
        maximum, socket.CMSG_SPACE(_CRED.size), socket.MSG_CMSG_CLOEXEC
    )
    for level, kind, value in controls:
        if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
            # recvmsg can install fds even when the frame will be refused.
            for offset in range(0, len(value) - _FD.size + 1, _FD.size):
                os.close(_FD.unpack_from(value, offset)[0])
    _require(not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC))
    _require(
        not (raw or controls)
        or (
            bool(raw)
            and controls == [(socket.SOL_SOCKET, socket.SCM_CREDENTIALS, credentials)]
        )
    )
    return raw


def _wait(fd, deadline):
    poll = select.poll()
    poll.register(fd, select.POLLIN)
    _require(poll.poll(ceil(_remaining(deadline) * 1000)), "case-worker-timeout")
    _remaining(deadline)


def _read_result(
    process, sock, case, deadline, *, maximum=_LIMIT, approval_cutoff_ns=None
):
    scoped = type(process) is not Popen
    _require(
        scoped is (approval_cutoff_ns is not None)
        and (not scoped or case.name == _APPROVAL_CASE)
        and type(process.pid) is int
        and process.pid > 1
        and process.returncode is None
    )
    if scoped:
        _require(type(process.pidfd) is int and process.pidfd >= 3)
        pidfd = os.dup(process.pidfd)
    else:
        pidfd = os.pidfd_open(process.pid)
    try:
        while (status := os.waitid(os.P_PIDFD, pidfd, _WAIT | os.WNOWAIT)) is None:
            _wait(pidfd, deadline)
        try:
            _remaining(deadline)
            if scoped:
                _require(monotonic_ns() < approval_cutoff_ns, "case-worker-timeout")
            _require(
                status.si_pid == process.pid
                and status.si_uid == case.uid
                and status.si_code == os.CLD_EXITED
                and status.si_status == 0,
                "case-worker-exit-unverified",
            )
            credentials = _CRED.pack(process.pid, case.uid, case.gid)
            _require(sock.getsockname() == sock.getpeername() == "")
            packet = _receive(sock, credentials, maximum)
            # The worker must close its endpoint without shutdown; a surviving
            # copy cannot supply EOF. Keep the PID unreaped through both reads.
            _require(packet and _receive(sock, credentials) == b"")
        finally:
            _require(
                os.waitid(os.P_PIDFD, pidfd, _WAIT) == status,
                "case-worker-exit-unverified",
            )
            process.returncode = (
                status.si_status
                if status.si_code == os.CLD_EXITED
                else -status.si_status
            )
        _remaining(deadline)
        if scoped:
            _require(monotonic_ns() < approval_cutoff_ns, "case-worker-timeout")
        return packet
    finally:
        os.close(pidfd)


class _BrowserEndpoint:
    """One private descent of a checked root-created browser endpoint."""

    _category = ""
    _passcred = False

    def __init__(self, fd, case, supervisor_pid):
        _require(
            case in _BROWSERS
            and type(fd) is int
            and fd >= 3
            and not os.get_inheritable(fd)
            and type(supervisor_pid) is int
            and 1 < supervisor_pid < 2**31
            and current_thread() is main_thread(),
            self._category,
        )
        self._owner = os.getpid()
        self._case, self._supervisor = case, supervisor_pid
        wire = socket.socket(fileno=fd)
        try:
            _require(
                wire.family == socket.AF_UNIX
                and wire.type == socket.SOCK_SEQPACKET
                and wire.getsockname() == wire.getpeername() == ""
                and (
                    wire.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED)
                    == int(self._passcred)
                )
                and wire.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _CRED.size)
                == _CRED.pack(supervisor_pid, 0, 0),
                self._category,
            )
        finally:
            # Validate the inherited object without consuming its root packet
            # or taking a second copy of the receiver.
            wire.detach()
        self._fd = fd
        self._stamp = os.fstat(fd)

    def _check(self, case):
        _require(
            self._owner == os.getpid()
            and current_thread() is main_thread()
            and case == self._case
            and self._fd is not None
            and not os.get_inheritable(self._fd)
            and os.path.samestat(os.fstat(self._fd), self._stamp),
            self._category,
        )
        return self._fd

    def _take(self, case):
        fd = self._check(case)
        self._fd = None
        return fd

    def _close(self):
        if self._fd is not None:
            fd, self._fd = self._fd, None
            os.close(fd)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self._close()


class OriginalCaptureLoan(_BrowserEndpoint):
    """One private descent of the root-created Original crop receiver."""

    _category = "case-capture-loan-unverified"
    _passcred = True


class XorgActorLoan(_BrowserEndpoint):
    """One private descent of the dedicated root monitor's Xorg actor socket."""

    _category = "case-xorg-actor-loan-unverified"


class StudioOperatorLoan(_BrowserEndpoint):
    """The original root supervisor's separate operator endpoint."""

    _category = "case-studio-operator-loan-unverified"


def _operator_words(words):
    if _OPERATOR_SLOT not in words:
        return words, None, None
    _require(
        len(words) >= 22
        and words[0] in _BROWSERS
        and words[-6] == _XORG_ACTOR_SLOT
        and words[-3] == _OPERATOR_SLOT
        and words.count(_OPERATOR_SLOT) == 1
        and all(re.fullmatch(r"[1-9][0-9]{0,9}", word) for word in words[-2:]),
        StudioOperatorLoan._category,
    )
    fd, supervisor = map(int, words[-2:])
    _require(3 <= fd < 2**31 and 1 < supervisor < 2**31, StudioOperatorLoan._category)
    return words[:-3], fd, supervisor


def _adopt_operator(fd, result, capture, actor):
    if fd is None:
        return
    others = (result, capture, actor)
    _require(
        capture is not None
        and actor is not None
        and fd not in others
        and os.get_inheritable(fd)
        and all(
            not os.path.samestat(os.fstat(fd), os.fstat(other)) for other in others
        ),
        StudioOperatorLoan._category,
    )
    os.set_inheritable(fd, False)


def _xorg_actor_words(words):
    if _XORG_ACTOR_SLOT not in words:
        return words, None, None
    _require(
        len(words) >= 19
        and words[-6] == _ORIGINAL_CAPTURE_SLOT
        and words[0] in _BROWSERS
        and words[-3] == _XORG_ACTOR_SLOT
        and words.count(_XORG_ACTOR_SLOT) == 1
        and all(re.fullmatch(r"[1-9][0-9]{0,9}", word) for word in words[-2:]),
        XorgActorLoan._category,
    )
    fd, supervisor = map(int, words[-2:])
    _require(3 <= fd < 2**31 and 1 < supervisor < 2**31, XorgActorLoan._category)
    return words[:-3], fd, supervisor


def _adopt_xorg_actor(fd, result_fd, capture_fd):
    if fd is None:
        return
    others = (result_fd, capture_fd)
    _require(
        capture_fd is not None
        and fd not in others
        and os.get_inheritable(fd)
        and all(
            not os.path.samestat(os.fstat(fd), os.fstat(other)) for other in others
        ),
        XorgActorLoan._category,
    )
    os.set_inheritable(fd, False)


def _adopt_capture(words, result_fd, *, root_parent=False):
    """Immediately set CLOEXEC on the separate private exec slot."""
    _require(words and words[0] in _ORDER, "case-capture-loan-unverified")
    if words[0] not in _BROWSERS:
        _require(_ORIGINAL_CAPTURE_SLOT not in words, "case-capture-loan-unverified")
        return words, None, None
    _require(
        len(words) >= 16
        and words[-3] == _ORIGINAL_CAPTURE_SLOT
        and words.count(_ORIGINAL_CAPTURE_SLOT) == 1
        and all(re.fullmatch(r"[1-9][0-9]{0,9}", word) for word in words[-2:]),
        "case-capture-loan-unverified",
    )
    fd, supervisor = map(int, words[-2:])
    _require(
        3 <= fd < 2**31
        and 1 < supervisor < 2**31
        and fd != result_fd
        and os.get_inheritable(fd)
        and not os.path.samestat(os.fstat(fd), os.fstat(result_fd))
        and (not root_parent or supervisor == os.getppid()),
        "case-capture-loan-unverified",
    )
    os.set_inheritable(fd, False)
    return words[:-3], fd, supervisor


def _approval_words(words):
    """Parse only the internal approval suffix; kernel admission is separate."""
    if _APPROVAL_SLOT not in words:
        return words, None
    _require(
        len(words) >= 16
        and words[0] == _APPROVAL_CASE
        and words[-5] == _APPROVAL_SLOT
        and words.count(_APPROVAL_SLOT) == 1
        and all(re.fullmatch(r"[1-9][0-9]{0,9}", word) for word in words[-4:])
    )
    fds = tuple(map(int, words[-4:]))
    _require(len(set(fds)) == 4 and min(fds) >= 3 and max(fds) < 2**31)
    return words[:-5], fds


@contextmanager
def _approval_exec(words, upstream_fd):
    """Clear inherited approval descriptors before running any companion code."""
    clean, fds = _approval_words(words)
    _require(clean and (clean[0] == _APPROVAL_CASE) is (fds is not None))
    with ExitStack() as files:
        if fds is not None:
            _require(upstream_fd not in fds)
            for fd in fds:
                files.callback(os.close, fd)
                _require(os.get_inheritable(fd))
                os.set_inheritable(fd, False)
        yield fds, files


class DirectCaseChild:
    """Exclusive custody of one Popen child, including an interrupted launch."""

    def __init__(
        self,
        argv,
        *,
        cwd,
        env,
        credentials=None,
        original_capture=None,
        xorg_actor=None,
        studio_operator=None,
        approval_loan=None,
    ):
        self._argv, self._cwd, self._env = argv, cwd, env
        self._credentials = {} if credentials is None else credentials
        self._child = None
        self._interrupted = False
        _require(
            original_capture is None or type(original_capture) is OriginalCaptureLoan
        )
        _require(
            xorg_actor is None
            or (type(xorg_actor) is XorgActorLoan and original_capture is not None),
            XorgActorLoan._category,
        )
        _require(
            studio_operator is None
            or (
                type(studio_operator) is StudioOperatorLoan
                and xorg_actor is not None
                and studio_operator._supervisor == original_capture._supervisor
            ),
            StudioOperatorLoan._category,
        )
        self._loans = (
            (_ORIGINAL_CAPTURE_SLOT, original_capture),
            (_XORG_ACTOR_SLOT, xorg_actor),
            (_OPERATOR_SLOT, studio_operator),
        )
        _require(approval_loan is None or not any(loan for _, loan in self._loans))
        self._approval_loan = approval_loan

    def spawn(self, case, fd, deadline):
        _require(
            current_thread() is main_thread()
            and self._child is None
            and _remaining(deadline)
            and not os.get_inheritable(fd)
        )
        distinct = [os.fstat(fd)]
        for _, loan in self._loans:
            if loan is not None:
                stamp = os.fstat(loan._check(case.name))
                _require(
                    not any(os.path.samestat(stamp, prior) for prior in distinct),
                    loan._category,
                )
                distinct.append(stamp)

        def interrupt(*_):
            self._interrupted = True

        # Record an interrupt across Popen until the Popen handle is recorded.
        # Do not set a signal mask that an exec'd worker could inherit.
        previous = signal.signal(signal.SIGINT, interrupt)
        try:
            with ExitStack() as transferred:
                argv = self._argv(case, fd, deadline)
                descriptors = [fd]
                for slot, loan in self._loans:
                    if loan is not None:
                        descriptor = loan._take(case.name)
                        transferred.callback(os.close, descriptor)
                        descriptors.append(descriptor)
                        argv = [*argv, slot, str(descriptor), str(loan._supervisor)]
                if self._approval_loan is not None:
                    _require(case.name == _APPROVAL_CASE and not self._credentials)
                    approval = self._approval_loan
                    transferred.callback(approval.close)
                    argv, borrowed = approval.forward(argv)
                    _require(
                        len(borrowed) == 4
                        and len(
                            {
                                (os.fstat(item).st_dev, os.fstat(item).st_ino)
                                for item in (fd, *borrowed)
                            }
                        )
                        == 5
                    )
                    descriptors.extend(borrowed)
                self._child = Popen(
                    argv,
                    cwd=self._cwd,
                    env=self._env,
                    stdin=DEVNULL,
                    stdout=DEVNULL,
                    stderr=DEVNULL,
                    start_new_session=True,
                    pass_fds=tuple(descriptors),
                    **self._credentials,
                )
        finally:
            signal.signal(signal.SIGINT, previous)
        if self._interrupted:
            raise KeyboardInterrupt
        return self._child

    def __enter__(self):
        return self

    def __exit__(self, *_):
        child = self._child
        if child is None or child.returncode is not None:
            return
        # The result reader reaps only after verification. On failure, send
        # one request to the original child and await actual reap; in
        # particular do not signal a local runner/exercise/owner indirectly
        # through a process-group kill.
        with _fixed_errors():
            pidfd = os.pidfd_open(child.pid)
            try:
                if os.waitid(os.P_PIDFD, pidfd, _WAIT | os.WNOWAIT) is None:
                    with suppress(ProcessLookupError):
                        signal.pidfd_send_signal(pidfd, signal.SIGINT)
                try:
                    child.wait(timeout=_CANCEL_SECONDS)
                except (TimeoutExpired, KeyboardInterrupt):
                    raise CaseWorkerRefused("case-worker-cleanup-unconfirmed") from None
            finally:
                os.close(pidfd)


def _exchange(
    inputs,
    case,
    boot,
    deadline,
    spawn,
    *,
    snapshot_required=False,
    approval_cutoff_ns=None,
):
    _remaining(deadline)
    _require(os.getuid() == os.geteuid() and os.getgid() == os.getegid())
    parent, worker = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with parent, worker:
        for endpoint in (parent, worker):
            endpoint.setblocking(False)
        challenge = (
            _CHALLENGE
            + secrets.token_bytes(_TOKEN_BYTES)
            + _binding(inputs, case, boot)
        )
        # A Linux sender with SO_PASSCRED would autobind an abstract address.
        # Each endpoint enables credentials for its receive direction only.
        worker.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        _require(parent.send(challenge) == len(challenge))
        parent.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        parent.shutdown(socket.SHUT_WR)
        process = spawn(case, worker.fileno(), deadline)
        worker.close()
        maximum = _LIMIT + (_SNAPSHOT_LIMIT if snapshot_required else 0)
        if approval_cutoff_ns is not None:
            packet = _read_result(
                process,
                parent,
                case,
                deadline,
                maximum=maximum,
                approval_cutoff_ns=approval_cutoff_ns,
            )
        else:
            packet = _read_result(process, parent, case, deadline, maximum=maximum)
    return _observation(
        packet, challenge, case.name, boot, snapshot_required=snapshot_required
    )


class _WorkerChannel:
    """One-shot result writer owned by the pinned direct case worker."""

    def __init__(
        self,
        fd,
        inputs,
        case,
        boot,
        *,
        supervisor_uid,
        supervisor_gid,
        deadline,
        already_cloexec=False,
    ):
        self._pid, self._parent = os.getpid(), os.getppid()
        self._owned()
        with _fixed_errors():
            _require(
                type(fd) is int
                and fd >= 3
                and os.get_inheritable(fd) is not already_cloexec
            )
            sock = None
            try:
                os.set_inheritable(fd, False)
                sock = socket.socket(fileno=fd)
                _deadline(deadline)
                binding = _binding(inputs, case, boot)
                _require_current_boot(boot)
                _require(
                    self._parent > 1
                    and os.getuid() == os.geteuid() == case.uid
                    and os.getgid() == os.getegid() == case.gid
                )
                credentials = _CRED.pack(self._parent, supervisor_uid, supervisor_gid)
                _require(
                    sock.family == socket.AF_UNIX
                    and sock.type == socket.SOCK_SEQPACKET
                    and sock.getsockname() == sock.getpeername() == ""
                    and sock.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) == 1
                    and sock.getsockopt(
                        socket.SOL_SOCKET, socket.SO_PEERCRED, _CRED.size
                    )
                    == credentials
                )
                sock.setblocking(False)
                challenge = _receive(sock, credentials)
                _require(
                    challenge.startswith(_CHALLENGE)
                    and len(challenge) == _BIND_SIZE
                    and challenge[-_TOKEN_BYTES:] == binding
                    and _receive(sock, credentials) == b""
                    and os.getppid() == self._parent
                )
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 0)
                _remaining(deadline)
            except BaseException:
                with suppress(OSError):
                    if sock is None:
                        os.close(fd)
                    else:
                        sock.close()
                raise
        self._sock, self._challenge = sock, challenge
        self._case, self._boot, self._deadline = case, boot, deadline
        self._spent = False

    def _owned(self):
        _require(current_thread() is main_thread() and self._pid == os.getpid())

    def _current(self):
        _remaining(self._deadline)
        _require_current_boot(self._boot)
        _require(
            os.getppid() == self._parent
            and os.getuid() == os.geteuid() == self._case.uid
            and os.getgid() == os.getegid() == self._case.gid
        )

    def _publish(
        self,
        *,
        checked_inputs,
        checked_case,
        observation_sha256,
        store_sha256,
        podman_version,
        runner_exit,
        exercise_exit,
        cancelled,
        stock_proof=None,
        operator_original_receipt_sha256=None,
        snapshot=None,
    ):
        """Publish the complete local result and any separate live Original gesture receipt."""
        self._owned()
        _require(not self._spent)
        self._spent = True
        with self._sock, _fixed_errors():
            self._current()
            _require(
                _binding(checked_inputs, checked_case, self._boot)
                == self._challenge[-_TOKEN_BYTES:],
                "case-worker-result-binding-unverified",
            )
            stock = None
            if self._case.name in _BROWSERS:
                # Import the stock verifier only in the worker's verified
                # installed environment. The supervisor uses stdlib only.
                from .stock_store import StockStoreProof

                _require(
                    type(stock_proof) is StockStoreProof
                    and stock_proof.browser == self._case.name
                    and stock_proof._uid == self._case.uid
                    and stock_proof.store_sha256 == store_sha256
                    and stock_proof.podman_version == podman_version,
                    "case-worker-stock-store-unverified",
                )
                stock = _StockIdentity(
                    stock_proof._boot, tuple(sorted(stock_proof._directories))
                )
            else:
                _require(stock_proof is None)
            self._send(
                _Observation(
                    observation_sha256,
                    store_sha256,
                    podman_version,
                    runner_exit,
                    exercise_exit,
                    cancelled,
                    stock,
                    operator_original_receipt_sha256,
                ),
                snapshot,
            )

    def _send(self, result, snapshot):
        if snapshot is not None:
            _require(
                type(snapshot) is bytes
                and 0 < len(snapshot) <= _SNAPSHOT_LIMIT
                and sha256(snapshot).hexdigest() == result.observation_sha256
            )
        packet = (
            _RESULT
            + self._challenge[len(_CHALLENGE) :]
            + result._bytes(self._case.name, self._boot)
            + (b"" if snapshot is None else snapshot)
        )
        _require(self._sock.send(packet) == len(packet))
        self._current()

    def _forward(self, checked_inputs, checked_case, result, snapshot):
        """Forward only after the private runner child and exercise have reaped."""
        self._owned()
        _require(not self._spent)
        self._spent = True
        with self._sock, _fixed_errors():
            self._current()
            _require(
                _binding(checked_inputs, checked_case, self._boot)
                == self._challenge[-_TOKEN_BYTES:],
                "case-worker-result-binding-unverified",
            )
            _require(type(snapshot) is bytes and type(result) is _Observation)
            self._send(result, snapshot)

    def close(self):
        self._owned()
        self._spent = True
        self._sock.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


@dataclass(frozen=True, slots=True)
class CaseWorkerReceipt:
    """Private transport receipt; contains no raw stock directory or boot data."""

    name: str
    admission_sha256: str
    launcher_sha256: str
    observation_sha256: str
    store_sha256: str
    podman_version: str
    runner_exit: int
    exercise_exit: int
    worker_exit: int
    operator_original_receipt_sha256: str | None = None


class OrderedCaseWorkers:
    """Accept the next exact case once. Any refusal permanently stops dispatch."""

    def __init__(self, inputs, cases, *, boot, deadline):
        _deadline(deadline)
        names = tuple(case.name for case in cases) if type(cases) is tuple else ()
        _require(
            current_thread() is main_thread()
            and type(inputs) is BatchInputs
            and _boot_id(boot)
            and type(cases) is tuple
            and all(type(case) is CaseBinding for case in cases)
            and names in (_ORDER, _BRAVE_ORDER),
            "case-worker-plan-unverified",
        )
        if names == _ORDER:
            _require(cases[0].uid != cases[1].uid, "case-worker-plan-unverified")
            accounts = {(case.uid, case.gid) for case in cases[:2]}
            _require(
                all((case.uid, case.gid) in accounts for case in cases[2:]),
                "case-worker-plan-unverified",
            )
        else:
            _require(
                (cases[0].uid, cases[0].gid) == (cases[1].uid, cases[1].gid)
                and cases[0].uid != cases[2].uid
                and cases[0].gid != cases[2].gid,
                "case-worker-plan-unverified",
            )
        self._inputs, self._cases, self._boot = inputs, cases, boot
        self._pid, self._deadline = os.getpid(), deadline
        self._receipts = []
        self._observations = []
        self._stores = []
        self._brave = None
        self._stopped = False

    def _owned(self):
        _require(current_thread() is main_thread() and self._pid == os.getpid())

    def accept_next(
        self,
        spawn,
        *,
        snapshot_required=False,
        expected_stock=None,
        expected_store_sha256=None,
        admission_bytes=None,
        approval_dispatch=None,
        approval_completion=None,
    ):
        """`spawn` loans fd only to the independently pinned exact direct worker.

        The supervisor must own all waits exclusively. Its launch path retains
        custody for cleanup if a worker outlives the deadline. This boundary
        emits no signals and never authorizes another case after a refusal.
        Live dispatch requires an in-packet snapshot and an independently
        pinned store identity for every case. The digest-only form is
        retained for isolated framing checks and cannot complete a batch.
        """
        self._owned()
        _require(not self._stopped and len(self._receipts) < len(self._cases))
        self._stopped = True  # includes interruption or uncertain launch/cleanup
        case = self._cases[len(self._receipts)]
        with _fixed_errors():
            _require_current_boot(self._boot)
            _require(
                type(snapshot_required) is bool
                and snapshot_required is (case.store_sha256 is not None)
                and (
                    not snapshot_required
                    or (
                        type(expected_stock) is _StockIdentity
                        and expected_stock.boot == self._boot
                        and _hex(expected_store_sha256)
                        and expected_store_sha256 == case.store_sha256
                        and type(admission_bytes) is bytes
                        and 0 < len(admission_bytes) <= 128 * 1024
                        and sha256(admission_bytes).hexdigest() == case.admission_sha256
                        and len(self._observations) == len(self._receipts)
                    )
                )
            )
            approval = snapshot_required and case.name == _APPROVAL_CASE
            _require((approval_dispatch is not None) is approval)
            _require((approval_completion is not None) is approval)
            if approval:
                _require(
                    spawn is None
                    and callable(approval_dispatch)
                    and isinstance(approval_completion, type)
                )
                staged = []
                attempted_cutoff = None

                def receive(approval_spawn, cutoff_ns):
                    nonlocal attempted_cutoff
                    _require(type(cutoff_ns) is int and attempted_cutoff is None)
                    attempted_cutoff = cutoff_ns
                    _require(
                        monotonic_ns()
                        < cutoff_ns
                        <= int(self._deadline * 1_000_000_000)
                    )
                    cutoff = cutoff_ns / 1_000_000_000
                    staged.append(
                        _exchange(
                            self._inputs,
                            case,
                            self._boot,
                            cutoff,
                            approval_spawn,
                            snapshot_required=True,
                            approval_cutoff_ns=cutoff_ns,
                        )
                    )
                    return staged[0]

                completed = approval_dispatch(receive)
                _require(
                    type(completed) is approval_completion
                    and len(staged) == 1
                    and completed.ordered_result is staged[0]
                    and completed.cutoff_ns == attempted_cutoff
                )
                exchange = staged[0]
            else:
                exchange = _exchange(
                    self._inputs,
                    case,
                    self._boot,
                    self._deadline,
                    spawn,
                    snapshot_required=snapshot_required,
                )
            result, snapshot = exchange if snapshot_required else (exchange, None)
            _require_current_boot(self._boot)
            _require(
                expected_stock is None or expected_stock == result.stock,
                "case-worker-stock-store-unverified",
            )
            if snapshot_required:
                _require(
                    type(snapshot) is bytes
                    and 0 < len(snapshot) <= _SNAPSHOT_LIMIT
                    and sha256(snapshot).hexdigest() == result.observation_sha256
                    and expected_store_sha256 == result.store_sha256
                    and all(
                        set(result.stock.directories).isdisjoint(previous.directories)
                        for previous in self._stores
                    ),
                    "case-worker-distinct-store-binding-unverified",
                )
            _require(
                all(
                    result.store_sha256 != prior.store_sha256
                    and result.observation_sha256 != prior.observation_sha256
                    and result.podman_version == prior.podman_version
                    for prior in self._receipts
                ),
                "case-worker-result-binding-unverified",
            )
            if case.name == "brave":
                self._brave = result.stock
            if case.name == "firefox":
                # Same predicate as the stock-store verifier: actual boot and
                # directory identity, not merely different reported digests.
                _require(
                    self._brave.boot == result.stock.boot == self._boot
                    and set(self._brave.directories).isdisjoint(
                        result.stock.directories
                    ),
                    "case-worker-distinct-stock-stores-unverified",
                )
                self._brave = None
            receipt = CaseWorkerReceipt(
                case.name,
                case.admission_sha256,
                case.launcher_sha256,
                result.observation_sha256,
                result.store_sha256,
                result.podman_version,
                result.runner_exit,
                result.exercise_exit,
                0,  # independently measured direct worker reap
                result.operator_original_receipt_sha256,
            )
            _remaining(self._deadline)
            if approval:
                _require(monotonic_ns() < attempted_cutoff)
            self._receipts.append(receipt)
            if snapshot_required:
                self._stores.append(result.stock)
                self._observations.append((receipt, admission_bytes, snapshot))
        self._stopped = False
        return (receipt, snapshot) if snapshot_required else None

    def complete_receipts(self):
        self._owned()
        _require(not self._stopped and len(self._receipts) == len(self._cases))
        return tuple(self._receipts)

    def completed_batch(self):
        """Return only snapshot-backed complete observations for adjudication."""
        self.complete_receipts()
        return self.observed_prefix()

    def observed_prefix(self):
        self._owned()
        _remaining(self._deadline)
        _require_current_boot(self._boot)
        _require(
            not self._stopped
            and 0 < len(self._observations) == len(self._receipts) == len(self._stores)
        )
        return self._inputs, tuple(self._observations)


def _worker_main(argv):
    """Start as the supervisor's exact, unprivileged direct worker."""
    _require(
        len(argv) >= 3
        and sys.flags.isolated
        and sys.flags.no_site
        and sys.dont_write_bytecode
        and os.getuid() == os.geteuid() != 0
        and os.getgid() == os.getegid()
    )
    # Take the transport off the inheritance list before reading or running
    # any Python from the runner. Re-adoption below checks the live peer.
    fd = int(argv[0])
    _require(fd >= 3 and os.get_inheritable(fd))
    os.set_inheritable(fd, False)
    with _approval_exec(argv[3:], fd) as (approval_fds, approval_files):
        return _worker_handoff(argv, fd, approval_fds, approval_files)


def _worker_handoff(argv, fd, approval_fds, approval_files):
    words, operator_fd, operator_supervisor = _operator_words(argv[3:])
    words, actor_fd, actor_supervisor = _xorg_actor_words(words)
    # The worker is the first Python code run after exec. Set CLOEXEC before
    # executing or importing the separately pinned runner.
    root_capture = _adopt_capture(words, fd, root_parent=True)
    actor_adopted = False
    operator_adopted = False
    try:
        _adopt_xorg_actor(actor_fd, fd, root_capture[1])
        actor_adopted = actor_fd is not None
        _require(
            operator_supervisor in (None, root_capture[2]), StudioOperatorLoan._category
        )
        _adopt_operator(operator_fd, fd, root_capture[1], actor_fd)
        operator_adopted = operator_fd is not None
        runner, expected = Path(argv[1]), argv[2]
        _require(runner.is_absolute() and runner.resolve(strict=True) == runner)
        _require(_hex(expected))
        with runner.open("rb") as source:
            code = source.read(1024**2 + 1)
        _require(0 < len(code) <= 1024**2 and sha256(code).hexdigest() == expected)
        module = ModuleType("_studio_ordered_case_runner")
        module.__file__ = str(runner)
        exec(compile(code, str(runner), "exec"), module.__dict__)
    except BaseException:
        if operator_adopted:
            os.close(operator_fd)
        if actor_adopted:
            os.close(actor_fd)
        if root_capture[1] is not None:
            os.close(root_capture[1])
        raise
    extra = (
        {}
        if actor_fd is None
        else {
            "actor_fd": actor_fd,
            "actor_supervisor": actor_supervisor,
        }
    )
    if operator_fd is not None:
        extra.update(operator_fd=operator_fd, operator_supervisor=operator_supervisor)
    if approval_fds is not None:
        extra["approval_exec"] = (approval_fds, approval_files)
    return module._workspace_only_v2_child(
        sys.modules[__name__],
        "worker",
        fd,
        root_capture[0],
        capture_fd=root_capture[1],
        capture_supervisor=root_capture[2],
        **extra,
    )


if __name__ == "__main__":
    try:
        sys.exit(_worker_main(sys.argv[1:]))
    except (Exception, KeyboardInterrupt):
        sys.exit(1)

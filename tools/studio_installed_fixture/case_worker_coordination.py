"""Fixture-only result boundary for the installed Studio workspace-only v2 batch.

The eventual guest supervisor must independently pin the boot, exact worker
deployment, and per-case admission and installed launcher before dispatch. It
loans one anonymous socket to one exact direct worker in the selected account.
The worker adopts it before launching anything else. The runner, exercise and
installed foreground still run locally in that account with their existing
parent and UID checks. Neither the runner nor its descendants get this socket.

Only a fully checked live worker may export a closed observation digest. Its
final local artifact readback must match the initial case binding, with cleanup
and independent local runner/exercise waits already verified. There is no such
worker entry point here. The channel proves provenance and order of private
receipts, not the underlying browser/owner observations. It cannot produce a
release result, read one from disk, or admit live execution.
"""

from contextlib import contextmanager, suppress
from dataclasses import dataclass, fields
from hashlib import sha256
from math import ceil
import os
from pathlib import Path
import re
import secrets
import select
import socket
import struct
from subprocess import Popen
from threading import current_thread, main_thread
from time import monotonic


_ORDER = ("brave", "firefox", "conversion-decline", "conversion-approve")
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
_DIRECTORIES = 6  # home, login runtime, graphroot, runroot, volumes, libpod/tmp
_STORE = struct.Struct("!37s" + "QQ" * _DIRECTORIES)
_LIMIT = _BIND_SIZE + _BODY.size + _STORE.size
_WAIT = os.WEXITED | os.WNOHANG
_MAX_SECONDS = 4 * 60 * 60
_BOOT_ID = Path("/proc/sys/kernel/random/boot_id")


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
    with _BOOT_ID.open("rb") as source:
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

    def __post_init__(self):
        _require(
            type(self.name) is str
            and self.name in _ORDER
            and _uint(self.uid, 32)
            and self.uid not in (0, 2**32 - 1)
            and _uint(self.gid, 32)
            and self.gid != 2**32 - 1
            and _hex(self.admission_sha256)
            and _hex(self.launcher_sha256),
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
        if name in _BROWSERS:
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


def _observation(packet, challenge, name, boot):
    start = _RESULT + challenge[len(_CHALLENGE) :]
    size = _BODY.size + (_STORE.size if name in _BROWSERS else 0)
    _require(packet.startswith(start) and len(packet) == len(start) + size)
    body = packet[len(start) :]
    runner, exercise, cancelled, version, observation, store, present, operator = (
        _BODY.unpack_from(body)
    )
    stock = None
    if name in _BROWSERS:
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
    _require(result._bytes(name, boot) == body)
    return result


def _receive(sock, credentials):
    raw, controls, flags, _ = sock.recvmsg(
        _LIMIT, socket.CMSG_SPACE(_CRED.size), socket.MSG_CMSG_CLOEXEC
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


def _read_result(process, sock, case, deadline):
    _require(type(process) is Popen and process.returncode is None)
    pidfd = os.pidfd_open(process.pid)
    try:
        while (status := os.waitid(os.P_PIDFD, pidfd, _WAIT | os.WNOWAIT)) is None:
            _wait(pidfd, deadline)
        try:
            _remaining(deadline)
            _require(
                status.si_pid == process.pid
                and status.si_uid == case.uid
                and status.si_code == os.CLD_EXITED
                and status.si_status == 0,
                "case-worker-exit-unverified",
            )
            credentials = _CRED.pack(process.pid, case.uid, case.gid)
            _require(sock.getsockname() == sock.getpeername() == "")
            packet = _receive(sock, credentials)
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
        return packet
    finally:
        os.close(pidfd)


def _exchange(inputs, case, boot, deadline, spawn):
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
        packet = _read_result(process, parent, case, deadline)
    return _observation(packet, challenge, case.name, boot)


class _WorkerChannel:
    """Result writer for a future pinned case worker, with no executable route."""

    def __init__(
        self, fd, inputs, case, boot, *, supervisor_uid, supervisor_gid, deadline
    ):
        self._pid, self._parent = os.getpid(), os.getppid()
        self._owned()
        with _fixed_errors():
            _require(type(fd) is int and fd >= 3 and os.get_inheritable(fd))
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
            result = _Observation(
                observation_sha256,
                store_sha256,
                podman_version,
                runner_exit,
                exercise_exit,
                cancelled,
                stock,
                operator_original_receipt_sha256,
            )
            packet = (
                _RESULT
                + self._challenge[len(_CHALLENGE) :]
                + result._bytes(self._case.name, self._boot)
            )
            _require(self._sock.send(packet) == len(packet))
            self._current()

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
        _require(
            current_thread() is main_thread()
            and type(inputs) is BatchInputs
            and _boot_id(boot)
            and type(cases) is tuple
            and len(cases) == len(_ORDER)
            and all(type(case) is CaseBinding for case in cases)
            and tuple(case.name for case in cases) == _ORDER
            and cases[0].uid != cases[1].uid,
            "case-worker-plan-unverified",
        )
        accounts = {(case.uid, case.gid) for case in cases[:2]}
        _require(
            all((case.uid, case.gid) in accounts for case in cases[2:]),
            "case-worker-plan-unverified",
        )
        self._inputs, self._cases, self._boot = inputs, cases, boot
        self._pid, self._deadline = os.getpid(), deadline
        self._receipts = []
        self._brave = None
        self._stopped = False

    def _owned(self):
        _require(current_thread() is main_thread() and self._pid == os.getpid())

    def accept_next(self, spawn):
        """`spawn` loans fd only to the independently pinned exact direct worker.

        The supervisor must own all waits exclusively. Its launch path retains
        custody for cleanup if a worker outlives the deadline. This boundary
        emits no signals and never authorizes another case after a refusal.
        """
        self._owned()
        _require(not self._stopped and len(self._receipts) < len(self._cases))
        self._stopped = True  # includes interruption or uncertain launch/cleanup
        case = self._cases[len(self._receipts)]
        with _fixed_errors():
            _require_current_boot(self._boot)
            result = _exchange(self._inputs, case, self._boot, self._deadline, spawn)
            _require_current_boot(self._boot)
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
            self._receipts.append(receipt)
        self._stopped = False

    def complete_receipts(self):
        self._owned()
        _require(not self._stopped and len(self._receipts) == len(self._cases))
        return tuple(self._receipts)

    def completed_batch(self):
        """Return the common admitted pins with the verified ordered receipts."""
        receipts = self.complete_receipts()
        _require_current_boot(self._boot)
        return self._inputs, receipts

"""Private one-use Studio approval wire shared with the installed fixture."""

from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
import json
import os
import re
import select
import socket
import stat
import struct
from time import monotonic_ns


FD_ENV = "OC_BOX_PRIVATE_STUDIO_APPROVAL_FD"
SECOND = 1_000_000_000
MAX_NS = 720 * SECOND
_CREDS = struct.Struct("=3i")
_FD = struct.Struct("=i")
_SO_PEERPIDFD = 77  # Linux UAPI; no PID-number fallback.
_BOOT = re.compile(rb"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\n")
_MOUNT = re.compile(rb"^mnt_id:\t([1-9][0-9]{0,19})$", re.MULTILINE)
_REVIEW = struct.Struct("!16s32sQ")
_STAGE = struct.Struct("!16s32s32sQ")
_STARTUP_NS = 75 * SECOND
_STARTUP = struct.Struct("!c16s16sQ")


class Unverified(ValueError):
    def __init__(self):
        super().__init__("Studio conversion supervision could not be verified.")


def require(ok):
    if not ok:
        raise Unverified()


def boot_identity():
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    with ExitStack() as files:
        proc = os.open("/proc", flags | os.O_DIRECTORY)
        files.callback(os.close, proc)
        fd = os.open("sys/kernel/random/boot_id", flags, dir_fd=proc)
        file = files.enter_context(os.fdopen(fd, "rb"))
        info = os.fstat(fd)
        raw = file.read(65)
        require(
            stat.S_ISREG(info.st_mode)
            and info.st_uid == 0
            and info.st_dev == os.fstat(proc).st_dev
            and _mount_id(fd) == _mount_id(proc)
            and _BOOT.fullmatch(raw)
        )
    return bytes.fromhex(raw[:-1].decode("ascii").replace("-", ""))


def _mount_id(fd):
    with open(f"/proc/thread-self/fdinfo/{fd}", "rb") as file:
        raw = file.read(4097)
    ids = _MOUNT.findall(raw)
    require(len(raw) <= 4096 and len(ids) == 1)
    return ids[0]


def file_stamp(info):
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def review_digest(
    workspace, project, original, image, started, finished, elf, store, storage
):
    """Both sides derive this from the accepted review and original store pins."""
    value = [
        workspace,
        project,
        original,
        image,
        started,
        finished,
        list(elf),
        [(str(path), dev, ino) for path, dev, ino in store],
        storage,
    ]
    return sha256(
        b"studio-approval-review-v1\0" + json.dumps(value).encode("ascii")
    ).digest()


def stage_digest(reference, image, create, attach):
    """Bind the complete operands, including the exact production script."""
    digest = sha256(b"studio-approval-stage-v1\0")
    for command in ((reference, image), create, attach):
        digest.update(struct.pack("!I", len(command)))
        for item in command:
            raw = os.fsencode(item)
            digest.update(struct.pack("!I", len(raw)))
            digest.update(raw)
    return digest.digest()


@dataclass(frozen=True, slots=True, repr=False)
class StageRequest:
    token: str
    container: str
    digest: bytes
    cutoff: int

    def pack(self):
        return _STAGE.pack(
            bytes.fromhex(self.token),
            bytes.fromhex(self.container),
            self.digest,
            self.cutoff,
        )

    @classmethod
    def unpack(cls, raw):
        token, container, digest, cutoff = _STAGE.unpack(raw)
        return cls(token.hex(), container.hex(), digest, cutoff)


def _unnamed(endpoint, *, receive_credentials=True):
    return (
        endpoint.family == socket.AF_UNIX
        and endpoint.type == socket.SOCK_SEQPACKET
        and endpoint.getsockname() == endpoint.getpeername() == ""
        and endpoint.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED)
        == receive_credentials
    )


def _owner_endpoint(endpoint):
    return (
        endpoint.family == socket.AF_UNIX
        and endpoint.type == socket.SOCK_SEQPACKET
        and endpoint.getsockname() == ""
        and endpoint.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) == 1
    )


class Wire:
    """A fixed-frame seqpacket endpoint with per-message kernel credentials."""

    def __init__(
        self, endpoint, *, peer, pidfd, ready_sender=False, starting_owner=False
    ):
        require(
            _owner_endpoint(endpoint)
            if starting_owner
            else _unnamed(endpoint, receive_credentials=not ready_sender)
        )
        self.endpoint, self.peer, self.pidfd = endpoint, peer, pidfd
        with open(f"/proc/thread-self/fdinfo/{pidfd}", "rb") as file:
            raw = file.read(4097)
        require(
            len(raw) <= 4096
            and [row for row in raw.splitlines() if row.startswith(b"Pid:")]
            == [f"Pid:\t{peer[0]}".encode("ascii")]
        )
        self.live()

    def live(self):
        poller = select.poll()
        poller.register(self.pidfd, select.POLLIN)
        require(not poller.poll(0))

    def idle(self):
        self.live()
        poller = select.poll()
        poller.register(self.endpoint, select.POLLIN)
        require(not poller.poll(0))

    @staticmethod
    def remaining(cutoff):
        left = cutoff - monotonic_ns()
        require(0 < left <= MAX_NS)
        return left / SECOND

    def send(self, frame, cutoff):
        self.remaining(cutoff)
        self.live()
        credentials = _CREDS.pack(os.getpid(), os.getuid(), os.getgid())
        require(
            self.endpoint.sendmsg(
                [frame],
                [(socket.SOL_SOCKET, socket.SCM_CREDENTIALS, credentials)],
                socket.MSG_DONTWAIT,
            )
            == len(frame)
        )

    def receive(self, size, cutoff, *, expect=()):
        poller = select.poll()
        poller.register(self.endpoint, select.POLLIN)
        poller.register(self.pidfd, select.POLLIN)
        ready = dict(poller.poll(self.remaining(cutoff) * 1000))
        self.remaining(cutoff)
        require(
            self.pidfd not in ready
            and ready.get(self.endpoint.fileno(), 0) & select.POLLIN
        )
        with ExitStack() as files:
            raw, ancillary, flags, _ = self.endpoint.recvmsg(
                size + 1,
                socket.CMSG_SPACE(_CREDS.size),
                socket.MSG_DONTWAIT | socket.MSG_CMSG_CLOEXEC,
            )
            for level, kind, value in ancillary:
                if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
                    for (fd,) in _FD.iter_unpack(value):
                        files.callback(os.close, fd)
            require(
                len(raw) == size
                and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
                and ancillary
                == (
                    [
                        (
                            socket.SOL_SOCKET,
                            socket.SCM_CREDENTIALS,
                            _CREDS.pack(*self.peer),
                        )
                    ]
                    if size
                    else []  # Clean EOF carries no credentials.
                )
            )
            if expect:
                require(raw == expect)
        return raw

    def server_start(self, boot, cutoff):
        require(_unnamed(self.endpoint, receive_credentials=False))
        cutoff = min(cutoff, monotonic_ns() + _STARTUP_NS)
        challenge = os.urandom(16)
        self.idle()
        self.send(_STARTUP.pack(b"V", boot, challenge, cutoff), cutoff)
        require(_unnamed(self.endpoint, receive_credentials=False))
        self.endpoint.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        self.send(b"s" + challenge, cutoff)
        self.receive(17, cutoff, expect=b"v" + challenge)
        return cutoff

    def client_start(self, boot, deadline):
        startup = self.receive(
            _STARTUP.size, min(deadline, monotonic_ns() + _STARTUP_NS)
        )
        kind, observed_boot, challenge, cutoff = _STARTUP.unpack(startup)
        # The server was verified unnamed before sending V. Its authenticated
        # second send may already have autobound that *peer* by the time we
        # read V; our own endpoint has not sent and must still be unnamed.
        require(
            kind == b"V" and observed_boot == boot and self.endpoint.getsockname() == ""
        )
        cutoff = min(deadline, cutoff)
        require(self.receive(17, cutoff) == b"s" + challenge)
        self.send(b"v" + challenge, cutoff)
        return cutoff


def root_peer(endpoint, *, ready_sender=False, starting_owner=False):
    require(
        _owner_endpoint(endpoint)
        if starting_owner
        else _unnamed(endpoint, receive_credentials=not ready_sender)
    )
    credentials = _CREDS.unpack(
        endpoint.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _CREDS.size)
    )
    require(credentials[0] > 1 and credentials[1:] == (0, 0))
    return credentials


class Approval:
    """The launcher side; the connected root supervisor is the sole authority."""

    def __init__(self, files, descriptor, review, deadline):
        require(
            type(descriptor) is str
            and re.fullmatch(r"[1-9][0-9]{0,8}", descriptor)
            and int(descriptor) > 2
        )
        fd = int(descriptor)
        os.set_inheritable(fd, False)
        endpoint = files.enter_context(socket.socket(fileno=fd))
        credentials = root_peer(endpoint, starting_owner=True)
        (pidfd,) = _FD.unpack(
            endpoint.getsockopt(socket.SOL_SOCKET, _SO_PEERPIDFD, _FD.size)
        )
        files.callback(os.close, pidfd)
        os.set_inheritable(pidfd, False)
        self.wire = Wire(endpoint, peer=credentials, pidfd=pidfd, starting_owner=True)
        self.boot = boot_identity()
        ready_cutoff = self.wire.client_start(self.boot, deadline)
        self.wire.send(b"B" + _REVIEW.pack(self.boot, review, deadline), ready_cutoff)
        response = self.wire.receive(1 + _REVIEW.size, deadline)
        boot, digest, cutoff = _REVIEW.unpack(response[1:])
        require(response[:1] == b"S" and (boot, digest) == (self.boot, review))
        require(cutoff <= deadline)
        self.wire.remaining(cutoff)
        self.wire.idle()
        self.cutoff = cutoff
        self.stage = None
        self._admitted = self._started = False
        self.revoked = self.completed = False

    def admit_stage(self, token, container, digest, budget):
        require(self.stage is None and boot_identity() == self.boot)
        cutoff = min(self.cutoff, monotonic_ns() + budget * SECOND)
        self.stage = StageRequest(token, container, digest, cutoff)
        frame = self.stage.pack()
        self.wire.idle()
        self.wire.send(b"A" + frame, cutoff)
        require(self.wire.receive(1 + len(frame), cutoff) == b"T" + frame)
        self.wire.idle()
        self._admitted = True

    def before_attach(self):
        require(self._admitted and not self._started and boot_identity() == self.boot)
        self.wire.idle()
        remaining = self.wire.remaining(self.stage.cutoff)
        self._started = True
        return remaining

    def revoke(self, removed):
        require(
            not self.revoked
            and self._started
            and removed == self.stage.container
            and boot_identity() == self.boot
        )
        frame, cutoff = self.stage.pack(), self.stage.cutoff
        self.wire.idle()
        self.wire.send(b"R" + frame, cutoff)
        for proof in (b"K", b"G"):
            require(self.wire.receive(1 + len(frame), cutoff) == proof + frame)
        require(boot_identity() == self.boot)
        self.wire.remaining(cutoff)
        self.wire.idle()
        self.wire.send(b"Q" + frame, cutoff)
        require(self.wire.receive(1 + len(frame), cutoff) == b"q" + frame)
        self.wire.idle()
        self.revoked = True

    def complete(self, probe, *, removed):
        require(
            self.revoked
            and not self.completed
            and removed == probe
            and boot_identity() == self.boot
        )
        frame = self.stage.pack() + bytes.fromhex(probe)
        self.wire.idle()
        self.wire.send(b"P" + frame, self.cutoff)
        require(self.wire.receive(1 + len(frame), self.cutoff) == b"F" + frame)
        self.wire.receive(0, self.cutoff)
        self.wire.remaining(self.cutoff)
        require(boot_identity() == self.boot)
        self.completed = True
        self.cancel()

    def cancel(self):
        self.wire.endpoint.close()

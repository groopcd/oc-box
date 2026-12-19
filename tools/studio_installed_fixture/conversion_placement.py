"""Stdlib-only admission for the ordered approval's private descriptor loan."""

from contextlib import ExitStack
import fcntl
import os
from pathlib import Path
import re
import select
import socket
import stat
import struct
import sys
from threading import current_thread, main_thread
from time import monotonic_ns


CASE = "conversion-approve"
SLOT = "--internal-studio-conversion-approval-fds"
VETH = "ocbstage0"
ARRIVAL = b"I"
ROLES = ("worker", "runner", "exercise")
_FRAME = struct.Struct("!4s32s16sQIIII32sI" + "QQ" * 5)
_CRED = struct.Struct("=3i")
_FD = struct.Struct("=i")
# Linux fcntl UAPI; keep the pinned helper independent of package imports.
_F_ADD_SEALS = 1033
_F_GET_SEALS = 1034
_SEALS = 0x0001 | 0x0002 | 0x0004 | 0x0008  # SEAL, SHRINK, GROW, WRITE
_CGROUP = Path("/sys/fs/cgroup")


class PlacementRefused(ValueError):
    def __init__(self):
        super().__init__("conversion-approval-placement-unverified")


def require(ok):
    if not ok:
        raise PlacementRefused()


def _stamp(info):
    return info.st_dev, info.st_ino


def _mount_id(fd):
    with open(f"/proc/self/fdinfo/{fd}", "rb") as source:
        raw = source.read(4097)
    matches = re.findall(rb"^mnt_id:\t([1-9][0-9]{0,19})$", raw, re.M)
    require(len(raw) <= 4096 and len(matches) == 1)
    return matches[0]


def boot():
    with ExitStack() as files:
        proc = os.open("/proc", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
        files.callback(os.close, proc)
        fd = os.open(
            "sys/kernel/random/boot_id",
            os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=proc,
        )
        source = files.enter_context(os.fdopen(fd, "rb"))
        info = os.fstat(fd)
        raw = source.read(65)
        require(
            stat.S_ISREG(info.st_mode)
            and info.st_uid == 0
            and info.st_dev == os.fstat(proc).st_dev
            and _mount_id(fd) == _mount_id(proc)
            and re.fullmatch(rb"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\n", raw)
        )
    return bytes.fromhex(raw[:-1].decode("ascii").replace("-", ""))


def process_status(pid):
    with open(f"/proc/{pid}/status", "rb") as source:
        raw = source.read(16385)
    require(len(raw) <= 16384)
    fields = {}
    for line in raw.splitlines():
        name, _, data = line.partition(b":")
        if name in (b"PPid", b"Uid", b"Gid"):
            require(name not in fields)
            fields[name] = tuple(map(int, data.split()))
    require(fields.keys() == {b"PPid", b"Uid", b"Gid"})
    return fields


def pid_live(fd, pid):
    reader = select.poll()
    reader.register(fd, select.POLLIN)
    with open(f"/proc/self/fdinfo/{fd}", "rb") as source:
        raw = source.read(4097)
    require(
        len(raw) <= 4096
        and [row for row in raw.splitlines() if row.startswith(b"Pid:")]
        == [f"Pid:\t{pid}".encode("ascii")]
        and not reader.poll(0)
    )


def scope_path(token):
    return _CGROUP / ("ocbox-studio-approve-" + token.decode("ascii"))


def current_scope(pid, scope, net, *, proc=Path("/proc")):
    with (proc / str(pid) / "cgroup").open("rb") as source:
        data = source.read(4097)
    require(
        data == b"0::/" + os.fsencode(scope.name) + b"\n"
        and _stamp((proc / str(pid) / "ns/net").stat()) == net
    )


def seal(
    *,
    digest,
    boot_id,
    cutoff,
    carrier,
    approver,
    uid,
    gid,
    token,
    ifindex,
    namespace,
    cgroup,
    descriptors,
):
    """Root writes a fixed local receipt before letting the ordered worker run."""
    require(os.getuid() == os.geteuid() == 0)
    identities = (namespace, cgroup, *descriptors)
    frame = _FRAME.pack(
        b"CAP2",
        digest,
        boot_id,
        cutoff,
        carrier,
        approver,
        uid,
        gid,
        token,
        ifindex,
        *(integer for pair in identities for integer in pair),
    )
    fd = os.memfd_create(
        "studio-conversion-scope", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
    )
    try:
        require(os.write(fd, frame) == len(frame))
        fcntl.fcntl(fd, _F_ADD_SEALS, _SEALS)
        return fd
    except BaseException:
        os.close(fd)
        raise


def words_for(fds):
    return (SLOT, *(str(fd) for fd in fds))


def split_words(words):
    """Separate only the final private slot; this grants no admission."""
    if SLOT not in words:
        return words, None
    require(
        words[0] == CASE
        and words[-5] == SLOT
        and words.count(SLOT) == 1
        and all(re.fullmatch(r"[1-9][0-9]{0,9}", item) for item in words[-4:])
    )
    fds = tuple(map(int, words[-4:]))
    require(len(set(fds)) == 4 and min(fds) >= 3 and max(fds) < 2**31)
    return words[:-5], fds


def open_role(words, *, role, upstream_fd):
    """Return the shared case words and require a loan exactly on approval."""
    clean, fds = split_words(words)
    require(clean and (clean[0] == CASE) is (fds is not None))
    return clean, None if fds is None else Loan.adopt(
        clean, fds, role=role, upstream_fd=upstream_fd
    )


def _close(fd):
    try:
        os.close(fd)
    except OSError:
        pass


class Loan:
    """One verified descent through the existing three ordered processes."""

    @classmethod
    def adopt(cls, words, fds, *, role, upstream_fd, already_cloexec=False):
        require(
            fds is not None
            and role in ROLES
            and len(words) >= 11
            and words[0] == CASE
            and upstream_fd not in fds
            and all(os.get_inheritable(fd) is not already_cloexec for fd in fds)
        )
        with ExitStack() as files:
            for fd in fds:
                files.callback(_close, fd)
                os.set_inheritable(fd, False)
            require(len({_stamp(os.fstat(fd)) for fd in (*fds, upstream_fd)}) == 5)
            loan = cls(files, fds, role, words)
            loan.check()
            loan._files = files.pop_all()
            return loan

    def __init__(self, files, fds, role, words):
        self._fds, self.role = fds, role
        self._pid, self._parent = os.getpid(), os.getppid()
        self._spent = False
        control, owner, sdk, scope_fd = fds
        info = os.fstat(scope_fd)
        require(
            stat.S_ISREG(info.st_mode)
            and info.st_uid == 0
            and fcntl.fcntl(scope_fd, _F_GET_SEALS) == _SEALS
            and info.st_size == _FRAME.size
        )
        fields = _FRAME.unpack(os.pread(scope_fd, _FRAME.size, 0))
        (
            magic,
            self.digest,
            self.boot,
            self.cutoff,
            self.carrier,
            self.approver,
            self.uid,
            self.gid,
            token,
            self.ifindex,
            *identities,
        ) = fields
        require(
            magic == b"CAP2"
            and self.carrier > 1
            and self.approver > 1
            and self.carrier != self.approver
            and self.ifindex > 1
            and re.fullmatch(rb"[a-f0-9]{32}", token)
            and tuple(words[1:3]) == (str(self.uid), str(self.gid))
            and bytes.fromhex(words[4].replace("-", "")) == self.boot
        )
        pins = tuple(zip(identities[::2], identities[1::2], strict=True))
        self.net, self.cgroup, *self._stamps = pins
        require([_stamp(os.fstat(fd)) for fd in fds[:3]] == self._stamps)
        self.scope = scope_path(token)
        for fd, passcred in ((control, 0), (owner, 1)):
            wire = socket.socket(fileno=fd)
            try:
                require(
                    wire.family == socket.AF_UNIX
                    and wire.type == socket.SOCK_SEQPACKET
                    and wire.getsockname() == wire.getpeername() == ""
                    and wire.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED)
                    == passcred
                    and wire.getsockopt(
                        socket.SOL_SOCKET, socket.SO_PEERCRED, _CRED.size
                    )
                    == _CRED.pack(self.approver, 0, 0)
                )
                (pidfd,) = _FD.unpack(wire.getsockopt(socket.SOL_SOCKET, 77, _FD.size))
                files.callback(_close, pidfd)
                os.set_inheritable(pidfd, False)
                pid_live(pidfd, self.approver)
            finally:
                wire.detach()
            if fd == control:
                self._approver_fd = pidfd
        require(stat.S_ISREG(os.fstat(sdk).st_mode) and os.fstat(sdk).st_uid == 0)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        self._files.close()

    def check(self):
        require(
            not self._spent
            and self._pid == os.getpid()
            and self._parent == os.getppid()
            and self._pid == os.getsid(0)
            and current_thread() is main_thread()
            and monotonic_ns() < self.cutoff
            and os.getuid() == os.geteuid() == self.uid > 0
            and os.getgid() == os.getegid() == self.gid > 0
            and not os.getgroups()
            and sys.platform == "linux"
            and os.uname().machine == "x86_64"
            and os.environ.get("OC_BOX_CONTAINER") != "1"
            and "container" not in os.environ
            and not any(
                os.path.lexists(p) for p in ("/.dockerenv", "/run/.containerenv")
            )
            and self.boot == boot()
            and _stamp(self.scope.lstat()) == self.cgroup
            and dict(socket.if_nameindex()) == {1: "lo", self.ifindex: VETH}
            and [_stamp(os.fstat(fd)) for fd in self._fds[:3]] == self._stamps
        )
        pid_live(self._approver_fd, self.approver)
        parent = process_status(self.approver)
        require(
            parent[b"PPid"] == (self.carrier,)
            and parent[b"Uid"] == parent[b"Gid"] == (0,) * 4
        )
        pid = self._pid
        with ExitStack() as files:
            for _ in range(ROLES.index(self.role) + 1):
                fd = os.pidfd_open(pid)
                files.callback(os.close, fd)
                pid_live(fd, pid)
                current_scope(pid, self.scope, self.net)
                fields = process_status(pid)
                require(
                    fields[b"Uid"] == (self.uid,) * 4
                    and fields[b"Gid"] == (self.gid,) * 4
                )
                pid_live(fd, pid)
                (pid,) = fields[b"PPid"]
        require(pid == self.carrier and self._parent == os.getppid())
        return True

    def forward(self, argv):
        require(self.role in ("worker", "runner") and SLOT not in argv)
        self.check()
        self._spent = True
        return (*argv, *words_for(self._fds)), self._fds

    def take_exercise(self):
        require(self.role == "exercise")
        self.check()
        self._spent = True
        # Release every ordered-wrapper copy before the collector expects EOF.
        with ExitStack() as files:
            fds = []
            for original in self._fds[:3]:
                fd = os.dup(original)
                files.callback(os.close, fd)
                fds.append(fd)
            self.close()
            files.pop_all()
        return tuple(fds), self.digest, self.cutoff

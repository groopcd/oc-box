"""Exact Unix peer readback for the stock seated Original crop connection."""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import os
from pathlib import Path
import re
import secrets
import select
import signal
import socket
import stat
import struct
from time import monotonic, sleep

from . import original_area_capture as area, stock_browser, stock_window


_PEER = "stock-original-pipewire-peer-unverified"
_PIPEWIRE = Path("/usr/bin/pipewire")
_SHA256 = "d87f82b8ae8a9f29e0dc7c170111ee74104ec43cd81a62d20d40019647272e39"
_BOOT = re.compile(rb"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\n")
_NL_HEADER = struct.Struct("=IHHII")
_DIAG_REQUEST = struct.Struct("=BBHIIIII")
_DIAG_MESSAGE = struct.Struct("=BBBBIII")
_ATTRIBUTE = struct.Struct("=HH")
_UINT = struct.Struct("=I")
_COOKIE = struct.Struct("=II")
_SO_COOKIE = getattr(socket, "SO_COOKIE", 57)  # Debian amd64 Linux UAPI.
_NETLINK_SOCK_DIAG = 4
_SOCK_DIAG_BY_FAMILY = 20
_TCP_ESTABLISHED = 1  # Also used by AF_UNIX stream sockets.
_UINT_MAX = 2**32 - 1
_MAX_FDS = 512
_ACCEPT_SECONDS = 0.6


@dataclass(frozen=True, repr=False, slots=True)
class PipeWireAdmission:
    """Supervisor's original, held pidfd and the ordered worker's admitted boot.

    The main PID must come from the independently reviewed user service, not
    from socket listener credentials or from searching for a named process.
    The desktop supervisor retains responsibility for the stock graph policy.
    """

    pid: int
    pidfd: int
    boot: bytes


def _require(ok):
    area._require(ok, _PEER)


def _remaining(deadline):
    left = deadline - monotonic()
    _require(left > 0)
    return left


def _read(path, limit, *, dir_fd=None):
    fd = os.open(
        path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=dir_fd
    )
    try:
        data = os.read(fd, limit + 1)
        _require(0 < len(data) <= limit)
        return data
    finally:
        os.close(fd)


def _decode_diag(packet, flags, sender, port, sequence, inode, cookie, uid):
    _require(sender == (0, 0) and flags == 0)
    _require(len(packet) >= _NL_HEADER.size + _DIAG_MESSAGE.size)
    header = _NL_HEADER.unpack_from(packet)
    _require(header == (len(packet), _SOCK_DIAG_BY_FAMILY, 0, sequence, port))
    family, kind, state, pad, observed_inode, low, high = _DIAG_MESSAGE.unpack_from(
        packet, _NL_HEADER.size
    )
    _require(
        (family, kind, state, pad, observed_inode)
        == (socket.AF_UNIX, socket.SOCK_STREAM, _TCP_ESTABLISHED, 0, inode)
        and (cookie is None or cookie == (low, high))
        and (low, high) not in ((0, 0), (_UINT_MAX, _UINT_MAX))
    )
    attrs = {}
    pos = _NL_HEADER.size + _DIAG_MESSAGE.size
    while pos < len(packet):
        _require(len(packet) - pos >= _ATTRIBUTE.size)
        size, key = _ATTRIBUTE.unpack_from(packet, pos)
        payload = {2: 4, 6: 1, 7: 4}.get(key)  # PEER, SHUTDOWN, UID.
        _require(payload is not None and size == 4 + payload and key not in attrs)
        end = pos + (size + 3) // 4 * 4
        _require(end <= len(packet))
        attrs[key] = packet[pos + 4 : pos + size]
        pos = end
    _require(attrs.keys() == {2, 6, 7} and attrs[6] == b"\0")
    _require(_UINT.unpack(attrs[7])[0] == uid)
    peer = _UINT.unpack(attrs[2])[0]
    _require(peer != inode)
    return peer, (low, high)


def _diag(inode, cookie, uid, deadline):
    _require(0 < inode <= _UINT_MAX)
    # One exact, non-dump request. No names, VFS paths, listening queues,
    # process list or fallback to /proc/net/unix.
    expected = cookie if cookie is not None else (_UINT_MAX, _UINT_MAX)
    request = _DIAG_REQUEST.pack(
        socket.AF_UNIX, 0, 0, 1 << _TCP_ESTABLISHED, inode, 0x44, *expected
    )
    with socket.socket(
        socket.AF_NETLINK, socket.SOCK_RAW, _NETLINK_SOCK_DIAG
    ) as netlink:
        netlink.bind((0, 0))
        port, groups = netlink.getsockname()
        _require(port > 0 and groups == 0)
        sequence = secrets.randbits(32)
        query = (
            _NL_HEADER.pack(
                _NL_HEADER.size + len(request), _SOCK_DIAG_BY_FAMILY, 1, sequence, port
            )
            + request
        )
        netlink.settimeout(_remaining(deadline))
        _require(netlink.sendto(query, (0, 0)) == len(query))
        netlink.settimeout(_remaining(deadline))
        packet, _, flags, sender = netlink.recvmsg(128)
    _remaining(deadline)
    return _decode_diag(packet, flags, sender, port, sequence, inode, cookie, uid)


def _local_identity(connection, uid, gid):
    info = os.fstat(connection.fileno())
    cookie = _COOKIE.unpack(connection.getsockopt(socket.SOL_SOCKET, _SO_COOKIE, 8))
    _require(
        stat.S_ISSOCK(info.st_mode)
        and info.st_uid == uid
        and info.st_gid == gid
        and 0 < info.st_ino <= _UINT_MAX
        and cookie not in ((0, 0), (_UINT_MAX, _UINT_MAX))
    )
    return info.st_dev, info.st_ino, cookie


class _AcceptedSocket:
    """Hold an inode-only O_PATH reference; never duplicate the server stream."""

    def __init__(self, server, connection, local, remote, cookie, number, fd):
        self.server, self.connection = server, connection
        self.local, self.remote, self.cookie = local, remote, cookie
        self.number, self.fd = number, fd

    def _descriptor(self):
        server = self.server
        link = f"socket:[{self.remote}]"
        info = os.fstat(self.fd)
        _require(
            os.readlink(self.number, dir_fd=server.fds) == link
            and server._accepted_inode(info, self.local[0], self.remote)
            and stock_window._identity(os.stat(self.number, dir_fd=server.fds))
            == stock_window._identity(info)
        )

    def recheck(self, deadline):
        try:
            self._recheck(deadline)
        except (OSError, ValueError, struct.error):
            raise area.AreaUnverified(_PEER) from None

    def _recheck(self, deadline):
        server = self.server
        server.current(deadline)
        self._descriptor()
        dev, inode, cookie = _local_identity(self.connection, server.uid, server.gid)
        _require((dev, inode, cookie) == self.local)
        _require(_diag(inode, cookie, server.uid, deadline) == (self.remote, cookie))
        _require(
            _diag(self.remote, self.cookie, server.uid, deadline)
            == (inode, self.cookie)
        )
        self._descriptor()
        server._alive()
        _remaining(deadline)


class _ServingProcess:
    """Pin the sole reviewed stock user service through all six crops."""

    def __init__(self, admission, files, deadline):
        _require(
            type(admission) is PipeWireAdmission
            and type(admission.pid) is int
            and 1 < admission.pid < 2**31
            and type(admission.pidfd) is int
            and admission.pidfd >= 3
            and type(admission.boot) is bytes
            and _BOOT.fullmatch(admission.boot) is not None
            and os.getuid() == os.geteuid()
            and os.getgid() == os.getegid()
        )
        self.admission = admission
        self.uid, self.gid = os.getuid(), os.getgid()
        self.pidfd = os.dup(admission.pidfd)
        files.callback(os.close, self.pidfd)
        signal.pidfd_send_signal(self.pidfd, 0)
        expected = f"\nPid:\t{admission.pid}\n".encode("ascii")
        _require(_read(f"/proc/self/fdinfo/{self.pidfd}", 256).count(expected) == 1)
        self.watch = select.poll()
        self.watch.register(self.pidfd, select.POLLIN)
        self._alive()
        proc = os.open(
            f"/proc/{admission.pid}",
            os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
        )
        files.callback(os.close, proc)
        self.proc = proc
        self.fds = os.open(
            "fd",
            os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
            dir_fd=proc,
        )
        files.callback(os.close, self.fds)
        self.binary = stock_browser._pin(
            files, _PIPEWIRE, _SHA256, 4 * 1024**2, deadline
        )
        self.current(deadline)

    def _alive(self):
        _require(not self.watch.poll(0))

    def current(self, deadline):
        try:
            self._current(deadline)
        except (OSError, ValueError):
            raise area.AreaUnverified(_PEER) from None

    def _current(self, deadline):
        _remaining(deadline)
        self._alive()
        _require(_read("/proc/sys/kernel/random/boot_id", 64) == self.admission.boot)
        # Socket cookies and credentials must be resolved in the same
        # network, PID and user namespaces.
        for namespace in ("pid", "user", "net"):
            original = os.stat("ns/" + namespace, dir_fd=self.proc)
            own = os.stat("/proc/self/ns/" + namespace)
            _require(stock_window._identity(original) == stock_window._identity(own))
        cgroup = (
            f"0::/user.slice/user-{self.uid}.slice/user@{self.uid}.service/"
            "session.slice/pipewire.service\n"
        ).encode("ascii")
        path, fd, stamp = self.binary
        _require(
            os.fstat(self.proc).st_uid == self.uid
            and _read("cgroup", 256, dir_fd=self.proc) == cgroup
            and _read("cmdline", 128, dir_fd=self.proc) == b"/usr/bin/pipewire\0"
            and os.readlink("exe", dir_fd=self.proc) == str(path)
            and stock_window._file_stamp(os.stat("exe", dir_fd=self.proc))
            == stock_window._file_stamp(os.fstat(fd))
            == stock_window._file_stamp(path.lstat())
            == stamp
        )
        status = _read("status", 4096, dir_fd=self.proc)
        fields = status.splitlines()
        for label, value in ((b"Uid", self.uid), (b"Gid", self.gid)):
            expected = label + b":" + (b"\t" + str(value).encode("ascii")) * 4
            _require(fields.count(expected) == 1)
        self._alive()
        _remaining(deadline)

    def _accepted_inode(self, info, device, inode):
        return stat.S_ISSOCK(info.st_mode) and (
            info.st_dev,
            info.st_ino,
            info.st_uid,
            info.st_gid,
        ) == (device, inode, self.uid, self.gid)

    def _find(self, inode, deadline):
        match = None
        link = f"socket:[{inode}]"
        with os.scandir(self.fds) as entries:
            for count, entry in enumerate(entries, 1):
                _remaining(deadline)
                _require(
                    count <= _MAX_FDS
                    and entry.name.isascii()
                    and entry.name.isdecimal()
                )
                try:
                    target = os.readlink(entry.name, dir_fd=self.fds)
                except FileNotFoundError:
                    continue  # An unrelated descriptor may close during the bounded walk.
                if target == link:
                    _require(match is None)
                    match = entry.name
        _require(match is not None)
        return match

    @contextmanager
    def accepted(self, connection, deadline):
        with ExitStack() as files:
            try:
                until = min(deadline, monotonic() + _ACCEPT_SECONDS)
                self.current(until)
                local = _local_identity(connection, self.uid, self.gid)
                device, inode, cookie = local
                while True:
                    remote, _ = _diag(inode, cookie, self.uid, until)
                    if remote:
                        break
                    # Linux reports peer inode zero before accept() attaches a socket.
                    sleep(min(0.01, _remaining(until)))
                number = self._find(remote, until)
                fd = os.open(number, os.O_PATH | os.O_CLOEXEC, dir_fd=self.fds)
                files.callback(os.close, fd)
                _require(self._accepted_inode(os.fstat(fd), device, remote))
                found, remote_cookie = _diag(remote, None, self.uid, until)
                _require(found == inode and remote_cookie != cookie)
                check = _AcceptedSocket(
                    self, connection, local, remote, remote_cookie, number, fd
                )
                check.recheck(until)
            except (OSError, ValueError, struct.error):
                raise area.AreaUnverified(_PEER) from None
            yield check

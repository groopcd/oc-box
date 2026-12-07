"""Unserved authority preflight for an original, admitted rootless engine."""

from contextlib import contextmanager, ExitStack
import ctypes
from dataclasses import dataclass
import fcntl
import os
from pathlib import PurePosixPath
import re
from threading import current_thread
from time import monotonic

if __package__:
    from . import web_studio_guest_passive_stop as passive
    from . import web_studio_guest_prepared_profile as prepared
else:
    import web_studio_guest_passive_stop as passive
    import web_studio_guest_prepared_profile as prepared


_OWNER, _PARENT, _TYPE = 0xB701, 0xB702, 0xB703  # Linux nsfs ioctls.
_USER, _MNT, _PID, _NET, _CGROUP = (1 << bit for bit in (28, 17, 29, 30, 25))
_NAMESPACES = {"user": _USER, "mnt": _MNT, "pid": _PID, "net": _NET, "cgroup": _CGROUP}
_CHROOT, _PTRACE, _ADMIN = (1 << bit for bit in (18, 19, 21))
_ROOT = os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC
_DIR = _ROOT | os.O_NOFOLLOW
_MAX_USER_DEPTH = 32  # Linux user namespace nesting limit.
_CGROUP2_MAGIC = 0x63677270


class TerminalAuthorityError(ValueError):
    def __init__(self):
        super().__init__(
            "The original Studio Terminal namespace authority could not be verified."
        )


@dataclass(frozen=True, slots=True)
class UserNamespaceFit:
    """Issuer-side topology only; no authority to enter or move a process."""

    guest_shares_engine: bool
    original_mount_owned_by_engine: bool


def _require(ok):
    if not ok:
        raise TerminalAuthorityError()


def _budget(deadline):
    now = monotonic()
    _require(type(deadline) in (int, float) and now < deadline <= now + 30)


def _open(resources, name, flags, directory=None):
    fd = os.open(name, flags, dir_fd=directory)
    resources.callback(os.close, fd)
    return fd


def _same(left, right):
    return os.path.samestat(os.fstat(left), os.fstat(right))


def _kind(fd, expected):
    _require(not os.get_inheritable(fd) and fcntl.ioctl(fd, _TYPE) == expected)


def _namespace_fd(resources, fd, operation, expected=_USER):
    result = fcntl.ioctl(fd, operation)
    resources.callback(os.close, result)
    _kind(result, expected)
    return result


def _requires_descendant(engine_user, user, deadline):
    with ExitStack() as ancestors:
        for _ in range(_MAX_USER_DEPTH + 1):
            _budget(deadline)
            if _same(engine_user, user):
                return
            # At a boundary Linux refuses NS_GET_PARENT. Missing visibility
            # cannot stand in for descent; particularly, siblings refuse.
            user = _namespace_fd(ancestors, user, _PARENT)
    raise TerminalAuthorityError()


def _topology(engine_user, original, deadline):
    _kind(engine_user, _USER)
    for name, flag in _NAMESPACES.items():
        _kind(original[name], flag)
    with ExitStack() as resources:
        _requires_descendant(engine_user, original["user"], deadline)
        mnt, pid, net, cgroup = (
            _namespace_fd(resources, original[name], _OWNER)
            for name in ("mnt", "pid", "net", "cgroup")
        )
        # A candidate need not join the old network namespace. Its ownership
        # still has to agree with the positively identified engine/container.
        for fd in (mnt, pid, net, cgroup):
            _requires_descendant(engine_user, fd, deadline)
        return UserNamespaceFit(
            guest_shares_engine=_same(engine_user, original["user"]),
            original_mount_owned_by_engine=_same(engine_user, mnt),
        )


def _caps(status, field):
    values = re.findall(rb"^" + field + rb":[ \t]+([a-f0-9]{1,16})$", status, re.M)
    _require(len(values) == 1)
    return int(values[0], 16)


def _engine_status():
    with open("/proc/thread-self/status", "rb") as stream:
        status = stream.read(8193)
    _require(0 < len(status) <= 8192)
    need = _ADMIN | _CHROOT
    _require(
        all(
            _caps(status, field) & need == need
            for field in (b"CapEff", b"CapPrm", b"CapBnd")
        )
    )


def _cgroupfs(fd):
    # Linux x86-64 struct statfs starts with long f_type. Provide an
    # oversized aligned buffer for the kernel/libc write.
    _require(os.uname().machine == "x86_64")
    buffer = (ctypes.c_long * 32)()
    fstatfs = ctypes.CDLL(None, use_errno=True).fstatfs
    _require(fstatfs(fd, ctypes.byref(buffer)) == 0 and buffer[0] == _CGROUP2_MAGIC)


def _group(directory):
    raw = passive._read_proc(directory, "cgroup")
    match = re.fullmatch(rb"0::(/[A-Za-z0-9/_.:@\\-]{0,3072})\n", raw)
    _require(match is not None)
    path = PurePosixPath(os.fsdecode(match[1]))
    # "/" may be a private cgroup-namespace view of an unrelated group.
    _require(
        path.anchor == "/" and path != PurePosixPath("/") and ".." not in path.parts
    )
    _require(os.fsencode(str(path)) == match[1])
    return path


def _group_directory(resources, cgroup_root, path):
    fd = cgroup_root
    mount = prepared._mount(fd)
    _require(len(path.parts) <= 64)
    for part in path.parts[1:]:
        fd = _open(resources, part, _DIR, fd)
        _require(prepared._mount(fd) == mount)
    return fd


def _same_mount(left, right):
    return _same(left, right) and prepared._mount(left) == prepared._mount(right)


class _EnginePlacement:
    """Short-lived evidence for the same engine thread, quiet and read-only."""

    def __init__(self, resources, init, cgroup_root, deadline):
        _require(
            type(init) is passive._Init
            and type(init._approved_init) is passive.CatatonitInit
            and type(cgroup_root) is int
            and cgroup_root >= 3
            and not os.get_inheritable(cgroup_root)
        )
        _budget(deadline)
        _engine_status()
        init.current()
        self._init = init
        self._owner = os.getpid(), current_thread()
        self._user = _open(
            resources, "/proc/thread-self/ns/user", os.O_RDONLY | os.O_CLOEXEC
        )
        self._live = True
        self._namespaces = {
            name: _open(
                resources, "ns/" + name, os.O_RDONLY | os.O_CLOEXEC, init._directory
            )
            for name in _NAMESPACES
        }
        self._fit = _topology(self._user, self._namespaces, deadline)
        # A drop in the process bounding set cannot be repaired by setuid.
        # The default siblings of a readable exec still need a separate
        # procfs denial even when CAP_SYS_PTRACE is absent.
        status = passive._read_proc(init._directory, "status")
        self._guest_caps = _caps(status, b"CapBnd")
        if self._fit.guest_shares_engine:
            _require(not self._guest_caps & (_ADMIN | _PTRACE))
        self._root = _open(resources, "root", _ROOT, init._directory)
        self._group_path = _group(init._directory)
        self._cgroup_root = os.dup(cgroup_root)
        resources.callback(os.close, self._cgroup_root)
        _cgroupfs(self._cgroup_root)
        self._cgroup = _group_directory(resources, self._cgroup_root, self._group_path)
        self.check(deadline=deadline)

    def check(self, *, deadline):
        try:
            _budget(deadline)
            _require(self._live and self._owner == (os.getpid(), current_thread()))
            _engine_status()
            init = self._init
            init.current()
            with ExitStack() as resources:
                _require(
                    os.path.samestat(
                        os.fstat(self._user), os.stat("/proc/thread-self/ns/user")
                    )
                )
                for name, fd in self._namespaces.items():
                    _require(
                        os.path.samestat(
                            os.fstat(fd), os.stat("ns/" + name, dir_fd=init._directory)
                        )
                    )
                root = _open(resources, "root", _ROOT, init._directory)
                _require(_same_mount(root, self._root))
                _require(_group(init._directory) == self._group_path)
                cgroup = _group_directory(
                    resources, self._cgroup_root, self._group_path
                )
                _require(_same_mount(cgroup, self._cgroup))
                _require(
                    _caps(passive._read_proc(init._directory, "status"), b"CapBnd")
                    == self._guest_caps
                )
            init.current()
            _budget(deadline)
        except (OSError, ValueError, OverflowError):
            self._live = False
            raise TerminalAuthorityError() from None
        return self._fit


@contextmanager
def pin_engine_placement(init, cgroup_root, *, deadline):
    """Preflight inside the already admitted rootless engine helper.

    The original init must have been independently adopted from the exact
    container/generation. The issuer must hold the delegated cgroup v2 root
    that its procfs cgroup paths are relative to.

    This freezes no tasks and performs no setns or cgroup write. It does not
    qualify cgroup delegation, namespace entry, private mount placement,
    post-exec procfs privacy, or native Terminal admission.
    """
    with ExitStack() as resources:
        try:
            evidence = _EnginePlacement(resources, init, cgroup_root, deadline)
        except (OSError, ValueError, OverflowError):
            raise TerminalAuthorityError() from None
        try:
            yield evidence
        finally:
            evidence._live = False

"""Unserved authority preflight for an original, admitted rootless engine."""

from contextlib import contextmanager, ExitStack
import ctypes
from dataclasses import dataclass
import errno
import fcntl
from hashlib import sha256
import os
from pathlib import PurePosixPath
import re
import select
import signal
import stat
from threading import current_thread
from time import monotonic

if __package__:
    from . import file_preview_io as linux
    from . import web_studio_guest_passive_stop as passive
    from . import web_studio_guest_prepared_profile as prepared
else:
    import file_preview_io as linux
    import web_studio_guest_passive_stop as passive
    import web_studio_guest_prepared_profile as prepared


_OWNER, _PARENT, _TYPE = 0xB701, 0xB702, 0xB703  # Linux nsfs ioctls.
_PID_IN_NS = 0x8004B708  # NS_GET_PID_IN_PIDNS, Linux x86-64.
_USER, _MNT, _PID, _NET, _CGROUP = (1 << bit for bit in (28, 17, 29, 30, 25))
_NAMESPACES = {"user": _USER, "mnt": _MNT, "pid": _PID, "net": _NET, "cgroup": _CGROUP}
_CHROOT, _PTRACE, _ADMIN = (1 << bit for bit in (18, 19, 21))
_ROOT = os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC
_DIR = _ROOT | os.O_NOFOLLOW
_MAX_USER_DEPTH = 32  # Linux user namespace nesting limit.
_CGROUP2_MAGIC = 0x63677270
_PROC_SUBMOUNTS = frozenset(
    {b"/asound", b"/bus", b"/fs", b"/irq", b"/sys", b"/sysrq-trigger"}
)
_PROC_TASK_MOUNT = re.compile(rb"^/proc/(?:[0-9]+|self|thread-self)(?:/|$)")
_CAP_FIELDS = (b"CapEff", b"CapPrm", b"CapBnd", b"CapInh", b"CapAmb")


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


def _init_content_stamp(info):
    # The host approved owner and mode in its original UID view. Namespace
    # translation can change st_uid without changing the kernel inode.
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


class _MappedInit:
    """Read the original host-qualified catatonit in the engine UID view."""

    def __init__(self, resources, pid, pidfd, approved, deadline):
        _require(
            type(approved) is passive.CatatonitInit
            and type(pid) is int
            and pid > 1
            and type(pidfd) is int
            and pidfd >= 3
            and not os.get_inheritable(pidfd)
            and type(approved.identity) is tuple
            and len(approved.identity) == 7
            and approved.identity[3] == 0
            and re.fullmatch(r"[0-9a-f]{64}", approved.digest)
        )
        self._pid = pid
        self._approved_init = approved
        self._pidfd = os.dup(pidfd)
        resources.callback(os.close, self._pidfd)
        self._directory = _open(resources, f"/proc/{pid}", _DIR)
        self._poller = select.poll()
        self._poller.register(self._pidfd, select.POLLIN)
        self._stamp = (*approved.identity[:3], *approved.identity[4:])
        self.current(deadline=deadline)

    def current(self, *, deadline):
        _budget(deadline)
        _require(not self._poller.poll(0))
        with open(f"/proc/thread-self/fdinfo/{self._pidfd}", "rb") as stream:
            raw = stream.read(4097)
        _require(
            len(raw) <= 4096
            and re.findall(rb"^Pid:\t([0-9]+)$", raw, re.M)
            == [str(self._pid).encode("ascii")]
        )
        directory = self._directory
        status = passive._read_proc(directory, "status")
        nspid = re.findall(rb"^NSpid:\s+([0-9\t ]+)$", status, re.M)
        _require(
            len(nspid) == 1
            and len(tokens := nspid[0].split()) >= 2
            and tokens[0] == str(self._pid).encode("ascii")
            and tokens[-1] == b"1"
            and passive._read_proc(directory, "cmdline") == passive._INIT
        )
        with ExitStack() as resources:
            exe = _open(
                resources, "exe", os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK, directory
            )
            before = os.fstat(exe)
            _require(
                _init_content_stamp(before) == self._stamp
                and _init_content_stamp(
                    os.stat("root/run/podman-init", dir_fd=directory)
                )
                == self._stamp
                and stat.S_ISREG(before.st_mode)
                and not before.st_mode & (0o022 | stat.S_ISUID | stat.S_ISGID)
                and 4 <= before.st_size <= passive._INIT_LIMIT
                and os.pread(exe, 4, 0) == b"\x7fELF"
            )
            digest = sha256()
            offset = 0
            while offset < before.st_size:
                _budget(deadline)
                block = os.pread(exe, min(65536, before.st_size - offset), offset)
                _require(block)
                offset += len(block)
                digest.update(block)
            _require(
                digest.hexdigest() == self._approved_init.digest
                and _init_content_stamp(os.fstat(exe)) == self._stamp
                and _init_content_stamp(os.stat("exe", dir_fd=directory)) == self._stamp
                and passive._catatonit_mask(
                    status, passive._catatonit_signalfd(directory)
                )
                and not self._poller.poll(0)
            )
        _budget(deadline)


def _init_current(init, deadline):
    if type(init) is _MappedInit:
        init.current(deadline=deadline)
    else:
        init.current()


class _EnginePlacement:
    """Short-lived evidence for the same engine thread, quiet and read-only."""

    def __init__(self, resources, init, cgroup_root, deadline):
        _require(
            type(init) in (passive._Init, _MappedInit)
            and type(init._approved_init) is passive.CatatonitInit
            and type(cgroup_root) is int
            and cgroup_root >= 3
            and not os.get_inheritable(cgroup_root)
        )
        _budget(deadline)
        _engine_status()
        _init_current(init, deadline)
        self._init = init
        self._owner = os.getpid(), current_thread()
        self._user = _open(
            resources, "/proc/thread-self/ns/user", os.O_RDONLY | os.O_CLOEXEC
        )
        self._pid = _open(
            resources, "/proc/thread-self/ns/pid", os.O_RDONLY | os.O_CLOEXEC
        )
        self._net = _open(
            resources, "/proc/thread-self/ns/net", os.O_RDONLY | os.O_CLOEXEC
        )
        self._mnt = _open(
            resources, "/proc/thread-self/ns/mnt", os.O_RDONLY | os.O_CLOEXEC
        )
        self._cgroup_ns = _open(
            resources, "/proc/thread-self/ns/cgroup", os.O_RDONLY | os.O_CLOEXEC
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
        self._guest_caps = tuple(_caps(status, field) for field in _CAP_FIELDS)
        if self._fit.guest_shares_engine:
            _require(not any(mask & (_ADMIN | _PTRACE) for mask in self._guest_caps))
        self._root = _open(resources, "root", _ROOT, init._directory)
        self._original_mounts = _mount_table(init._directory)
        self._group_path = _group(init._directory)
        self._cgroup_root = os.dup(cgroup_root)
        resources.callback(os.close, self._cgroup_root)
        _cgroupfs(self._cgroup_root)
        own_proc = _open(resources, "/proc/thread-self", _ROOT)
        mounts = _mount_table(own_proc)
        selected_id, _, entry = linux._exact_mount(mounts, b"/sys/fs/cgroup")
        fields = entry.split(b" ")
        _require(
            fields[3] == b"/"
            and fields[fields.index(b"-", 6) + 1] == b"cgroup2"
            and prepared._mount(self._cgroup_root) == selected_id
            and _same_mount(
                self._cgroup_root,
                _open(resources, "/sys/fs/cgroup", _DIR),
            )
        )
        self._cgroup = _group_directory(resources, self._cgroup_root, self._group_path)
        _require_cgroup_members(self._cgroup, (init._pid,))
        self.check(deadline=deadline)

    def check(self, *, deadline):
        return self._check_mounts(self._original_mounts, deadline=deadline)

    def _check_mounts(self, expected, *, deadline):
        try:
            _budget(deadline)
            _require(self._live and self._owner == (os.getpid(), current_thread()))
            _engine_status()
            init = self._init
            _init_current(init, deadline)
            with ExitStack() as resources:
                for name, fd in (
                    ("user", self._user),
                    ("pid", self._pid),
                    ("net", self._net),
                    ("mnt", self._mnt),
                    ("cgroup", self._cgroup_ns),
                ):
                    _require(
                        os.path.samestat(
                            os.fstat(fd), os.stat("/proc/thread-self/ns/" + name)
                        )
                    )
                for name, fd in self._namespaces.items():
                    _require(
                        os.path.samestat(
                            os.fstat(fd), os.stat("ns/" + name, dir_fd=init._directory)
                        )
                    )
                root = _open(resources, "root", _ROOT, init._directory)
                _require(
                    _same_mount(root, self._root)
                    and _mount_table(init._directory) == expected
                )
                _require(_group(init._directory) == self._group_path)
                _require(
                    _same_mount(
                        self._cgroup_root, _open(resources, "/sys/fs/cgroup", _DIR)
                    )
                )
                cgroup = _group_directory(
                    resources, self._cgroup_root, self._group_path
                )
                _require(_same_mount(cgroup, self._cgroup))
                _require_cgroup_members(cgroup, (init._pid,))
                status = passive._read_proc(init._directory, "status")
                _require(
                    tuple(_caps(status, field) for field in _CAP_FIELDS)
                    == self._guest_caps
                )
            _init_current(init, deadline)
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


@contextmanager
def pin_mapped_engine_placement(pid, pidfd, approved_init, cgroup_root, *, deadline):
    """Verify the same host-pinned init from a rootless engine helper.

    The trusted launcher must pass its original current pidfd and the
    host-qualified catatonit proof over the authenticated launch handoff.
    This neither finds nor takes custody of a different original process.
    """
    with ExitStack() as resources:
        try:
            init = _MappedInit(resources, pid, pidfd, approved_init, deadline)
        except (OSError, ValueError, OverflowError):
            raise TerminalAuthorityError() from None
        with pin_engine_placement(init, cgroup_root, deadline=deadline) as evidence:
            yield evidence


def _mount_table(directory):
    fd = os.open(
        "mountinfo", os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=directory
    )
    with os.fdopen(fd, "rb") as stream:
        raw = stream.read(linux.MAX_MOUNTINFO + 1)
    _require(0 < len(raw) <= linux.MAX_MOUNTINFO)
    return linux._mounts(raw)


def _proc_mounts(mounts):
    """Require one whole procfs and no visible procfs aliases."""
    mount, _, line = linux._exact_mount(mounts, b"/proc")
    fields = line.split(b" ")
    mode = fields[5].split(b",")
    _require(
        fields[3] == b"/"
        and fields[fields.index(b"-", 6) + 1] == b"proc"
        and {b"nosuid", b"nodev", b"noexec"} <= set(mode)
    )
    for path, rows in mounts.items():
        _require(_PROC_TASK_MOUNT.match(path) is None)
        for ident, parent, row in rows:
            parts = row.split(b" ")
            if parts[parts.index(b"-", 6) + 1] != b"proc" or ident == mount:
                continue
            # Stock read-only masks under /proc can use procfs subtrees.
            # Neither a second proc root nor a bind of a process subtree is
            # a mask. An inherited procfs alias anywhere else defeats PID
            # namespace isolation even with the native netns kept private.
            subtree = linux._mount_path(parts[3])
            _require(
                parent == mount
                and parts[2] == fields[2]
                and subtree in _PROC_SUBMOUNTS
                and path == b"/proc" + subtree
                and len(rows) == 1
                and b"ro" in parts[5].split(b",")
            )
    return mount


def _private_proc(resources, root, ns, mounts):
    proc = _open(resources, "proc", _DIR, root)
    _require(linux._procfs(proc) and prepared._mount(proc) == _proc_mounts(mounts))
    first = _open(resources, "1", _DIR, proc)
    visible = _proc_pid_ns(resources, proc, first)
    _require(_same(visible, ns))
    return proc


def _proc_pid_ns(resources, proc, task):
    namespace = _open(resources, "ns", _DIR, task)
    _require(
        prepared._mount(task) == prepared._mount(namespace) == prepared._mount(proc)
    )
    _require(re.fullmatch(r"pid:\[[1-9][0-9]*\]", os.readlink("pid", dir_fd=namespace)))
    visible = _open(resources, "pid", os.O_RDONLY | os.O_CLOEXEC, namespace)
    _kind(visible, _PID)
    return visible


def _excludes_pid(proc, pid, namespace):
    try:
        fd = os.open(str(pid), _DIR, dir_fd=proc)
    except FileNotFoundError:
        return
    # An unrelated inner task may happen to have that number. Require its
    # existing namespace to match the verified procfs, never infer identity
    # from the numeric name alone.
    try:
        with ExitStack() as resources:
            _require(_same(_proc_pid_ns(resources, proc, fd), namespace))
    finally:
        os.close(fd)


def _pid_visible(namespace, pid):
    try:
        return fcntl.ioctl(namespace, _PID_IN_NS, pid)
    except OSError as error:
        if error.errno == errno.ESRCH:
            return None
        raise


def _sibling_namespaces(resources, placement, child, pid):
    original = placement._namespaces
    _require(_same(child["user"], placement._user))
    for name, host in (
        ("pid", placement._pid),
        ("net", placement._net),
        ("mnt", placement._mnt),
    ):
        _require(
            not _same(child[name], host)
            and not _same(child[name], original[name])
            and _same(_namespace_fd(resources, child[name], _OWNER), placement._user)
        )
    _require(_same(child["cgroup"], placement._cgroup_ns))
    for ns in (original["pid"], child["pid"]):
        parent = _namespace_fd(resources, ns, _PARENT, _PID)
        _require(_same(parent, placement._pid))
    init = placement._init._pid
    _require(
        _pid_visible(child["pid"], pid) == _pid_visible(original["pid"], init) == 1
        and _pid_visible(child["pid"], init) is None
        and _pid_visible(original["pid"], pid) is None
    )


def _root_mounts(resources, root, mounts, paths, deadline):
    ident, _, row = linux._exact_mount(mounts, b"/")
    _require(ident == prepared._mount(root))
    fds = [root]
    fields = row.split(b" ")
    access = [frozenset(fields[5].split(b","))]
    pinned = {os.fsencode(path) for path in paths}
    for path in paths:
        _budget(deadline)
        fd = linux._keep(
            resources,
            linux._openat2(root, os.fsencode(path.relative_to("/")), _DIR, cross=True),
        )
        parent = next(
            base
            for base in path.parents
            if base == PurePosixPath("/") or os.fsencode(base) in pinned
        )
        parent_id, _, _ = linux._exact_mount(mounts, os.fsencode(parent))
        ident, _, row = linux._exact_mount(mounts, os.fsencode(path), parent=parent_id)
        _require(prepared._mount(fd) == ident)
        fds.append(fd)
        fields = row.split(b" ")
        access.append(frozenset(fields[5].split(b",")))
    # Preserve the actual original project/home mounts. Stacked or additional
    # mounts within either tree would be a different backing view, even if
    # the root inode had not changed.
    _require(
        not any(
            target.startswith(base + b"/") and target not in pinned
            for target in mounts
            for base in pinned
        )
    )
    return tuple(fds), tuple(access)


def _require_cgroup_members(directory, pids):
    fd = os.open(
        "cgroup.procs",
        os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW,
        dir_fd=directory,
    )
    with os.fdopen(fd, "rb") as stream:
        _require(prepared._mount(fd) == prepared._mount(directory))
        raw = stream.read(64 * 1024 + 1)
    rows = raw.splitlines()
    _require(
        len(raw) <= 64 * 1024
        and raw.endswith(b"\n")
        and all(re.fullmatch(rb"[1-9][0-9]{0,9}", row) for row in rows)
        and {str(pid).encode("ascii") for pid in pids} <= set(rows)
    )


def _guarded_mounts(originals, placed, mounts):
    _require(
        all(
            _same(old, new) and prepared._mount(old) != prepared._mount(new)
            for old, new in zip(originals, placed, strict=True)
        )
    )
    # No mount in the parked sibling may propagate changes to or from the
    # original. The clone is made recursive-private before native startup.
    for rows in mounts.values():
        for _, _, row in rows:
            fields = row.split(b" ")
            _require(
                not any(
                    part.startswith((b"shared:", b"master:", b"propagate_from:"))
                    for part in fields[6 : fields.index(b"-", 6)]
                )
            )


def _unchanged_mount_view(original_root, placed_root, original, placed, deadline):
    """Check a strict clone plus private procfs, without admitting staged mounts."""
    original_proc = _proc_mounts(original)
    placed_proc = _proc_mounts(placed)
    _require(b"/" in original and original.keys() == placed.keys())

    def by_id(table):
        result = {}
        for path in table:
            _budget(deadline)
            mount, _, _ = linux._exact_mount(table, path)
            result[mount] = path
        return result

    old_paths, new_paths = by_id(original), by_id(placed)
    for path in original:
        _budget(deadline)
        old_id, old_parent, old_row = linux._exact_mount(original, path)
        new_id, new_parent, new_row = linux._exact_mount(placed, path)
        if path == b"/":
            _require(
                (old_parent == old_id or old_parent not in old_paths)
                and (new_parent == new_id or new_parent not in new_paths)
            )
        else:
            _require(
                old_parent in old_paths
                and new_parent in new_paths
                and old_paths[old_parent] == new_paths[new_parent]
            )
        before, after = old_row.split(b" "), new_row.split(b" ")
        old_split, new_split = before.index(b"-", 6), after.index(b"-", 6)
        old_fs, new_fs = before[old_split + 1 :], after[new_split + 1 :]
        _require(
            before[3] == after[3]
            and frozenset(before[5].split(b",")) == frozenset(after[5].split(b","))
            and old_fs[:2] == new_fs[:2]
            and frozenset(old_fs[2].split(b",")) == frozenset(new_fs[2].split(b","))
            and [
                field
                for field in before[6:old_split]
                if not field.startswith((b"shared:", b"master:", b"propagate_from:"))
            ]
            == after[6:new_split]
        )
        if old_fs[0] == b"proc":
            # The only changed backing here is the fresh PID-rooted procfs
            # and its exact regenerated read-only subtree bindings.
            _require(
                (old_id == original_proc and new_id == placed_proc)
                or (old_parent == original_proc and new_parent == placed_proc)
            )
        else:
            _require(before[2] == after[2])
        with ExitStack() as files:
            old_fd, new_fd = (
                linux._keep(
                    files,
                    linux._openat2(root, path[1:] or b".", os.O_PATH, cross=True),
                )
                for root in (original_root, placed_root)
            )
            _require(
                (prepared._mount(old_fd), prepared._mount(new_fd)) == (old_id, new_id)
                and (old_fs[0] == b"proc" or _same(old_fd, new_fd))
            )


class _SiblingPlacement:
    """Recheck one parked engine child before its native exec is granted."""

    def __init__(self, resources, engine, pid, pidfd, cwd, home, deadline):
        _require(
            type(engine) is _EnginePlacement
            and type(pid) is int
            and pid > 1
            and pid != engine._init._pid
            and type(pidfd) is int
            and pidfd >= 3
            and not os.get_inheritable(pidfd)
        )
        self._engine, self._pid = engine, pid
        self._owner = os.getpid(), current_thread()
        self._paths = prepared._locations(cwd, home, guest=True)
        self._pidfd = os.dup(pidfd)
        resources.callback(os.close, self._pidfd)
        self._watch = select.poll()
        self._watch.register(self._pidfd, select.POLLIN)
        self._task = _open(resources, f"/proc/{pid}", _DIR)
        self._live = True
        self._baseline = self._readback(resources, engine._original_mounts, deadline)
        self.check(deadline=deadline)

    def _child_current(self):
        _require(
            self._live
            and self._owner == (os.getpid(), current_thread())
            and not self._watch.poll(0)
        )
        with open(f"/proc/thread-self/fdinfo/{self._pidfd}", "rb") as stream:
            raw = stream.read(4097)
        _require(
            len(raw) <= 4096
            and re.findall(rb"^Pid:\t([0-9]+)$", raw, re.M)
            == [str(self._pid).encode("ascii")]
            and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL
            and os.waitid(os.P_PIDFD, self._pidfd, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            is None
        )

    def _parked(self):
        self._child_current()
        stopped = os.waitid(
            os.P_PIDFD, self._pidfd, os.WSTOPPED | os.WNOHANG | os.WNOWAIT
        )
        _require(
            stopped is not None
            and (stopped.si_pid, stopped.si_code, stopped.si_status)
            == (self._pid, os.CLD_STOPPED, signal.SIGSTOP)
            and re.findall(
                rb"^State:\tT(?: |$)", passive._read_proc(self._task, "status"), re.M
            )
        )
        return stopped

    def _readback(self, resources, expected_original, deadline):
        engine = self._engine
        engine._check_mounts(expected_original, deadline=deadline)
        self._child_current()
        child = {
            name: _open(resources, "ns/" + name, os.O_RDONLY | os.O_CLOEXEC, self._task)
            for name in _NAMESPACES
        }
        for name, fd in child.items():
            _kind(fd, _NAMESPACES[name])
        _sibling_namespaces(resources, engine, child, self._pid)
        path = _group(self._task)
        _require(
            path == engine._group_path
            and _same_mount(
                _group_directory(resources, engine._cgroup_root, path), engine._cgroup
            )
        )
        original = _mount_table(engine._init._directory)
        _require(original == expected_original)
        candidate = _mount_table(self._task)
        root = _open(resources, "root", _ROOT, self._task)
        old_proc = _private_proc(
            resources, engine._root, engine._namespaces["pid"], original
        )
        new_proc = _private_proc(resources, root, child["pid"], candidate)
        _require(not _same(old_proc, new_proc))
        _excludes_pid(old_proc, self._pid, engine._namespaces["pid"])
        originals, _ = _root_mounts(
            resources, engine._root, original, self._paths, deadline
        )
        placed, _ = _root_mounts(resources, root, candidate, self._paths, deadline)
        _guarded_mounts(originals, placed, candidate)
        # Compare the sibling with the original pre-staging access policy.
        # The actual original table was checked against the requested state.
        _unchanged_mount_view(
            engine._root, root, engine._original_mounts, candidate, deadline
        )
        _require_cgroup_members(engine._cgroup, (engine._init._pid, self._pid))
        self._child_current()
        engine._check_mounts(expected_original, deadline=deadline)
        _require(_mount_table(self._task) == candidate)
        _require_cgroup_members(engine._cgroup, (engine._init._pid, self._pid))
        self._child_current()
        return child, placed, new_proc, candidate

    def check(self, *, deadline):
        return self._check_mounts(self._engine._original_mounts, deadline=deadline)

    def _check_mounts(self, expected_original, *, deadline):
        try:
            namespaces, mounts, proc, candidate_table = self._baseline
            with ExitStack() as resources:
                current, roots, current_proc, candidate = self._readback(
                    resources, expected_original, deadline
                )
                _require(
                    all(_same(fd, current[name]) for name, fd in namespaces.items())
                    and all(
                        _same_mount(a, b) for a, b in zip(mounts, roots, strict=True)
                    )
                    and _same_mount(proc, current_proc)
                    and candidate == candidate_table
                )
        except (OSError, ValueError, OverflowError):
            self._live = False
            raise TerminalAuthorityError() from None
        return self


@contextmanager
def pin_sibling_placement(engine, pid, pidfd, cwd, home, *, deadline):
    """Check the same parked sibling and original backing before staging.

    This checks an unchanged mount clone with its own procfs, including the
    original masks. It does not admit later protection mounts, spawn or
    signal anything, verify startup inputs, or exclude competing creators.
    """
    with ExitStack() as resources:
        try:
            evidence = _SiblingPlacement(
                resources, engine, pid, pidfd, cwd, home, deadline
            )
        except (OSError, ValueError, OverflowError):
            raise TerminalAuthorityError() from None
        try:
            yield evidence
        finally:
            evidence._live = False


def _readonly_original_table(mounts, paths):
    """Predict only the in-place read-only flags on the original mount roots."""
    expected = mounts.copy()
    for path in (b"/", *(os.fsencode(path) for path in paths)):
        ident, parent, row = linux._exact_mount(mounts, path)
        fields = row.split(b" ")
        access = fields[5].split(b",")
        superblock = fields[-1].split(b",")
        _require(
            access.count(b"rw") == 1
            and b"ro" not in access
            and b"rw" in superblock
            and b"ro" not in superblock
        )
        access[access.index(b"rw")] = b"ro"
        fields[5] = b",".join(access)
        expected[path] = [(ident, parent, b" ".join(fields))]
    return expected


class _OriginalReadOnlyMounts:
    """One pre-staging readback; the caller owns any change and its recovery."""

    def __init__(self, resources, placement, deadline):
        _require(type(placement) is _SiblingPlacement)
        engine = placement._engine
        _require(
            type(engine) is _EnginePlacement
            and engine._fit.guest_shares_engine
            and engine._fit.original_mount_owned_by_engine
        )
        placement.check(deadline=deadline)
        stopped = placement._parked()
        claim = object()
        _require(
            engine.__dict__.setdefault("_terminal_mount_transition", claim) is claim
        )
        self._placement = placement
        self._stopped = stopped
        self._deadline = deadline
        self._expected = _readonly_original_table(
            engine._original_mounts, placement._paths
        )
        self._originals, _ = _root_mounts(
            resources, engine._root, engine._original_mounts, placement._paths, deadline
        )
        self._placed = placement._baseline[1]
        self._check_access(readonly=False)
        placement.check(deadline=deadline)
        _require(placement._parked() == stopped)
        _budget(deadline)
        self._live = True

    def _check_access(self, *, readonly):
        _require(
            all(
                bool(os.fstatvfs(fd).f_flag & os.ST_RDONLY) == readonly
                for fd in self._originals
            )
            and all(not (os.fstatvfs(fd).f_flag & os.ST_RDONLY) for fd in self._placed)
        )

    def check(self, *, deadline):
        """Check the observed transition without updating either original baseline."""
        try:
            _require(self._live)
            _budget(deadline)
            deadline = min(self._deadline, deadline)
            _budget(deadline)
            placement = self._placement
            _require(placement._parked() == self._stopped)
            placement._check_mounts(self._expected, deadline=deadline)
            self._check_access(readonly=True)
            placement._check_mounts(self._expected, deadline=deadline)
            _require(placement._parked() == self._stopped)
            _budget(deadline)
            return self
        except (OSError, ValueError, OverflowError):
            self._live = False
            raise TerminalAuthorityError() from None
        except BaseException:
            self._live = False
            raise


@contextmanager
def pin_original_readonly_mounts(placement, *, deadline):
    """Prepare a readback before the issuer changes the three original mounts.

    This does not remount, freeze, dispatch or restore anything. It observes
    exact mount objects and access flags on a parked sibling. The issuer must
    retain exclusive control over resumption between these checks. Alternate
    writable paths, earlier open handles and creator exclusion need separate proof.
    """
    with ExitStack() as resources:
        try:
            evidence = _OriginalReadOnlyMounts(resources, placement, deadline)
        except (OSError, ValueError, OverflowError):
            raise TerminalAuthorityError() from None
        try:
            yield evidence
        finally:
            evidence._live = False

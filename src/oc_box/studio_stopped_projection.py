"""Descriptor checks for a stopped Studio writer's original workspace view.

The caller supplies the original, exclusively held resource descriptors and a
local mount-namespace keeper. These checks do not acquire a Podman rootfs
reference, create namespaces or mounts, enter a root, or admit the writer.
"""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import os
import stat

if __package__:
    from . import file_preview_io as linux
    from . import history_overlap_domains as domains
    from . import web_studio_guest_prepared_profile as prepared
else:
    import file_preview_io as linux
    import history_overlap_domains as domains
    import web_studio_guest_prepared_profile as prepared


_DIR = os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC
_PROC = b"/proc"
_SYSTEM = (b"/bin", b"/etc", b"/lib", b"/lib64", b"/opt", b"/sbin", b"/usr", b"/var")


class ProjectionRefusal(ValueError):
    """Fixed refusal; no paths or mount table content in diagnostics."""

    def __init__(self):
        super().__init__(
            "The stopped Studio filesystem projection could not be verified."
        )


def _require(ok):
    if not ok:
        raise ProjectionRefusal()


@contextmanager
def _checked():
    try:
        yield
    except ProjectionRefusal:
        raise
    except (OSError, ValueError, OverflowError):
        raise ProjectionRefusal() from None


@dataclass(frozen=True, slots=True, repr=False)
class GuestPaths:
    home: str
    project: str
    scratch: str = "/tmp"


@dataclass(frozen=True, slots=True, repr=False)
class OriginalDirectories:
    rootfs: int
    home: int
    project: int


@dataclass(frozen=True, slots=True, repr=False)
class InheritedIds:
    user_namespace: tuple[int, int]
    uid_map: bytes
    gid_map: bytes
    uids: tuple[int, int, int]
    gids: tuple[int, int, int]
    groups: tuple[int, ...]


def _keeper(space):
    _require(type(space) is domains._Namespace and space.pid == os.getpid())
    space.recheck()
    return space.pid, space.start, domains._bare_stamp(space.ns), space.root_object


def inherited_ids(space):
    """Read the actual maps in the keeper's own user namespace."""
    with _checked():
        _keeper(space)
        info = os.stat(b"ns/user", dir_fd=space.observer)
        uid_map = linux._proc_read(space.observer, b"uid_map", 16384)
        gid_map = linux._proc_read(space.observer, b"gid_map", 16384)
        _require(uid_map.endswith(b"\n") and gid_map.endswith(b"\n"))
        result = InheritedIds(
            (info.st_dev, info.st_ino),
            uid_map,
            gid_map,
            os.getresuid(),
            os.getresgid(),
            tuple(os.getgroups()),
        )
        _keeper(space)
        return result


def _paths(layout):
    _require(type(layout) is GuestPaths)
    prepared._locations(layout.project, layout.home, guest=True)
    home, project, scratch = map(
        linux._path, (layout.home, layout.project, layout.scratch)
    )
    for path in (home, project, scratch):
        _require(
            path.count(b"/") <= 32
            and all(not linux._within(path, block) for block in _SYSTEM)
        )
    _require(
        all(
            not linux._within(scratch, path) and not linux._within(path, scratch)
            for path in (home, project)
        )
    )
    return home, project, scratch


def _directory(fd):
    info = os.fstat(fd)
    _require(stat.S_ISDIR(info.st_mode) and info.st_nlink > 0)
    return info.st_dev, info.st_ino, info.st_mode


def _target_fds(stack, originals, paths):
    home, project, scratch = paths
    project_parent = originals.rootfs
    relative = project[1:]
    if linux._within(project, home):
        # A mount under HOME covers a directory in the actual home backing.
        # An identically named stub in the unprojected rootfs is irrelevant.
        project_parent = originals.home
        relative = project[len(home) + 1 :]
    return tuple(
        linux._keep(stack, linux._openat2(parent, path, _DIR))
        for parent, path in (
            (originals.rootfs, home[1:]),
            (project_parent, relative),
            (originals.rootfs, b"proc"),
            (originals.rootfs, scratch[1:]),
        )
    )


def _stamp(space, fd):
    return _directory(fd), linux._mount_id(space.observer, fd)


class _OriginalTargets:
    def __init__(self, space, originals, paths, targets, ids):
        self._closed = False
        self._keeper = _keeper(space)
        self._paths = paths
        self._ids = ids
        self.originals = originals
        self.home, self.project, self.proc, self.scratch = targets
        self._target_fds = targets
        self._backings = tuple(
            _stamp(space, fd)
            for fd in (originals.rootfs, originals.home, originals.project)
        )
        self._stamps = tuple(_stamp(space, fd) for fd in targets)

    def check(self, space):
        """Reopen only descriptor-relative target routes and compare local IDs."""
        with _checked(), ExitStack() as stack:
            _require(not self._closed and _keeper(space) == self._keeper)
            _require(inherited_ids(space) == self._ids)
            originals = self.originals
            _require(
                tuple(
                    _stamp(space, fd)
                    for fd in (originals.rootfs, originals.home, originals.project)
                )
                == self._backings
            )
            current = _target_fds(stack, self.originals, self._paths)
            _require(
                tuple(_stamp(space, fd) for fd in current)
                == tuple(_stamp(space, fd) for fd in self._target_fds)
                == self._stamps
            )
            _keeper(space)


@contextmanager
def pin_original_targets(space, originals, layout, *, expected_ids):
    """Borrow already admitted roots; pin existing directories without writes.

    ``space`` is a live ``domains.pin_current_namespace()`` observation. The
    original maps and namespace must have been verified independently; do not
    substitute the ambient launcher's map. These FDs serve as references for
    original target identity, not as attachment destinations. A mount setup
    must reopen destinations on verified clones in its private namespace.
    No symlink, nested mount, or missing target fallback is allowed.
    """
    with ExitStack() as stack:
        with _checked():
            _require(type(originals) is OriginalDirectories)
            _require(
                type(expected_ids) is InheritedIds
                and inherited_ids(space) == expected_ids
            )
            paths = _paths(layout)
            sources = (originals.rootfs, originals.home, originals.project)
            _require(all(type(fd) is int and fd >= 0 for fd in sources))
            own = OriginalDirectories(
                *(linux._keep(stack, os.dup(fd)) for fd in sources)
            )
            backing = (
                _directory(own.rootfs),
                _directory(own.home),
                _directory(own.project),
            )
            home = os.fstat(own.home)
            _require(
                len({row[:2] for row in backing}) == 3
                and home.st_uid == os.geteuid()
                and not home.st_mode & 0o022
            )
            result = _OriginalTargets(
                space, own, paths, _target_fds(stack, own, paths), expected_ids
            )
            result.check(space)
        try:
            yield result
        finally:
            result._closed = True


def _mount_policy(row, *, writable, executable, filesystem=None):
    fields = row[2].split(b" ")
    divider = fields.index(b"-", 6)
    mode = b"rw" if writable else b"ro"
    options = set(fields[5].split(b","))
    _require(
        divider == 6  # No shared, master, propagate_from or unknown flags.
        and options & {b"ro", b"rw"} == {mode}
        and {b"nodev", b"nosuid"} <= options
        and (b"noexec" not in options) == executable
        and (not writable or b"rw" in fields[-1].split(b","))
        and (
            filesystem is None
            or (fields[divider + 1] == filesystem and fields[3] == b"/")
        )
    )


@dataclass(frozen=True, slots=True, repr=False)
class LocalTopology:
    """Observed attached mounts, not writer admission or engine custody."""

    _keeper: tuple
    _stage: bytes
    mount_ids: tuple[int, ...]

    def verify_local_absence(self, space):
        """Check the same keeper's full view after ordinary unmount.

        This cannot detect an externally retained namespace, lazy-detached
        mounts or Podman's rootfs reference count. The caller must independently
        own ordinary teardown, process reaping and engine-reference cleanup.
        """
        with _checked():
            _require(_keeper(space) == self._keeper)
            _require(
                all(
                    not linux._within(path, self._stage)
                    and all(row[0] not in self.mount_ids for row in rows)
                    for path, rows in space.mounts.items()
                )
            )
            _keeper(space)


def verify_mounted(space, targets, staging_root):
    """Verify a staged view from the keeper, before entering the projected root.

    Read a fresh namespace observation after setup. Exact root/home/project
    correspondence and local mount policy are checked. The launcher must still
    establish fresh private namespaces, procfs PID visibility, network and
    descriptor exclusion, and confinement after root entry. A procfs type and
    mount flags here do not identify which PID namespace the superblock serves.
    """
    with _checked(), ExitStack() as stack:
        _require(type(targets) is _OriginalTargets)
        targets.check(space)
        stage = linux._path(staging_root)
        _require(stage.count(b"/") <= 32)
        home, project, scratch = targets._paths
        paths = (home, project, _PROC, scratch)
        rows = {
            path[len(stage) :] or b"/": mounts
            for path, mounts in space.mounts.items()
            if linux._within(path, stage)
        }
        _require(set(rows) == {b"/", *paths})
        root, chain = space.walk(stack, stage, os.geteuid())
        root_row = linux._exact_mount(rows, b"/", parent=chain[-2].mount)
        pinned = linux._pin_roots(
            stack, (root, root_row), rows, space.observer, paths, _DIR
        )
        for path, source in (
            (b"/", targets.originals.rootfs),
            (home, targets.originals.home),
            (project, targets.originals.project),
        ):
            _require(_directory(pinned[path][0]) == _directory(source))
        _require(linux._mount_id(space.observer, root) == root_row[0])
        _mount_policy(root_row, writable=False, executable=True)
        _mount_policy(pinned[home][1], writable=True, executable=False)
        _mount_policy(pinned[project][1], writable=False, executable=False)
        _mount_policy(
            pinned[_PROC][1], writable=False, executable=False, filesystem=b"proc"
        )
        # The audited native ELF can extract a library into its private temp
        # directory; this one tmpfs needs executable mappings.
        scratch_fd, scratch_row = pinned[scratch]
        _mount_policy(scratch_row, writable=True, executable=True, filesystem=b"tmpfs")
        temp = os.fstat(scratch_fd)
        _require(
            linux._procfs(pinned[_PROC][0])
            and temp.st_uid == os.geteuid()
            and stat.S_IMODE(temp.st_mode) == 0o700
        )
        targets.check(space)
        return LocalTopology(
            _keeper(space), stage, tuple(pinned[path][1][0] for path in (b"/", *paths))
        )

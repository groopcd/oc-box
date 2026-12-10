"""Unserved, read-only identity handoff for an already prepared V2 workspace."""

from contextlib import contextmanager, ExitStack
from dataclasses import dataclass
import hashlib
import os
from pathlib import PurePosixPath
import re
import stat
from time import monotonic

if __package__:
    from .web_studio_guest_resident_authority import GuestAuthority
else:
    from web_studio_guest_resident_authority import GuestAuthority


_DIR = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_READ = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
_PATH = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
_DB = "oc-box-v2.db"
_SQLITE = (_DB, _DB + "-wal", _DB + "-shm")
_STOCK_LOG = ("log", "opencode.log")
_SQLITE_LIMIT = 64 * 1024 * 1024
_SQLITE_LIMITS = (_SQLITE_LIMIT, _SQLITE_LIMIT, 4 * 1024 * 1024)
_PROFILE = "oc-box-profile.json"
_SERVICE = re.compile(r"service(?:-[A-Za-z0-9._-]+)?\.json")
_MAX_ENTRIES = 4096
_MAX_CONFIG = 1024 * 1024


class PreparedProfileError(ValueError):
    def __init__(self):
        super().__init__(
            "The existing prepared Studio workspace could not be verified."
        )


def _require(ok):
    if not ok:
        raise PreparedProfileError()


def _budget(deadline):
    _require(type(deadline) in (float, int) and 0 < deadline - monotonic() <= 30)


def _path(value):
    _require(type(value) is str and 0 < len(value) <= 4096 and "\0" not in value)
    path = PurePosixPath(value)
    _require(
        path.anchor == "/"
        and path != PurePosixPath("/")
        and str(path) == value
        and ".." not in path.parts
    )
    return path


def _locations(cwd, home, *, guest):
    left, right = _path(cwd), _path(home)
    _require(not right.is_relative_to(left))
    if left.is_relative_to(right):
        # An ordinary project commonly mounts below the guest's HOME.
        # It must never shadow the named volume's own config/data roots.
        _require(
            guest
            and left.relative_to(right).parts[0]
            not in (
                ".config",
                ".cache",
                ".local",
            )
        )
    return left, right


def _mount(fd):
    # Bind mounts can keep st_dev and st_ino. Compare these IDs *locally*,
    # not across the host and guest mount namespaces.
    with open(f"/proc/self/fdinfo/{fd}", "rb") as stream:
        raw = stream.read(4097)
    ids = re.findall(rb"^mnt_id:\s*([0-9]{1,20})$", raw, re.MULTILINE)
    _require(len(raw) <= 4096 and len(ids) == 1)
    return int(ids[0])


def _stamp(info, *, directory=False):
    _require(
        info.st_uid == os.geteuid()
        and not info.st_mode & 0o022
        and (
            stat.S_ISDIR(info.st_mode)
            if directory
            else stat.S_ISREG(info.st_mode) and info.st_nlink == 1
        )
    )
    # UID and mount IDs are checked in each namespace independently.
    return info.st_dev, info.st_ino, info.st_mode


def _file_stamp(info):
    return *_stamp(info), info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _sqlite_chunks(fd, expected, limit, deadline):
    """Read only the bounded bytes of the exact stamped descriptor."""
    _budget(deadline)
    _require(_file_stamp(os.fstat(fd)) == expected)
    size = expected[3]
    _require(0 <= size <= limit)
    offset = 0
    while offset < size:
        _budget(deadline)
        part = os.pread(fd, min(256 * 1024, size - offset), offset)
        _require(part)
        offset += len(part)
        yield part
    _require(_file_stamp(os.fstat(fd)) == expected)
    _budget(deadline)


def _sqlite_digest(fd, stamp, limit, deadline):
    digest = hashlib.sha256()
    for chunk in _sqlite_chunks(fd, stamp, limit, deadline):
        digest.update(chunk)
    return digest.digest()


def _open(stack, name, flags, parent=None):
    fd = os.open(name, flags, dir_fd=parent)
    stack.callback(os.close, fd)
    return fd


def _absolute(stack, path, deadline, *, mounted=False):
    ancestor = _PATH | os.O_DIRECTORY
    with ExitStack() as parents:
        fd = _open(parents, "/", ancestor)
        for part in path.parts[1:-1]:
            _budget(deadline)
            fd = _open(parents, part, ancestor, fd)
        leaf = _open(stack, path.name, _DIR, fd)
        if mounted:
            _require(_mount(leaf) != _mount(fd))
        return leaf


def _inside(stack, parent, name, flags, mount, *, optional=False):
    try:
        fd = _open(stack, name, flags, parent)
    except FileNotFoundError:
        if optional:
            return None
        raise
    _require(_mount(fd) == mount)
    return fd


def _read(fd, maximum):
    with os.fdopen(os.dup(fd), "rb") as stream:
        return stream.read(maximum)


def _artifact(stack, directory, name, mount, *, optional=False):
    pin_fd = _inside(stack, directory, name, _PATH, mount, optional=optional)
    if pin_fd is None:
        return None, None
    before = _file_stamp(os.fstat(pin_fd))
    # Inspect the type before obtaining a read handle; follow only our own
    # kernel descriptor, never a replacement path or a special file.
    fd = _open(stack, f"/proc/self/fd/{pin_fd}", _READ)
    _require(_mount(fd) == mount and _file_stamp(os.fstat(fd)) == before)
    return fd, before


def _directory(stack, parent, name, mount, *, optional=False):
    fd = _inside(stack, parent, name, _DIR, mount, optional=optional)
    return (None, None) if fd is None else (fd, _stamp(os.fstat(fd), directory=True))


def _log_stamp(info, *, directory):
    return *_stamp(info, directory=directory), info.st_gid, info.st_nlink


def _pin_stock_log(stack, store, mount, deadline):
    _budget(deadline)
    directory = _inside(stack, store, _STOCK_LOG[0], _DIR, mount, optional=True)
    if directory is None:
        return None, None
    log = directory, _log_stamp(os.fstat(directory), directory=True)
    file = _inside(stack, directory, _STOCK_LOG[1], _PATH, mount, optional=True)
    return log, None if file is None else (
        file,
        _log_stamp(os.fstat(file), directory=False),
    )


def _companions(directory, mount, deadline, *, stock_log=None):
    # Keep the whole native store rooted in place. Record bounded metadata
    # for companion entries, without reading blobs, logs or credentials.
    count = 0
    digest = hashlib.sha256()
    expected = {}
    if stock_log is not None:
        expected = dict(zip((_STOCK_LOG[:1], _STOCK_LOG), stock_log, strict=True))
    allow_log_drift = stock_log is not None and all(
        pin is not None for pin in stock_log
    )

    def walk(fd, path):
        nonlocal count
        _require(len(path) <= 24)
        names = []
        with os.scandir(fd) as entries:
            for entry in entries:
                _budget(deadline)
                count += 1
                _require(count <= _MAX_ENTRIES)
                names.append(entry.name)
        for name in sorted(names):
            _budget(deadline)
            if not path and name in _SQLITE:
                # The exact SQLite files have independent descriptor pins.
                # Keep their admission/creation rule out of companion data.
                continue
            with ExitStack() as stack:
                child = _inside(stack, fd, name, _PATH, mount)
                info = os.fstat(child)
                key = (*path, name)
                is_directory = stat.S_ISDIR(info.st_mode)
                volatile = False
                if key in expected:
                    pin = expected.pop(key)
                    _require(pin is not None)
                    original, identity = pin
                    _require(
                        _mount(original) == mount
                        and _log_stamp(os.fstat(original), directory=is_directory)
                        == identity
                        and _log_stamp(info, directory=is_directory) == identity
                    )
                    volatile = allow_log_drift
                if is_directory:
                    stamp = (
                        *_stamp(info, directory=True),
                        info.st_mtime_ns,
                        info.st_ctime_ns,
                    )
                    nested, identity = _directory(stack, fd, name, mount)
                    _require(identity == stamp[:3])
                    walk(nested, key)
                    if volatile:
                        # Allow metadata drift between snapshots, not a changing
                        # directory topology while this snapshot is enumerated.
                        now = os.fstat(nested)
                        _require(
                            (info.st_size, info.st_mtime_ns, info.st_ctime_ns)
                            == (now.st_size, now.st_mtime_ns, now.st_ctime_ns)
                        )
                else:
                    stamp = _file_stamp(info)
                if volatile:
                    # Preserve the namespace-neutral identity in the shared
                    # digest; ownership and mount are checked locally above.
                    stamp = stamp[:3]
                digest.update(
                    repr((key, stamp)).encode("ascii", "backslashreplace") + b"\n"
                )

    walk(directory, ())
    _require(all(pin is None for pin in expected.values()))
    if stock_log is not None:
        # Recheck the exact names after walking the topology, including absence.
        with ExitStack() as stack:
            current = _pin_stock_log(stack, directory, mount, deadline)
            _require(
                all(
                    (None if item is None else item[1])
                    == (None if pin is None else pin[1])
                    for item, pin in zip(current, stock_log, strict=True)
                )
            )
    return digest.digest()


def _service_state(stack, directory, mount, deadline):
    service, identity = _directory(stack, directory, "opencode", mount, optional=True)
    if service is not None:
        with os.scandir(service) as entries:
            for count, item in enumerate(entries, 1):
                _budget(deadline)
                _require(count <= 512 and _SERVICE.fullmatch(item.name) is None)
    return identity


@dataclass(frozen=True, slots=True, repr=False)
class PreparedEvidence:
    roots: tuple
    profile: tuple
    database: tuple
    wal: tuple | None
    shm: tuple | None
    store: bytes

    @property
    def sqlite_stamps(self):
        return self.database, self.wal, self.shm


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _SQLiteContent:
    """Process-local proof bound to the original pinned file descriptors."""

    pins: "_Pins"
    digests: tuple


def _snapshot_sqlite(pins, deadline):
    digests = tuple(
        None if fd is None else _sqlite_digest(fd, stamp, limit, deadline)
        for fd, stamp, limit in zip(
            pins.sqlite, pins.evidence.sqlite_stamps, _SQLITE_LIMITS, strict=True
        )
    )
    pins.check(deadline)
    return _SQLiteContent(pins, digests)


@dataclass(frozen=True, slots=True, repr=False)
class NativeSendReview:
    root: str
    provider_id: str
    model_id: str

    def __post_init__(self):
        _require(
            type(self.root) is str
            and re.fullmatch(r"ses[A-Za-z0-9_-]{1,125}", self.root)
            and all(
                type(value) is str
                and re.fullmatch(r"[A-Za-z0-9@][A-Za-z0-9@._:/+-]{0,127}", value)
                for value in (self.provider_id, self.model_id)
            )
        )


@dataclass(frozen=True, slots=True, repr=False)
class TerminalIntent:
    """The host's one reviewed root for Terminal, with no spawn authority."""

    root: str

    def __post_init__(self):
        _require(
            type(self.root) is str
            and re.fullmatch(r"ses[A-Za-z0-9_-]{1,125}", self.root)
        )


@dataclass(frozen=True, slots=True, repr=False)
class PreparedScope:
    run: tuple[str, str, str, str]
    seal: bytes
    cwd: str
    home: str
    evidence: PreparedEvidence
    native_send_review: NativeSendReview | None = None
    terminal_intent: TerminalIntent | None = None


class _Pins:
    def __init__(self, stack, cwd, home, deadline, *, guest, stock_log):
        project, volume = _locations(cwd, home, guest=guest)
        self._paths = cwd, home
        self._guest = guest
        self.cwd = _absolute(stack, project, deadline, mounted=guest)
        home_fd = self.home = _absolute(stack, volume, deadline, mounted=guest)
        home_stamp = _stamp(os.fstat(home_fd), directory=True)
        project_stamp = _stamp(os.fstat(self.cwd), directory=True)
        _require(home_stamp[:2] != project_stamp[:2])
        mount = _mount(home_fd)
        self._mounts = _mount(self.cwd), mount
        _require(not guest or self._mounts[0] != mount)
        config, a = _directory(stack, home_fd, ".config", mount)
        config, b = _directory(stack, config, "opencode", mount)
        local, c = _directory(stack, home_fd, ".local", mount)
        data, d = _directory(stack, local, "share", mount)
        store, e = _directory(stack, data, "opencode", mount)
        self.store = store
        state, f = _directory(stack, local, "state", mount)
        _, g = _directory(stack, home_fd, ".cache", mount)
        service = _service_state(stack, state, mount, deadline)
        profile, prepared = _artifact(stack, config, _PROFILE, mount)
        raw = _read(profile, _MAX_CONFIG + 1)
        _require(
            0 < len(raw) <= _MAX_CONFIG and _file_stamp(os.fstat(profile)) == prepared
        )
        prepared = (*prepared, hashlib.sha256(raw).digest())
        database, main = _artifact(stack, store, _DB, mount)
        _require(main[3] >= 100 and _read(database, 16) == b"SQLite format 3\0")
        wal_fd, wal = _artifact(stack, store, _DB + "-wal", mount, optional=True)
        shm_fd, shm = _artifact(stack, store, _DB + "-shm", mount, optional=True)
        self.sqlite = database, wal_fd, shm_fd
        rollback, _ = _artifact(stack, store, _DB + "-journal", mount, optional=True)
        _require(rollback is None and (wal is None) == (shm is None))
        self._stock_log = (
            _pin_stock_log(stack, store, mount, deadline)
            if stock_log is None
            else stock_log
        )
        self.evidence = PreparedEvidence(
            (project_stamp, home_stamp, a, b, c, d, e, f, g, service),
            prepared,
            main,
            wal,
            shm,
            self.companions(store, deadline),
        )
        _budget(deadline)

    def companions(self, store, deadline):
        return _companions(store, self._mounts[1], deadline, stock_log=self._stock_log)

    def reopen(self, *, deadline):
        return pin(
            *self._paths,
            deadline=deadline,
            guest=self._guest,
            _stock_log=self._stock_log,
        )

    def check(self, deadline):
        with self.reopen(deadline=deadline) as current:
            _require(
                self._mounts == current._mounts and self.evidence == current.evidence
            )

    def check_roots(self, deadline):
        """Check original directory identity without choosing a new store."""
        with ExitStack() as stack:
            cwd, home = _locations(*self._paths, guest=self._guest)
            for path, stamp, mount in zip(
                (cwd, home), self.evidence.roots[:2], self._mounts, strict=True
            ):
                fd = _absolute(stack, path, deadline, mounted=self._guest)
                _require(
                    _stamp(os.fstat(fd), directory=True) == stamp
                    and _mount(fd) == mount
                )
            for index, name in ((4, ".local"), (5, "share"), (6, "opencode")):
                fd, observed = _directory(stack, fd, name, mount)
                _require(observed == self.evidence.roots[index])
        _budget(deadline)


@contextmanager
def pin(cwd, home, *, deadline, guest=False, _stock_log=None):
    """Keep the original roots and selected read-only artifact descriptors."""
    with ExitStack() as stack:
        try:
            held = _Pins(stack, cwd, home, deadline, guest=guest, stock_log=_stock_log)
        except (OSError, ValueError, OverflowError):
            raise PreparedProfileError() from None
        yield held


def _read_proc(pid, name):
    with open(f"/proc/{pid}/{name}", "rb") as stream:
        raw = stream.read(4097)
    _require(len(raw) <= 4096)
    return raw


def _exclusive_resident(child=None):
    """Only the fixed passive workload may coexist with the original exec."""
    caller = os.getpid()
    _require(
        caller > 1
        and os.path.samestat(os.stat("/proc/self/ns/pid"), os.stat("/proc/1/ns/pid"))
    )
    expected = {1, caller}
    if child is not None:
        _require(type(child) is int and child > 1 and child != caller)
        expected.add(child)
    pids = set()
    with os.scandir("/proc") as entries:
        for entry in entries:
            if entry.name.isascii() and entry.name.isdecimal():
                pids.add(int(entry.name))
                _require(len(pids) <= len(expected) + 1)
    _require(expected <= pids)
    idle = b"/bin/sleep\0infinity\0"
    init = b"/run/podman-init\0--\0/bin/sh\0-c\0exec /bin/sleep infinity\0"
    remainder = pids - expected
    if not remainder:
        _require(_read_proc(1, "cmdline") == idle)
        return
    (sleeper,) = remainder
    _require(
        _read_proc(1, "cmdline") == init
        and _read_proc(sleeper, "cmdline") == idle
        and re.findall(rb"^PPid:\s*(\d+)$", _read_proc(sleeper, "status"), re.MULTILINE)
        == [b"1"]
    )


def _canonical_location(stack, held, deadline):
    """Observe the original guest's canonical cwd and all its ancestors."""
    _budget(deadline)
    project, home = _locations(*held._paths, guest=True)
    _require(held._guest is True and max(len(project.parts), len(home.parts)) <= 64)
    namespace = os.fstat(_open(stack, "/proc/self/ns/mnt", _READ))
    _require(os.path.samestat(namespace, os.stat("/proc/1/ns/mnt")))
    root = _open(stack, "/", _DIR)
    init_root = _open(stack, "/proc/1/root", os.O_PATH | os.O_CLOEXEC | os.O_DIRECTORY)
    root_mount = _mount(root)
    _require(
        os.path.samestat(os.fstat(root), os.fstat(init_root))
        and root_mount == _mount(init_root)
    )
    chain = [(root, root_mount)]
    for path in (*reversed(project.parents), project)[1:]:
        _budget(deadline)
        parent, parent_mount = chain[-1]
        fd = _open(stack, path.name, _DIR, parent)
        mount = _mount(fd)
        _require((mount != parent_mount) == (path in (home, project)))
        if path == home:
            _require(mount == held._mounts[1])
        chain.append((fd, mount))
    private_home = _absolute(stack, home, deadline, mounted=True)
    for path, fd, adopted, mount in zip(
        held._paths,
        (chain[-1][0], private_home),
        (held.cwd, held.home),
        held._mounts,
        strict=True,
    ):
        _require(
            os.path.samestat(os.fstat(fd), os.fstat(adopted))
            and _mount(fd) == mount
            and os.readlink(f"/proc/self/fd/{fd}") == path
        )
    # Changes to entries in an ancestor do not change its path identity.
    evidence = []
    for fd, mount in chain:
        _budget(deadline)
        info = os.fstat(fd)
        evidence.append(
            (info.st_dev, info.st_ino, mount, info.st_mode, info.st_uid, info.st_gid)
        )
    _budget(deadline)
    return (namespace.st_dev, namespace.st_ino, tuple(evidence)), chain


def _markerless_stamp(chain, deadline):
    """Optional corroboration on the live canonical descriptors; no VCS lookup."""
    stamps = []
    try:
        for fd, _ in chain:
            _budget(deadline)
            for name in (".git", ".hg"):
                try:
                    os.stat(name, dir_fd=fd, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                return None
            info = os.fstat(fd)
            stamps.append((info.st_ctime_ns, info.st_mtime_ns))
        _budget(deadline)
    except (OSError, PreparedProfileError):
        return None
    return tuple(stamps)


@contextmanager
def _adopt_pins(authority, scope, *, deadline, verify_location=False):
    """Keep the original guest pins through a separately authorized spawn."""
    _require(type(authority) is GuestAuthority and type(scope) is PreparedScope)
    _require(not authority._events(deadline))
    claim = object()
    _require(authority.__dict__.setdefault("_prepared_claim", claim) is claim)
    with ExitStack() as stack:
        try:
            _require(authority._sequence == 1 and authority._seal == scope.seal)
            held = stack.enter_context(
                pin(scope.cwd, scope.home, deadline=deadline, guest=True)
            )
            _require(held.evidence == scope.evidence)
            _exclusive_resident()
            # Keep the first namespace and directory descriptors live while
            # the original host independently rechecks its spawn authority.
            with ExitStack() as location:
                if verify_location:
                    before, _ = _canonical_location(location, held, deadline)
                # Review does not seal guest startup inputs or exclude
                # competing creators. It cannot authorize this spawn.
                _require(scope.terminal_intent is None)
                _require(authority.before_spawn(deadline=deadline))
                held.check(deadline)
                _exclusive_resident()
                if verify_location:
                    after, _ = _canonical_location(location, held, deadline)
                    _require(after == before)
                _require(not authority._events(deadline))
        except (KeyboardInterrupt, Exception):
            authority._lost = True
            raise PreparedProfileError() from None
        yield held


def _selectors(scope):
    return {
        "HOME": scope.home,
        "PWD": scope.cwd,
        "XDG_CONFIG_HOME": scope.home + "/.config",
        "XDG_DATA_HOME": scope.home + "/.local/share",
        "XDG_STATE_HOME": scope.home + "/.local/state",
        "XDG_CACHE_HOME": scope.home + "/.cache",
        "OPENCODE_CONFIG": scope.home + "/.config/opencode/" + _PROFILE,
        "OPENCODE_DB": _DB,
    }


@contextmanager
def adopt(authority, scope, *, deadline):
    """Join host facts to guest pins without mutating or opening the store."""
    with _adopt_pins(authority, scope, deadline=deadline) as held:
        yield held.cwd, _selectors(scope)

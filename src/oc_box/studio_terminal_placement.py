"""Read-only corroboration of stock Terminal mounts, devices and daemon paths."""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from hashlib import sha256
import os
import re
import stat
from threading import current_thread

if __package__:
    from . import studio_terminal_shell_view as shell_view
    from . import studio_terminal_size as size
    from . import web_studio_guest_terminal_authority as authority
    from . import web_studio_guest_terminal_exit as terminal
    from . import web_studio_guest_terminal_sibling as sibling
else:
    import studio_terminal_shell_view as shell_view
    import studio_terminal_size as size
    import web_studio_guest_terminal_authority as authority
    import web_studio_guest_terminal_exit as terminal
    import web_studio_guest_terminal_sibling as sibling


_PATH = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
_DIR = _PATH | os.O_DIRECTORY
_RUN = re.compile(
    rb"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
)
_RUNTIME_ROOT = b".local/state/opencode/pty"
_PTMX = os.makedev(5, 2)
_TMPFS = 0x01021994


class TerminalPlacementError(ValueError):
    def __init__(self):
        super().__init__("The stock Studio Terminal placement could not be verified.")


def _require(ok):
    if not ok:
        raise TerminalPlacementError()


@dataclass(frozen=True, slots=True, repr=False)
class _IssuerTerminalMounts:
    """Borrowed descriptors from the same already authenticated placement.

    ``devpts`` must be the issuer's fresh private instance and ``tmp`` its
    private scratch, not descriptors discovered by a workspace client.
    The issuer owns the descriptors through this observer's lifetime.
    """

    local: sibling._LocalSibling
    tmp: int
    dev: int
    devpts: int


def _mounts(table, root, home, home_mount):
    """The fixed stock targets and an unchanged home-backed registration tree."""
    linux = authority.linux
    _require(linux._exact_mount(table, b"/")[0] == root)
    _require(linux._exact_mount(table, home)[0] == home_mount)
    registration = home + b"/" + _RUNTIME_ROOT
    _require(
        not any(
            entry == registration or entry.startswith(registration + b"/")
            for entry in table
        )
    )

    selected = []
    devices = set()
    for path, parent, fs, options in (
        (b"/tmp", root, b"tmpfs", {b"rw", b"nosuid", b"nodev", b"noexec"}),
        (b"/dev", root, b"tmpfs", {b"rw", b"nosuid"}),
        (b"/dev/pts", None, b"devpts", {b"rw", b"nosuid", b"noexec"}),
    ):
        if path == b"/dev/pts":
            parent = selected[-1]
        ident, _, row = linux._exact_mount(table, path, parent=parent)
        fields = row.split(b" ")
        separator = fields.index(b"-", 6)
        _require(
            fields[3] == b"/"
            and not fields[6:separator]
            and options <= set(fields[5].split(b","))
            and fields[separator + 1] == fs
            and b"rw" in fields[separator + 3].split(b",")
            and fields[2] not in devices
        )
        if path != b"/tmp":
            _require(b"nodev" not in fields[5].split(b","))
        selected.append(ident)
        devices.add(fields[2])

    for prefix in (b"/tmp/", b"/dev/pts/", b"/dev/ptmx/"):
        _require(not any(name.startswith(prefix) for name in table))
    _require(b"/dev/ptmx" not in table)
    # A second mount of one of these superblocks defeats a local private
    # placement claim even if the alternate path is outside /tmp or /dev.
    _require(
        sum(
            row.split(b" ")[2] in devices
            for rows in table.values()
            for _, _, row in rows
        )
        == len(selected)
    )
    return tuple(selected)


def _path(pins, directory, name, *, mount=False, flags=_DIR):
    open_path = authority.linux._pin_mount if mount else authority.linux._openat2
    return authority.linux._keep(pins, open_path(directory, name, flags))


def _mode(fd, kind, mode, uid):
    info = os.fstat(fd)
    _require(
        kind(info.st_mode)
        and stat.S_IMODE(info.st_mode) == mode
        and info.st_uid == uid
        and not os.get_inheritable(fd)
    )
    return info


def _socket_name(home, run):
    directory = home + b"/" + _RUNTIME_ROOT + b"/" + run
    return sha256(directory).hexdigest()[:32].encode("ascii") + b".sock"


def _daemon_run(raw, home):
    binary = os.fsencode("/" + shell_view._DAEMON)
    argv = raw.split(b"\0")
    _require(
        len(argv) == 7
        and argv[:5]
        == [binary, b"daemon", b"--runtime-dir", home + b"/" + _RUNTIME_ROOT, b"--name"]
        and _RUN.fullmatch(argv[5])
        and not argv[6]
    )
    return argv[5]


class _TerminalPlacement:
    """One original sibling view; no path creation, device open, or socket dial."""

    def __init__(self, pins, view, issuer, deadline):
        _require(
            type(view) is shell_view._ShellView
            and type(issuer) is _IssuerTerminalMounts
            and type(issuer.local) is sibling._LocalSibling
        )
        self._view, self._issuer, self._local = view, issuer, issuer.local
        self._pins = pins
        self._owner = os.getpid(), current_thread()
        self._live = True
        self._home = os.fsencode(self._local._profile._paths[1])
        self._devices = tuple(
            self._duplicate(pins, fd) for fd in (issuer.tmp, issuer.dev, issuer.devpts)
        )
        self._daemon = self._observed = None
        self.check(deadline=deadline)

    @staticmethod
    def _duplicate(pins, fd):
        _require(type(fd) is int and fd >= 3 and not os.get_inheritable(fd))
        return authority.linux._keep(pins, os.dup(fd))

    def check(self, *, deadline):
        """Check positively supplied tmpfs/devpts and its fixed ptmx link."""
        try:
            self._check(deadline)
        except (OSError, ValueError, OverflowError):
            self._live = False
            raise TerminalPlacementError() from None
        return self

    def _check(self, deadline):
        local, view = self._local, self._view
        _require(
            self._live
            and self._owner == (os.getpid(), current_thread())
            and local._profile is view._profile
            and authority._same_mount(local._root, view._root)
            and local.current(deadline=deadline) is local
            and view.check_placed(deadline=deadline) is view
        )
        with ExitStack() as pins:
            tmp = _path(pins, local._root, b"tmp", mount=True)
            dev = _path(pins, local._root, b"dev", mount=True)
            pts = _path(pins, dev, b"pts", mount=True)
            found = tmp, dev, pts
            for current, original, issuer in zip(
                found,
                self._devices,
                (self._issuer.tmp, self._issuer.dev, self._issuer.devpts),
                strict=True,
            ):
                _require(
                    not os.get_inheritable(issuer)
                    and authority._same_mount(current, original)
                    and authority._same_mount(current, issuer)
                )
            size._fs(tmp, _TMPFS)
            size._fs(dev, _TMPFS)
            size._fs(pts, size._DEVPTS)
            _require(
                tuple(authority.prepared._mount(fd) for fd in found)
                == _mounts(
                    authority._mount_table(local._task),
                    authority.prepared._mount(local._root),
                    self._home,
                    authority.prepared._mount(local._profile.home),
                )
                and os.readlink("ptmx", dir_fd=dev) == "pts/ptmx"
            )
            ptmx = _path(pins, pts, b"ptmx", flags=_PATH)
            info = os.fstat(ptmx)
            _require(
                stat.S_ISCHR(info.st_mode)
                and info.st_rdev == _PTMX
                and stat.S_IMODE(info.st_mode) == 0o666
                and authority.prepared._mount(ptmx) == authority.prepared._mount(pts)
                and os.readlink("ptmx", dir_fd=dev) == "pts/ptmx"
            )
        _require(local.current(deadline=deadline) is local)

    def _daemon_paths(self, pins, daemon, deadline):
        authority._budget(deadline)
        local = self._local
        task = _path(pins, local._proc, str(daemon.pid).encode("ascii"))
        _require(
            os.path.samestat(daemon._exe, os.stat("exe", dir_fd=task))
            and not any(
                field.startswith(b"OPENCODE_PTY_SOCKET_DIR=")
                for field in authority.linux._proc_read(task, b"environ", 4096).split(
                    b"\0"
                )
            )
        )
        run = _daemon_run(
            authority.linux._proc_read(task, b"cmdline", 4096), self._home
        )
        registry = _path(pins, local._profile.home, _RUNTIME_ROOT + b"/" + run)
        uid = os.geteuid()
        _mode(registry, stat.S_ISDIR, 0o700, uid)
        registration = _path(pins, registry, b"service.json", flags=_PATH)
        info = _mode(registration, stat.S_ISREG, 0o600, uid)
        _require(info.st_nlink == 1 and 0 < info.st_size <= 4096)
        sockets = _path(pins, self._devices[0], f"opencode-pty-{uid}".encode())
        _mode(sockets, stat.S_ISDIR, 0o700, uid)
        endpoint = _path(pins, sockets, _socket_name(self._home, run), flags=_PATH)
        _require(_mode(endpoint, stat.S_ISSOCK, 0o600, uid).st_nlink == 1)
        return registry, registration, sockets, endpoint

    def check_daemon(self, daemon, *, deadline):
        """Check placement of registration and socket names, not peer identity.

        Reading the authentication token or connecting to the pathname is
        outside this verifier. The stock daemon protocol and the existing
        native peer/process checks remain separate evidence.
        """
        try:
            _require(
                type(daemon) is terminal._Process
                and (self._daemon is None or self._daemon is daemon)
            )
            self.check(deadline=deadline)
            self._view.check_selected_daemon(daemon, deadline=deadline)
            with ExitStack() as pins:
                observed = self._daemon_paths(pins, daemon, deadline)
                daemon.current()
                self.check(deadline=deadline)
                with ExitStack() as reread:
                    current = self._daemon_paths(reread, daemon, deadline)
                    _require(
                        all(
                            authority._same_mount(a, b)
                            for a, b in zip(observed, current, strict=True)
                        )
                    )
                    if self._observed is not None:
                        _require(
                            all(
                                authority._same_mount(a, b)
                                for a, b in zip(self._observed, current, strict=True)
                            )
                        )
                daemon.current()
                if self._observed is None:
                    self._pins.enter_context(pins.pop_all())
                    self._daemon, self._observed = daemon, observed
            return self
        except (OSError, ValueError, OverflowError):
            self._live = False
            raise TerminalPlacementError() from None

    def check_pty(self, daemon, shell, *, deadline):
        """Match the original shell's three stdio descriptors to one slave."""
        try:
            _require(
                type(daemon) is type(shell) is terminal._Process
                and shell._stamp[:2] == (daemon.pid, shell.pid)
            )
            self.check_daemon(daemon, deadline=deadline)
            shell.current()
            with ExitStack() as pins:
                task = _path(pins, self._local._proc, str(shell.pid).encode("ascii"))
                fds = _path(pins, task, b"fd")
                root = authority._open(
                    pins, "root", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC, task
                )
                _require(authority._same_mount(root, self._local._root))
                link = os.readlink("0", dir_fd=fds)
                name = size._SLAVE.fullmatch(link)
                _require(name is not None)
                slave = _path(
                    pins, self._devices[2], name[1].encode("ascii"), flags=_PATH
                )
                selected = os.fstat(slave)
                _require(
                    stat.S_ISCHR(selected.st_mode)
                    and selected.st_rdev == shell._stamp[2] & 0xFFFFFFFF
                    and all(
                        os.readlink(str(number), dir_fd=fds) == link
                        and authority._same_mount(
                            slave,
                            authority._open(
                                pins, str(number), os.O_PATH | os.O_CLOEXEC, fds
                            ),
                        )
                        for number in range(3)
                    )
                )
            shell.current()
            daemon.current()
            self.check(deadline=deadline)
            return self
        except (OSError, ValueError, OverflowError):
            self._live = False
            raise TerminalPlacementError() from None


@contextmanager
def observe_terminal_placement(view, issuer, *, deadline):
    """Check stock mount selections beneath the already admitted sibling.

    The runtime registration must stay on the adopted home mount. A design
    that isolates its state/pty tree with a separate mount needs a separate
    original-mount admission decision; _LocalSibling does not permit it.
    """
    with ExitStack() as pins:
        try:
            observer = _TerminalPlacement(pins, view, issuer, deadline)
        except (OSError, ValueError, OverflowError):
            raise TerminalPlacementError() from None
        try:
            yield observer
        finally:
            observer._live = False

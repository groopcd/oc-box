"""Local process and backing readbacks for the protected Terminal supervisor."""

from contextlib import ExitStack, contextmanager
import os
import re
import signal
from threading import current_thread
from time import monotonic, sleep

if __package__:
    from . import web_studio_guest_terminal_authority as authority
    from . import web_studio_guest_prepared_profile as prepared
    from . import web_studio_guest_terminal_exit as terminal
else:
    import web_studio_guest_terminal_authority as authority
    import web_studio_guest_prepared_profile as prepared
    import web_studio_guest_terminal_exit as terminal

_require = authority._require
_DIR = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_NS = os.O_RDONLY | os.O_CLOEXEC


class _LocalSibling:
    """A local PID-1 view of an independently admitted, parked sibling."""

    def __init__(self, resources, profile, *, deadline):
        _require(type(profile) is prepared._Pins and profile._guest is True)
        _require(os.getpid() == 1)
        self._profile = profile
        self._owner = current_thread()
        self._live = True
        self._daemon_reap = None
        self._root = authority._open(resources, "/", _DIR)
        self._proc = authority._open(resources, "proc", _DIR, self._root)
        self._task = authority._open(resources, "1", _DIR, self._proc)
        self._pid = authority._open(resources, "ns/pid", _NS, self._task)
        self._mount = authority._open(resources, "ns/mnt", _NS, self._task)
        self._backing = (self._root, profile.cwd, profile.home)
        acl = authority._mount_table(self._task)
        self._paths = prepared._locations(*profile._paths, guest=True)
        self._location = self._location_current(resources, acl, deadline)
        self.census(deadline=deadline)

    def _location_current(self, resources, mounts, deadline):
        found, access = authority._root_mounts(
            resources, self._root, mounts, self._paths, deadline
        )
        _require(
            all(
                authority._same_mount(expected, actual)
                for expected, actual in zip(self._backing, found, strict=True)
            )
        )
        return tuple(prepared._mount(fd) for fd in found), access

    def current(self, *, deadline):
        prepared._budget(deadline)
        _require(self._live and self._owner is current_thread() and os.getpid() == 1)
        checks = authority._mount_table(self._task)
        with ExitStack() as resources:
            root = authority._open(resources, "/", _DIR)
            proc = authority._private_proc(resources, root, self._pid, checks)
            _require(
                authority._same_mount(root, self._root)
                and authority._same_mount(proc, self._proc)
                and os.path.samestat(
                    os.fstat(self._mount), os.stat("/proc/self/ns/mnt")
                )
                and self._location_current(resources, checks, deadline)
                == self._location
            )
        self._profile.check_roots(deadline)
        return self

    def census(self, *children, deadline):
        """Only this PID-1 supervisor and the exact named children may be live."""
        self.current(deadline=deadline)
        _require(
            len(children) <= 3
            and all(type(pid) is int and 1 < pid <= 2**31 - 1 for pid in children)
            and len(set(children)) == len(children)
        )
        expected = {1, *children}
        with os.scandir(self._proc) as members:
            actual = set()
            for item in members:
                prepared._budget(deadline)
                if re.fullmatch(r"[1-9][0-9]{0,9}", item.name):
                    actual.add(int(item.name))
                    _require(actual <= expected)
        _require(actual == expected)
        self.current(deadline=deadline)
        return self

    def reap_adopted_daemon(self, daemon, native, monitor, *, deadline):
        """Consume the original daemon wait once across retirement rechecks."""
        self.current(deadline=deadline)
        _require(
            type(daemon) is terminal._Process
            and type(native) is terminal._Process
            and type(monitor) is terminal.GuestNativeRetirement
            and daemon._stamp[0] == native.pid
            and monitor._pid == native.pid
            and monitor.input_closed
            and monitor.exit_code == 0
            and signal.getsignal(signal.SIGCHLD) is signal.SIG_DFL
        )
        native.reaped()
        if self._daemon_reap is not None:
            held_daemon, held_native, held_monitor = self._daemon_reap
            _require(
                daemon is held_daemon
                and native is held_native
                and monitor is held_monitor
            )
            daemon.reaped()
            self.census(deadline=deadline)
            return
        if daemon.gone():
            daemon.reaped()
            self.census(deadline=deadline)
            self._daemon_reap = daemon, native, monitor
            return
        while True:
            self.current(deadline=deadline)
            old = os.waitid(
                os.P_PIDFD, daemon._pidfd, os.WEXITED | os.WNOHANG | os.WNOWAIT
            )
            if old is not None:
                _require(
                    old.si_pid == daemon.pid
                    and old.si_code in (os.CLD_EXITED, os.CLD_KILLED, os.CLD_DUMPED)
                    and daemon._exited()
                )
                _require(os.waitid(os.P_PIDFD, daemon._pidfd, os.WEXITED) == old)
                daemon.reaped()
                self.census(deadline=deadline)
                self._daemon_reap = daemon, native, monitor
                return
            sleep(min(0.02, max(0, deadline - monotonic())))


@contextmanager
def pin_local_sibling(profile, *, deadline):
    """Join local prepared pins to the already enforced private PID-1 view.

    The engine must independently prove sibling placement, original backing,
    mount and kernel restrictions before starting this supervisor. This
    observer cannot admit the engine placement or a competing creator.
    """
    with ExitStack() as held:
        try:
            selected = _LocalSibling(held, profile, deadline=deadline)
        except (OSError, ValueError, OverflowError):
            raise authority.TerminalAuthorityError() from None
        try:
            yield selected
        finally:
            selected._live = False

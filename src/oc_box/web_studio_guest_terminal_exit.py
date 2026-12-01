"""Unserved process custody for the one Studio-created stock terminal.

The prepared resident may pin before the first approved create, and capture
the exact ``NativeAttempt.terminal.pty_pid`` from verified create readback
before starting the attachment helper. A capture is never retried. After
draining ingress and reaping the terminal helper, the caller must separately
verify that attachment's actual native ``exited(0)`` event. A helper exit code
or EOF cannot supply that event.

``check_only_daemon`` checks the guest process boundary. It does not show
that the stock daemon has no other registered work or bind a later global
shutdown to the idle daemon. No API dispatch or retirement grant is here.
"""

from contextlib import contextmanager, ExitStack
import os
import select
import stat

if __package__:
    from . import web_studio_guest_prepared_profile as prepared
    from .web_studio_guest_native_startup import NativeIdentity
else:
    import web_studio_guest_prepared_profile as prepared
    from web_studio_guest_native_startup import NativeIdentity


_DAEMON_SHA256 = "3a781ac5ff8bc189d229149f73a9555c82d4bc8a27c7642240859411cc5f0049"
_DAEMON_LIMIT = 64 * 1024 * 1024
_require = prepared._require


def _processes(deadline):
    pids = set()
    with os.scandir("/proc") as entries:
        for item in entries:
            prepared._budget(deadline)
            if item.name.isascii() and item.name.isdecimal():
                pids.add(int(item.name))
                # PID 1, optional passive sleeper, supervisor, native server,
                # and the single terminal's daemon and shell.
                _require(len(pids) <= 6)
    return pids


class _Process:
    def __init__(self, resources, pid):
        _require(type(pid) is int and 1 < pid <= 2**31 - 1)
        path = self._path = f"/proc/{pid}"
        self.pid = pid
        self._pidfd = os.pidfd_open(pid)
        resources.callback(os.close, self._pidfd)
        self._poller = select.poll()
        self._poller.register(self._pidfd, select.POLLIN)
        self._stamp = self._read_stamp()
        # Follow only the live task's kernel executable link.
        exe = self._executable = prepared._open(
            resources, path + "/exe", os.O_PATH | os.O_CLOEXEC
        )
        self._exe = os.fstat(exe)
        _require(stat.S_ISREG(self._exe.st_mode))
        self.current()

    def _exited(self):
        events = self._poller.poll(0)
        if not events:
            return False
        # POLLHUP is also reported after the exact task is reaped.
        _require(
            len(events) == 1
            and events[0][0] == self._pidfd
            and events[0][1] & select.POLLIN
            and not events[0][1] & ~(select.POLLIN | select.POLLHUP)
        )
        return True

    def _read_stamp(self):
        prefix, separator, raw = prepared._read_proc(self.pid, "stat").rpartition(b") ")
        fields = raw.split()
        _require(
            separator
            and prefix.startswith(f"{self.pid} (".encode("ascii"))
            and len(fields) >= 20
            and fields[0] not in (b"Z", b"X", b"x")
        )
        owner = os.stat(self._path)
        _require(owner.st_uid == os.geteuid())
        namespaces = []
        for name in ("pid", "mnt"):
            ours = os.stat(f"/proc/self/ns/{name}")
            theirs = os.stat(f"{self._path}/ns/{name}")
            _require(os.path.samestat(ours, theirs))
            namespaces.append((ours.st_dev, ours.st_ino))
        # Parent, session leader, controlling terminal and kernel start time.
        return (*map(int, (fields[1], fields[3], fields[4], fields[19])), *namespaces)

    def current(self):
        _require(
            not self._exited()
            and self._read_stamp() == self._stamp
            and os.path.samestat(os.stat(self._path + "/exe"), self._exe)
            and not self._exited()
        )

    def reaped(self):
        _require(self._exited())
        try:
            os.stat(self._path, follow_symlinks=False)
        except (FileNotFoundError, ProcessLookupError):
            return
        # An exited but unreaped task and a reused PID both refuse.
        raise prepared.PreparedProfileError()

    def check_daemon_binary(self, deadline):
        self.current()
        fd = os.open(f"/proc/self/fd/{self._executable}", prepared._READ)
        try:
            before = prepared._file_stamp(os.fstat(fd))
            _require(before[:2] == (self._exe.st_dev, self._exe.st_ino))
            _require(0 < before[3] <= _DAEMON_LIMIT)
            actual = prepared._sqlite_digest(fd, before, _DAEMON_LIMIT, deadline)
            _require(actual.hex() == _DAEMON_SHA256)
        finally:
            os.close(fd)
        self.current()


class _FirstTerminal:
    def __init__(self, resources, native, native_fd, deadline):
        _require(type(native) is NativeIdentity and native.version == "2.4.1")
        prepared._budget(deadline)
        prepared._exclusive_resident(native.pid)
        self._baseline = _processes(deadline)
        self._resources = resources
        self._native = _Process(resources, native.pid)
        self._passive = tuple(
            _Process(resources, pid)
            for pid in self._baseline - {1, os.getpid(), native.pid}
        )
        _require(
            self._native._stamp[0] == os.getpid()
            and os.path.samestat(os.fstat(native_fd), self._native._exe)
        )
        prepared._exclusive_resident(native.pid)
        self._census(self._baseline, deadline)
        self._attempted = self._only_daemon = False
        self._shell = self._daemon = None

    def capture(self, shell_pid, *, deadline):
        """Bind the first approved PTY from the original native create reply."""
        _require(not self._attempted)
        self._attempted = True
        prepared._budget(deadline)
        shell = _Process(self._resources, shell_pid)
        parent, session, tty, *_ = shell._stamp
        _require(session == shell.pid and tty != 0 and shell.pid not in self._baseline)
        daemon = _Process(self._resources, parent)
        _require(
            daemon.pid not in self._baseline
            and daemon._stamp[:3] == (self._native.pid, daemon.pid, 0)
        )
        daemon.check_daemon_binary(deadline)
        self._census(self._baseline | {daemon.pid, shell.pid}, deadline)
        shell.current()
        daemon.current()
        self._shell, self._daemon = shell, daemon

    def _census(self, expected, deadline):
        self._native.current()
        for process in self._passive:
            process.current()
        _require(_processes(deadline) == expected)
        for process in self._passive:
            process.current()
        self._native.current()
        prepared._budget(deadline)

    def check_only_daemon(self, *, deadline):
        """Observe the original daemon as the only extra task after shell reap."""
        self._only_daemon = False
        prepared._budget(deadline)
        _require(self._shell is not None and self._daemon is not None)
        self._shell.reaped()
        self._daemon.current()
        self._census(self._baseline | {self._daemon.pid}, deadline)
        self._daemon.current()
        self._shell.reaped()
        prepared._budget(deadline)
        self._only_daemon = True

    def check_retired(self, *, deadline):
        """Check exact disappearance before the regular prepared history checks."""
        prepared._budget(deadline)
        _require(self._only_daemon)
        self._shell.reaped()
        self._daemon.reaped()
        self._census(self._baseline, deadline)
        prepared._exclusive_resident(self._native.pid)
        prepared._budget(deadline)


@contextmanager
def pin_before_create(native, native_fd, *, deadline):
    """Keep process pins alongside the original prepared owner's resources."""
    with ExitStack() as stack:
        yield _FirstTerminal(stack, native, native_fd, deadline)

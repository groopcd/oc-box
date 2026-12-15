"""Unserved process custody for the one Studio-created stock terminal.

The prepared resident may pin before the first approved create, and capture
the exact ``NativeAttempt.terminal.pty_pid`` from verified create readback
before starting the attachment helper. A capture is never retried. After
draining ingress and reaping the terminal helper, the caller must separately
verify that attachment's actual native ``exited(0)`` event. A helper exit code
or EOF cannot supply that event.

Only the normal owner EOF path may use this evidence. The stock daemon
loses its ownership connection on ordinary ``serve --stdio`` teardown.
Check its pinned PID independently after the exact native EOF and reap;
neither this helper nor the caller needs a daemon-wide shutdown request.
"""

from contextlib import contextmanager, ExitStack
import os
import re
import select
import stat
from time import sleep

if __package__:
    from . import web_studio_guest_prepared_profile as prepared
    from .web_studio_guest_native_retirement import GuestNativeRetirement
    from .web_studio_guest_native_startup import NativeIdentity, is_studio_version
else:
    import web_studio_guest_prepared_profile as prepared
    from web_studio_guest_native_retirement import GuestNativeRetirement
    from web_studio_guest_native_startup import NativeIdentity, is_studio_version


_DAEMON_SHA256 = "3a781ac5ff8bc189d229149f73a9555c82d4bc8a27c7642240859411cc5f0049"
_DAEMON_LIMIT = 64 * 1024 * 1024
_CAPTURE_PROCESS_LIMIT = 512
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


def _stat_fields(pid):
    prefix, separator, raw = prepared._read_proc(pid, "stat").rpartition(b") ")
    fields = raw.split()
    _require(
        separator
        and prefix.startswith(f"{pid} (".encode("ascii"))
        and len(fields) >= 20
    )
    return fields


def _capture_pids(deadline):
    pids = set()
    with os.scandir("/proc") as entries:
        for item in entries:
            prepared._budget(deadline)
            if item.name.isascii() and item.name.isdecimal():
                pids.add(int(item.name))
                _require(len(pids) <= _CAPTURE_PROCESS_LIMIT)
    return pids


def _capture_parentage(deadline):
    """Observe process groups, including children forked by any native thread."""
    pids = _capture_pids(deadline)
    graph = {}
    for pid in pids:
        prepared._budget(deadline)
        fields = _stat_fields(pid)
        # stat reports the parent's process ID (thread group), unlike a
        # single /proc/<leader>/task/<leader>/children listing.
        _require(re.fullmatch(rb"[0-9]{1,10}", fields[1]))
        _require(re.fullmatch(rb"[0-9]{1,20}", fields[19]))
        parent, start = int(fields[1]), int(fields[19])
        _require(
            parent != pid and (parent == 0 or parent in pids) and 0 < start < 2**64
        )
        graph[pid] = parent, start
    _require(_capture_pids(deadline) == pids)
    return graph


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
        fields = _stat_fields(self.pid)
        _require(fields[0] not in (b"Z", b"X", b"x"))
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

    def gone(self):
        if not self._exited():
            return False
        try:
            fields = _stat_fields(self.pid)
        except (FileNotFoundError, ProcessLookupError):
            return True
        # Expected wait state only for the original zombie, not PID reuse.
        _require(fields[0] in (b"Z", b"X", b"x") and int(fields[19]) == self._stamp[3])
        return False

    def reaped(self):
        _require(self.gone())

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
    def __init__(self, resources, native, native_fd, selected_root, deadline):
        _require(
            type(native) is NativeIdentity
            and is_studio_version(native.version)
            and type(selected_root) is str
            and re.fullmatch(r"ses[A-Za-z0-9_-]{1,125}", selected_root) is not None
        )
        self._identity = native
        self._selected_root = selected_root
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
        self._exit_attempted = self._normal_exit = False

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
        self._capture_graph(daemon, shell, deadline)
        daemon.check_daemon_binary(deadline)
        self._capture_graph(daemon, shell, deadline)
        self._shell, self._daemon = shell, daemon

    def _capture_graph(self, daemon, shell, deadline):
        # Only capture uses a subtree check. Unrelated relay processes may be
        # present while the browser is live; they grant no lifecycle authority.
        pinned = (self._native, *self._passive, daemon, shell)
        for task in pinned:
            task.current()
        graph = _capture_parentage(deadline)
        expected = {
            self._native.pid: {daemon.pid},
            daemon.pid: {shell.pid},
            shell.pid: set(),
        }
        children = {pid: set() for pid in expected}
        for pid, (parent, _) in graph.items():
            if parent in children:
                children[parent].add(pid)
        _require(self._baseline <= graph.keys() and children == expected)
        for task in pinned:
            _require(graph.get(task.pid) == (task._stamp[0], task._stamp[3]))
            task.current()
        prepared._budget(deadline)

    def _census(self, expected, deadline):
        self._native.current()
        _require(self._observed(deadline) == expected)
        self._native.current()
        prepared._budget(deadline)

    def _observed(self, deadline):
        for process in self._passive:
            process.current()
        observed = _processes(deadline)
        for process in self._passive:
            process.current()
        return observed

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

    def observe_normal_exit(self, shell_pid, *, deadline):
        """Consume the verified normal-exit stage of the private authority wire.

        The witness must bind the event to the one native attachment and
        prove its helper reaped and ingress drained. Browser input, an
        inferred exit code, and a bare PTY PID cannot supply it. The wire
        carries only the authorized terminal identity, no output metadata.
        """
        _require(not self._exit_attempted)
        self._exit_attempted = True
        _require(
            self._shell is not None
            and type(shell_pid) is int
            and shell_pid == self._shell.pid
        )
        self.check_only_daemon(deadline=deadline)
        self._normal_exit = True

    def check_history(self, identity, *, deadline):
        """Admit only the original daemon through the live history fence."""
        _require(self._normal_exit and identity is self._identity)
        self.check_only_daemon(deadline=deadline)

    def check_after_owner_eof(self, monitor, *, deadline, current):
        """Wait for the daemon after the same monitor's strict EOF and reap.

        Native's exit code is observed by the monitor. The daemon's exit
        status is not observed and is never inferred from its disappearance.
        """
        _require(
            self._normal_exit
            and self._only_daemon
            and type(monitor) is GuestNativeRetirement
            and monitor.input_closed
            and monitor.exit_code == 0
            and monitor._pid == self._native.pid
        )
        expected = self._baseline - {self._native.pid}
        while True:
            prepared._budget(deadline)
            _require(current(deadline) is self._identity)
            self._native.reaped()
            self._shell.reaped()
            observed = self._observed(deadline)
            if self._daemon.gone() and observed == expected:
                _require(current(deadline) is self._identity)
                prepared._budget(deadline)
                return
            _require(observed == expected or observed == expected | {self._daemon.pid})
            sleep(0.02)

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
def pin_before_create(native, native_fd, selected_root, *, deadline):
    """Keep process pins alongside the original prepared owner's resources."""
    with ExitStack() as stack:
        yield _FirstTerminal(stack, native, native_fd, selected_root, deadline)

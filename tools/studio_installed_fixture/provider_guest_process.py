"""Kernel custody of an independently identified guest exec, without signals."""

import os
import posixpath
import re
import select
import stat
from time import monotonic, sleep

from oc_box.file_preview_io import _procfs

from .provider_receipts import _require


_PROC_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_PROC_READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_UNBOUND = "fixture-provider-guest-pid-binding-unavailable"
_UNREAPED = "fixture-provider-guest-reap-unverified"


def _read(directory, name, maximum):
    with os.fdopen(os.open(name, _PROC_READ, dir_fd=directory), "rb") as stream:
        value = stream.read(maximum + 1)
    _require(len(value) <= maximum, _UNBOUND)
    return value


def _stamp(info):
    return info.st_dev, info.st_ino


def _stat_in_root(init_directory, path):
    """Resolve symlinks strictly inside init's container root, never host /."""
    _require(type(path) is str and path.startswith("/"), _UNBOUND)
    root = os.open(
        "root", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=init_directory
    )
    try:
        current = posixpath.normpath(path)
        for _ in range(8):
            _require(current.startswith("/") and current != "/", _UNBOUND)
            rel = current.lstrip("/")
            info = os.stat(rel, dir_fd=root, follow_symlinks=False)
            if not stat.S_ISLNK(info.st_mode):
                return info
            target = os.readlink(rel, dir_fd=root)
            if target.startswith("/"):
                current = posixpath.normpath(target)
            else:
                current = posixpath.normpath(
                    posixpath.join(posixpath.dirname(current), target)
                )
        _require(False, _UNBOUND)
    finally:
        os.close(root)


class GuestProcess:
    """Prove and retain the actual guest process independently of Podman I/O.

    A separately admitted resolver or the preserved-FD kernel credential
    provides the original host-namespace identity. Match a fresh launch's
    entire fixed command, interpreter and original namespaces.
    A pidfd distinguishes exit from PID reuse; a readable pidfd with a
    nonnegative Pid in fdinfo can still be an unreaped zombie.
    """

    def __init__(
        self,
        resources,
        *,
        pid,
        transport,
        init,
        argv,
        native_pid,
        pidfd=None,
        endpoint=None,
    ):
        _require(
            type(pid) is int
            and pid > 1
            and pid not in (os.getpid(), transport.pid, init._pid),
            _UNBOUND,
        )
        self._pid = pid
        self._proc = os.open("/proc", _PROC_DIR)
        resources.callback(os.close, self._proc)
        _require(_procfs(self._proc), _UNBOUND)
        _require((pidfd is None) == (endpoint is None), _UNBOUND)
        self._fd = os.pidfd_open(pid) if pidfd is None else os.dup(pidfd)
        resources.callback(os.close, self._fd)
        self._guest = guest = os.open(str(pid), _PROC_DIR, dir_fd=self._proc)
        resources.callback(os.close, guest)
        self._endpoint = endpoint
        self._poller = select.poll()
        self._poller.register(self._fd, select.POLLIN)
        self._stamp = _stamp(os.fstat(self._fd))
        self.live()
        init.current()
        args = b"\0".join(os.fsencode(value) for value in argv) + b"\0"
        nspid = re.findall(
            rb"^NSpid:[\t ]+([\d\t ]+)$",
            _read(guest, "status", 16 * 1024),
            re.MULTILINE,
        )
        _require(
            len(nspid) == 1
            and len(nspid[0].split()) >= 2
            and int(nspid[0].split()[0]) == pid
            and int(nspid[0].split()[-1]) not in (1, native_pid)
            and all(
                os.path.samestat(
                    os.stat(f"ns/{name}", dir_fd=guest),
                    os.stat(f"ns/{name}", dir_fd=init._directory),
                )
                for name in ("pid", "net", "mnt", "user")
            ),
            _UNBOUND,
        )
        executable = os.stat("exe", dir_fd=guest)
        _require(
            stat.S_ISREG(executable.st_mode)
            and not executable.st_mode & 0o022
            and os.path.samestat(executable, _stat_in_root(init._directory, argv[0]))
            and _read(guest, "cmdline", len(args)) == args,
            _UNBOUND,
        )
        if endpoint is not None:
            fd, stamp = endpoint
            seen = os.stat(f"fd/{fd}", dir_fd=guest)
            _require(stat.S_ISSOCK(seen.st_mode) and _stamp(seen) == stamp, _UNBOUND)
        init.current()
        self.live()

    def endpoint_dropped(self):
        """Check the startup endpoint left the pinned provider before readiness."""
        self.live()
        if self._endpoint is not None:
            fd, stamp = self._endpoint
            try:
                seen = os.stat(f"fd/{fd}", dir_fd=self._guest)
            except FileNotFoundError:
                self.live()
                return
            _require(_stamp(seen) != stamp, _UNBOUND)
        self.live()

    def _seen_pid(self):
        _require(_stamp(os.fstat(self._fd)) == self._stamp, _UNBOUND)
        value = _read(self._proc, f"self/fdinfo/{self._fd}", 4096)
        fields = re.findall(rb"^Pid:[\t ]+(-?[0-9]+)$", value, re.MULTILINE)
        _require(len(fields) == 1, _UNBOUND)
        return int(fields[0])

    def live(self):
        _require(self._seen_pid() == self._pid and not self._poller.poll(0), _UNBOUND)

    def reaped(self, deadline):
        """Return private kernel identity only after exit and actual reap."""
        while (remaining := deadline - monotonic()) > 0:
            events = self._poller.poll(min(25, int(remaining * 1000)))
            if events:
                _require(
                    len(events) == 1
                    and events[0][0] == self._fd
                    and events[0][1] in (select.POLLIN, select.POLLIN | select.POLLHUP),
                    _UNREAPED,
                )
                pid = self._seen_pid()
                if pid == -1:
                    _require(monotonic() < deadline, _UNREAPED)
                    return self._pid, self._stamp
                _require(pid == self._pid, _UNREAPED)
                sleep(min(0.025, max(0, deadline - monotonic())))
        _require(False, _UNREAPED)

"""Read-only kernel sizing for the shell already captured at Studio BIND.

This is an in-guest observer. The caller must still hold the original
``_FirstTerminal`` and exact BIND on the prepared supervisor thread. It
accepts no PID/path lookup inputs, never reads PTY data or sets a size, and
does not confer controller evidence. No live carrier operation invokes it.
"""

from contextlib import ExitStack, contextmanager
import ctypes
from dataclasses import dataclass
import fcntl
import os
import re
import stat
import struct
import sys
import termios
from threading import current_thread
from time import monotonic, monotonic_ns
from weakref import WeakKeyDictionary, ref

if __package__:
    from . import web_studio_guest_prepared_profile as prepared
    from . import web_studio_guest_prepared_wire as wire
    from . import web_studio_guest_terminal_exit as terminal
else:
    import web_studio_guest_prepared_profile as prepared
    import web_studio_guest_prepared_wire as wire
    import web_studio_guest_terminal_exit as terminal


_DEVPTS = 0x1CD1
_PROC = 0x9FA0
_SLAVE = re.compile(r"/dev/pts/(0|[1-9][0-9]{0,8})")
_READ = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOCTTY
_WINSIZE = struct.Struct("=4H")  # Linux struct winsize: rows, columns, pixels x/y.
_SAMPLES = WeakKeyDictionary()


class TerminalSizeUnverified(ValueError):
    def __init__(self):
        super().__init__("stock-terminal-kernel-size-unverified")


def _require(ok):
    if not ok:
        raise TerminalSizeUnverified()


def _fs(fd, magic):
    # Linux statfs starts with f_type, a native long. Ignore the other fields.
    result = (ctypes.c_long * 32)()
    _require(
        ctypes.CDLL(None).fstatfs(ctypes.c_int(fd), ctypes.byref(result)) == 0
        and result[0] == magic
    )


def _device(info):
    _require(stat.S_ISCHR(info.st_mode) and info.st_rdev != 0)
    return info.st_dev, info.st_ino, info.st_rdev


def _winsize(fd):
    rows, columns, _, _ = _WINSIZE.unpack(
        fcntl.ioctl(fd, termios.TIOCGWINSZ, bytes(_WINSIZE.size))
    )
    return columns, rows


@dataclass(frozen=True, eq=False)
class ShellSize:
    """Kernel geometry, with process-local provenance retained by the observer."""

    dimensions: tuple[int, int]

    def _issued(self):
        record = _SAMPLES.get(self)
        return record is not None and record.current()

    def _follows_on_same_shell(self, after, *, since):
        first = _SAMPLES.get(self)
        second = _SAMPLES.get(after)
        return (
            first is not None
            and second is not None
            and first.source() is second.source()
            and first.serial + 1 == second.serial
            and second.started >= since
            and second.current()
        )


@dataclass(frozen=True)
class _SampleOrigin:
    source: ref
    serial: int
    started: int

    def current(self):
        observer = self.source()
        if observer is None:
            return False
        try:
            observer._current()
        except (OSError, ValueError, OverflowError):
            return False
        return True


class _ShellSize:
    def __init__(self, owner, deadline):
        self._owner, self._deadline = owner, deadline
        self._thread, self._pid = current_thread(), os.getpid()
        self._native, self._daemon, self._shell = (
            owner._native,
            owner._daemon,
            owner._shell,
        )
        self._tty = None
        self._live = True
        self._serial = 0

    def _current(self):
        owner, native, daemon, shell = (
            self._owner,
            self._native,
            self._daemon,
            self._shell,
        )
        _require(
            self._live
            and current_thread() is self._thread
            and os.getpid() == self._pid
            and monotonic() < self._deadline
            and owner._native is native
            and owner._daemon is daemon
            and owner._shell is shell
            and owner._attempted
            and not (owner._exit_attempted or owner._normal_exit)
            and type(native) is type(daemon) is type(shell) is terminal._Process
            and native.pid == owner._identity.pid
            and daemon._stamp[:3] == (native.pid, daemon.pid, 0)
            and shell._stamp[:2] == (daemon.pid, shell.pid)
        )
        for task in (native, daemon, shell):
            task.current()
        _require(monotonic() < self._deadline)

    def _stdio(self, descriptors):
        target = os.readlink("0", dir_fd=descriptors)
        match = _SLAVE.fullmatch(target)
        _require(match is not None)
        device = _device(os.stat("0", dir_fd=descriptors))
        _require(
            # Linux /proc/<pid>/stat tty_nr uses the 32-bit new_encode_dev.
            device[2] == self._shell._stamp[2] & 0xFFFFFFFF
            and all(
                os.readlink(name, dir_fd=descriptors) == target
                and _device(os.stat(name, dir_fd=descriptors)) == device
                for name in ("1", "2")
            )
        )
        return match[1], device

    def _sample(self):
        self._current()
        with ExitStack() as files:
            task = prepared._open(files, self._shell._path, prepared._DIR)
            _fs(task, _PROC)
            fds = prepared._open(files, "fd", prepared._DIR, task)
            name, device = self._stdio(fds)
            pts = prepared._open(files, "/dev/pts", prepared._DIR)
            _fs(pts, _DEVPTS)
            # Validate the real devpts inode before opening its fixed numeric
            # leaf. Do not open any proc magic link for I/O.
            pin = prepared._open(files, name, prepared._PATH, pts)
            _require(_device(os.fstat(pin)) == device)
            _fs(pin, _DEVPTS)
            fd = prepared._open(files, name, _READ | os.O_NOFOLLOW, pts)
            _require(os.fstat(fd).st_mode == os.fstat(pin).st_mode)
            _require(_device(os.fstat(fd)) == device)
            _fs(fd, _DEVPTS)
            self._current()
            columns, rows = _winsize(fd)
            _require(
                0 < columns <= 65535
                and 0 < rows <= 65535
                and self._stdio(fds) == (name, device)
                and _device(os.stat(name, dir_fd=pts, follow_symlinks=False)) == device
                and (columns, rows) == _winsize(fd)
            )
        self._current()
        _require(self._tty is None or self._tty == device)
        self._tty = device
        return columns, rows

    def sample(self):
        """Return stable kernel columns and rows of the same pinned slave."""
        try:
            started = monotonic_ns()
            sample = ShellSize(self._sample())
            self._serial += 1
            _SAMPLES[sample] = _SampleOrigin(ref(self), self._serial, started)
            return sample
        except TerminalSizeUnverified:
            self._live = False
            raise
        except (OSError, ValueError, OverflowError, termios.error):
            self._live = False
            raise TerminalSizeUnverified() from None


@contextmanager
def observe_shell_size(owner, bound, *, deadline):
    """Borrow the original supervisor's typed BIND and already pinned process."""
    _require(
        sys.platform == "linux"
        and os.uname().machine == "x86_64"
        and type(owner) is terminal._FirstTerminal
        and type(bound) is wire.TerminalBind
        and type(bound.pid) is int
        and 1 < bound.pid < 2**31
        and type(bound.pty) is str
        and re.fullmatch(r"pty[A-Za-z0-9_-]{1,200}", bound.pty)
        and type(deadline) in (float, int)
        and 0 < deadline - monotonic() <= 5
    )
    try:
        observer = _ShellSize(owner, deadline)
        _require(observer._shell is not None and observer._shell.pid == bound.pid)
        observer._current()
    except (AttributeError, OSError, ValueError, OverflowError):
        raise TerminalSizeUnverified() from None
    try:
        yield observer
    finally:
        observer._live = False

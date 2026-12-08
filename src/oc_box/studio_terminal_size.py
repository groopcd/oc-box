"""Read-only kernel sizing for the shell already captured at Studio BIND.

This is an in-guest observer. The caller must still hold the original
protected sibling supervisor and exact acknowledged BIND on its thread. It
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
from threading import current_thread, main_thread
from time import monotonic, monotonic_ns
from weakref import WeakKeyDictionary, ref

if __package__:
    from . import web_studio_guest_prepared_profile as prepared
    from . import web_studio_guest_prepared_wire as wire
    from . import web_studio_guest_terminal_exit as terminal
    from . import web_studio_guest_terminal_sibling as sibling
else:
    import web_studio_guest_prepared_profile as prepared
    import web_studio_guest_prepared_wire as wire
    import web_studio_guest_terminal_exit as terminal
    import web_studio_guest_terminal_sibling as sibling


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


def _same_mount(a, b):
    return os.path.samestat(os.fstat(a), os.fstat(b)) and prepared._mount(
        a
    ) == prepared._mount(b)


def _node(fd):
    return _device(os.fstat(fd)), prepared._mount(fd)


class _DevptsLeaf:
    """Read only through a verified slave opened from the held proc-fd table."""

    def __init__(self, files, shell, anchor):
        self._shell, self._anchor = shell, anchor
        self._task = anchor._task
        self._fds = anchor._task_fds
        self._match_task()
        self._check_root()
        self._name, self._device = self._stdio()
        self._pin = prepared._open(files, self._name, prepared._PATH, anchor._devpts)
        _fs(self._pin, _DEVPTS)
        self._stamp = self._device, prepared._mount(anchor._devpts)
        _require(_node(self._pin) == self._stamp)
        self._match_task()
        self._check_root()
        anchor.check()
        # Reopen the verified inode through this thread's own pinned proc-fd
        # table. No second numeric-name open or shell magic-link I/O.
        self._fd = prepared._open(files, str(self._pin), _READ, anchor._self_fds)
        _require(
            _node(self._fd) == self._stamp
            and fcntl.fcntl(self._fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY
            and not os.get_inheritable(self._fd)
        )
        self.check()

    def _match_task(self):
        shell = self._shell
        shell.current()
        _require(
            self._task == self._anchor._task
            and self._fds == self._anchor._task_fds
            and os.path.samestat(
                os.fstat(self._task),
                os.stat(
                    str(shell.pid), dir_fd=self._anchor._proc, follow_symlinks=False
                ),
            )
            and os.path.samestat(shell._exe, os.stat("exe", dir_fd=self._task))
        )

    def _check_root(self):
        # Only the exact retained task's kernel root handle may be followed.
        with ExitStack() as files:
            root = prepared._open(
                files, "root", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC, self._task
            )
            _require(_same_mount(root, self._anchor._root))

    def _stdio(self):
        target = os.readlink("0", dir_fd=self._fds)
        match = _SLAVE.fullmatch(target)
        _require(match is not None)
        device = _device(os.stat("0", dir_fd=self._fds))
        _require(
            # Linux /proc/<pid>/stat tty_nr uses the 32-bit new_encode_dev.
            device[2] == self._shell._stamp[2] & 0xFFFFFFFF
            and all(
                os.readlink(name, dir_fd=self._fds) == target
                and _device(os.stat(name, dir_fd=self._fds)) == device
                for name in ("1", "2")
            )
        )
        return match[1], device

    def check(self):
        self._match_task()
        self._check_root()
        self._anchor.check()
        _require(
            os.path.samestat(
                os.fstat(self._fds),
                os.stat("fd", dir_fd=self._task, follow_symlinks=False),
            )
            and self._stdio() == (self._name, self._device)
            and _device(
                os.stat(self._name, dir_fd=self._anchor._devpts, follow_symlinks=False)
            )
            == self._device
            and _node(self._fd) == _node(self._pin) == self._stamp
        )
        self._shell.current()

    def sample(self):
        before = _winsize(self._fd)
        self.check()
        _require(all(before) and _winsize(self._fd) == before)
        return before


class _MountPins:
    """Hold the original root, shell task and devpts from the issuer's BIND."""

    def __init__(self, files, root, proc, shell):
        self._root, self._proc = root, proc
        shell.current()
        _fs(proc, _PROC)
        self._proc_mount = prepared._mount(proc)
        self._task = prepared._open(files, str(shell.pid), prepared._DIR, proc)
        _fs(self._task, _PROC)
        self._check_proc(self._task)
        _require(os.path.samestat(shell._exe, os.stat("exe", dir_fd=self._task)))
        self._task_fds = prepared._open(files, "fd", prepared._DIR, self._task)
        _fs(self._task_fds, _PROC)
        self._check_proc(self._task_fds)
        self._dev = prepared._open(files, "dev", prepared._DIR, root)
        self._devpts = prepared._open(files, "pts", prepared._DIR, self._dev)
        _fs(self._devpts, _DEVPTS)
        task = prepared._open(files, str(os.getpid()), prepared._DIR, proc)
        self._check_proc(task)
        self._self_fds = prepared._open(files, "fd", prepared._DIR, task)
        _fs(self._self_fds, _PROC)
        self._check_proc(self._self_fds)
        # Ensure the held procfs actually addresses this process's fd table.
        _require(
            os.path.samestat(os.fstat(root), os.stat(str(root), dir_fd=self._self_fds))
            and os.path.samestat(
                os.fstat(proc), os.stat(str(proc), dir_fd=self._self_fds)
            )
        )
        self.check()
        shell.current()

    def _check_proc(self, *fds):
        _require(all(prepared._mount(fd) == self._proc_mount for fd in fds))

    def check(self):
        self._check_proc(self._proc, self._task, self._task_fds, self._self_fds)
        with ExitStack() as files:
            proc = prepared._open(files, "proc", prepared._DIR, self._root)
            dev = prepared._open(files, "dev", prepared._DIR, self._root)
            pts = prepared._open(files, "pts", prepared._DIR, dev)
            _require(
                _same_mount(proc, self._proc)
                and _same_mount(dev, self._dev)
                and _same_mount(pts, self._devpts)
            )


@dataclass(frozen=True, eq=False, repr=False)
class _OriginalSizePins:
    """Issuer pins from BIND, published only after its exact acknowledgment."""

    owner: object
    bound: wire.TerminalBind
    witness: terminal._FirstTerminal
    local: sibling._LocalSibling
    mounts: _MountPins


def _protected_types():
    # The ordinary carrier has no protected BIND producer. Do not create
    # proof from its PID/readback or from a value-equal TerminalBind.
    _require(os.getpid() == 1)
    try:
        if __package__:
            from .web_studio_guest_prepared_terminal import (
                _PlacedPrepared,
                _PlacedFirstTerminal,
            )
        else:
            from web_studio_guest_prepared_terminal import (
                _PlacedPrepared,
                _PlacedFirstTerminal,
            )
    except ImportError:
        raise TerminalSizeUnverified() from None
    return _PlacedPrepared, _PlacedFirstTerminal


def _protected_pins(owner, bound, deadline):
    owner_type, witness_type = _protected_types()
    _require(type(owner) is owner_type)
    pins = getattr(owner, "_terminal_size_pins", None)
    _require(
        type(pins) is _OriginalSizePins
        and pins.owner is owner
        and pins.bound is bound
        and owner._bound is bound
        and owner._bind_attempted is True
        and type(owner._created) is wire.TerminalBind
        and bound is not owner._created
        and bound == owner._created
        and owner._exited is None
        and not owner._retirement_attempted
        and owner.owner._placed is owner
        and type(pins.local) is sibling._LocalSibling
        and pins.local is owner._sibling
        and pins.local._live
        and current_thread() is main_thread() is pins.local._owner
        and type(pins.mounts) is _MountPins
        and (pins.mounts._root, pins.mounts._proc)
        == (pins.local._root, pins.local._proc)
        and type(pins.witness) is witness_type
        and pins.witness is owner._terminal
    )
    witness = pins.witness
    native, daemon, shell = witness._native, witness._daemon, witness._shell
    _require(
        witness._placed is owner
        and witness._identity is owner.owner.authority._identity
        and witness._selected_root == owner.root
        and witness._attempted
        and not (witness._exit_attempted or witness._normal_exit)
        and type(native) is type(daemon) is type(shell) is terminal._Process
        and native.pid == witness._identity.pid
        and shell.pid == bound.pid
        and daemon._stamp[:3] == (native.pid, daemon.pid, 0)
        and shell._stamp[:2] == (daemon.pid, shell.pid)
    )
    for task in (native, daemon, shell):
        task.current()
    # _LocalSibling.current revalidates the issuer's private proc mount and
    # PID namespace against a fresh mount table, rather than trusting magic.
    _require(pins.local.current(deadline=deadline) is pins.local)
    return pins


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
    def __init__(self, owner, bound, pins, leaf, deadline):
        self._owner, self._bound, self._pins = owner, bound, pins
        self._leaf, self._deadline = leaf, deadline
        self._thread, self._pid = current_thread(), os.getpid()
        self._live = True
        self._serial = 0

    def _current(self):
        _require(
            self._live
            and self._thread is current_thread()
            and self._pid == os.getpid()
            and monotonic() < self._deadline
            and _protected_pins(self._owner, self._bound, self._deadline) is self._pins
        )
        self._leaf.check()
        _require(monotonic() < self._deadline)

    def _sample(self):
        self._current()
        dimensions = self._leaf.sample()
        self._current()
        return dimensions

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
    """Require the exact protected BIND; never substitute ordinary capture."""
    _require(
        sys.platform == "linux"
        and os.uname().machine == "x86_64"
        and type(bound) is wire.TerminalBind
        and type(bound.pid) is int
        and 1 < bound.pid < 2**31
        and type(bound.pty) is str
        and re.fullmatch(r"pty[A-Za-z0-9_-]{1,200}", bound.pty)
        and type(deadline) in (float, int)
        and 0 < deadline - monotonic() <= 5
    )
    with ExitStack() as files:
        try:
            pins = _protected_pins(owner, bound, deadline)
            leaf = _DevptsLeaf(files, pins.witness._shell, pins.mounts)
            observer = _ShellSize(owner, bound, pins, leaf, deadline)
            observer._current()
        except (AttributeError, OSError, ValueError, OverflowError):
            raise TerminalSizeUnverified() from None
        try:
            yield observer
        finally:
            observer._live = False

"""Engine-side custody of the exact parked original Terminal supervisor."""

from contextlib import contextmanager, ExitStack
from dataclasses import dataclass
import fcntl
import os
import re
import select
import signal
import stat
from threading import current_thread

if __package__:
    from . import web_studio_guest_native_retirement as retirement
    from . import web_studio_guest_native_startup as startup
    from . import web_studio_guest_terminal_authority as authority
else:
    import web_studio_guest_native_retirement as retirement
    import web_studio_guest_native_startup as startup
    import web_studio_guest_terminal_authority as authority


_STOP = os.WSTOPPED | os.WNOHANG | os.WNOWAIT
_DIR = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_READ_DIR = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_require = authority._require


@dataclass(frozen=True, slots=True)
class _ParkedIdentity:
    pid: int
    start_ticks: int


class _OriginalSystemPolicy:
    """Pin the original /etc/opencode decision before any sibling overlay."""

    def __init__(self, pins, engine, deadline):
        _require(type(engine) is authority._EnginePlacement)
        self._engine = engine
        self._live = True
        self._engine_current(deadline)
        self._baseline = self._observe(pins, deadline)
        self.check(deadline=deadline)

    def _engine_current(self, deadline):
        fit = self._engine.check(deadline=deadline)
        # An engine-view st_uid must mean the same thing to the original
        # profile. Do not infer an effective UID across unlike mappings.
        _require(type(fit) is authority.UserNamespaceFit and fit.guest_shares_engine)
        status = authority.linux._proc_read(
            self._engine._init._directory, b"status", 8192
        )
        uids = re.findall(rb"^Uid:\t[0-9]+\t([0-9]+)\t[0-9]+\t[0-9]+$", status, re.M)
        _require(uids == [str(os.geteuid()).encode("ascii")])

    def _observe(self, pins, deadline):
        authority._budget(deadline)
        root = self._engine._root
        etc = authority._open(pins, "etc", _READ_DIR, root)
        root_info, etc_info = os.fstat(root), os.fstat(etc)
        _require(
            all(
                info.st_uid in (0, os.geteuid()) and not info.st_mode & 0o022
                for info in (root_info, etc_info)
            )
            and authority.prepared._mount(etc) == authority.prepared._mount(root)
        )
        try:
            config = authority._open(pins, "opencode", _READ_DIR, etc)
        except FileNotFoundError:
            config_info = None
        else:
            config_info = os.fstat(config)
            _require(
                config_info.st_uid == 0
                and not config_info.st_mode & 0o022
                and authority.prepared._mount(config) == authority.prepared._mount(etc)
            )
            with os.scandir(config) as rows:
                _require(next(rows, None) is None)
        authority._budget(deadline)
        # Ignore atime and unrelated changes to the root's other entries.
        # Changes to the original /etc selection itself must not be masked.
        return (
            (root_info.st_dev, root_info.st_ino, root_info.st_mode, root_info.st_uid),
            self._directory_stamp(etc_info),
            None if config_info is None else self._directory_stamp(config_info),
        )

    @staticmethod
    def _directory_stamp(info):
        return (
            info.st_dev,
            info.st_ino,
            info.st_mode,
            info.st_uid,
            info.st_gid,
            info.st_ctime_ns,
        )

    def check(self, *, deadline):
        _require(self._live)
        try:
            self._engine_current(deadline)
            with ExitStack() as pins:
                _require(self._observe(pins, deadline) == self._baseline)
            self._engine_current(deadline)
        except (OSError, ValueError, OverflowError):
            self._live = False
            raise authority.TerminalAuthorityError() from None
        return self


@contextmanager
def pin_original_system_policy(engine, *, deadline):
    """Observe original managed policy without switching roots or mount names."""
    with ExitStack() as pins:
        try:
            policy = _OriginalSystemPolicy(pins, engine, deadline)
        except (OSError, ValueError, OverflowError):
            raise authority.TerminalAuthorityError() from None
        try:
            yield policy
        finally:
            policy._live = False


def _parked_identity(task, pid):
    raw = authority.linux._proc_read(task, b"stat", 8192)
    prefix, separator, tail = raw.rpartition(b") ")
    fields = tail.split()
    _require(
        separator
        and prefix.startswith(f"{pid} (".encode("ascii"))
        and len(fields) > 19
        and fields[0] == b"T"
        and fields[1] == str(os.getpid()).encode("ascii")
        and re.fullmatch(rb"[1-9][0-9]{0,19}", fields[19])
    )
    ticks = int(fields[19])
    _require(ticks < 2**64)
    return _ParkedIdentity(pid, ticks)


def _stdio(task, stdin, stdout, stderr):
    """Compare only the exact task's three fixed procfs stdio links."""
    expected = (
        (stdin, os.O_RDONLY),
        (stdout, os.O_WRONLY),
        (stderr, os.O_RDWR),
    )
    with ExitStack() as pins:
        _require(authority.linux._procfs(task))
        fd = authority._open(pins, "fd", _DIR, task)
        fdinfo = authority._open(pins, "fdinfo", _DIR, task)
        _require(
            authority.prepared._mount(task)
            == authority.prepared._mount(fd)
            == authority.prepared._mount(fdinfo)
        )
        for number, (original, access) in enumerate(expected):
            name = str(number)
            target = os.stat(name, dir_fd=fd)
            raw = authority.linux._proc_read(fdinfo, name.encode("ascii"), 8192)
            flags = re.findall(rb"^flags:\t([0-7]{1,16})$", raw, re.M)
            _require(
                os.path.samestat(target, os.fstat(original))
                and len(flags) == 1
                and int(flags[0], 8) & os.O_ACCMODE == access
                and (
                    os.readlink(name, dir_fd=fd)
                    == os.readlink(f"/proc/self/fd/{original}")
                )
            )


class _ParkedSupervisor:
    """One held direct child with verified stdio and independent wait custody."""

    def __init__(self, pins, placement, policy, stdin, stdout, stderr, deadline):
        _require(
            type(placement) is authority._SiblingPlacement
            and type(placement._engine) is authority._EnginePlacement
            and type(policy) is _OriginalSystemPolicy
            and policy._engine is placement._engine
        )
        claim = object()
        _require(
            placement._engine.__dict__.setdefault("_terminal_carrier_custody", claim)
            is claim
        )
        self._placement, self._policy = placement, policy
        self._owner = os.getpid(), current_thread()
        self._live = True
        self.stdin, self.stdout, self._stderr = stdin, stdout, stderr
        self._pipes = (
            retirement._pipe(stdin, writable=True),
            retirement._pipe(stdout, writable=False),
        )
        self._errors = startup._private_stderr(stderr)
        _require(
            self._pipes[0][1:] != self._pipes[1][1:]
            and all(item[0] >= 3 for item in self._pipes)
            and stderr >= 3
            and fcntl.fcntl(stderr, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDWR
        )
        self._pidfd = os.dup(placement._pidfd)
        pins.callback(os.close, self._pidfd)
        self._pidfd_stamp = retirement._file_id(self._pidfd)
        self._issuer_exe = authority._open(
            pins, "/proc/thread-self/exe", os.O_PATH | os.O_CLOEXEC
        )
        self._issuer_image = os.fstat(self._issuer_exe)
        _require(stat.S_ISREG(self._issuer_image.st_mode))
        self._identity = None
        self._observed = self._reaped = None
        self._identity = self.check_parked(deadline=deadline)

    def _owned(self, deadline):
        authority._budget(deadline)
        _require(
            self._live
            and self._owner == (os.getpid(), current_thread())
            and self._reaped is None
            and retirement._file_id(self._pidfd) == self._pidfd_stamp
            and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL
        )

    def _stdio_current(self):
        _require(
            retirement._pipe(self.stdin, writable=True) == self._pipes[0]
            and retirement._pipe(self.stdout, writable=False) == self._pipes[1]
            and startup._private_stderr(self._stderr) == self._errors
        )

    def check_parked(self, *, deadline):
        """Recheck a kernel stop on the exact placed child without consuming it."""
        self._owned(deadline)
        placement = self._placement
        _require(
            self._observed is None
            and placement.check(deadline=deadline) is placement
            and self._policy.check(deadline=deadline) is self._policy
        )
        pid = placement._pid
        before = os.waitid(os.P_PIDFD, self._pidfd, _STOP)
        _require(
            before is not None
            and (before.si_pid, before.si_code, before.si_status)
            == (pid, os.CLD_STOPPED, signal.SIGSTOP)
        )
        task = placement._task
        identity = _parked_identity(task, pid)
        _require(
            (self._identity is None or self._identity == identity)
            # The parked fork must still have the issuer's image. This
            # corroborates the trusted fork; it does not attest Python code.
            and os.path.samestat(self._issuer_image, os.stat("exe", dir_fd=task))
            and os.path.samestat(self._issuer_image, os.stat("/proc/thread-self/exe"))
            and re.findall(
                rb"^Threads:\t([0-9]+)$",
                authority.linux._proc_read(task, b"status", 8192),
                re.M,
            )
            == [b"1"]
        )
        self._stdio_current()
        _stdio(task, self._pipes[0][0], self._pipes[1][0], self._stderr)
        _require(
            placement.check(deadline=deadline) is placement
            and self._policy.check(deadline=deadline) is self._policy
            and os.waitid(os.P_PIDFD, self._pidfd, _STOP) == before
            and _parked_identity(task, pid) == identity
        )
        if self._identity is not None:
            return self._identity
        return identity

    def observe_exit(self, *, deadline):
        """Peek the original direct child's actual exit code, keeping its wait."""
        self._owned(deadline)
        code = retirement._wait_pidfd(
            self._pidfd, self._pidfd_stamp, self._identity.pid, peek=True
        )
        if code is not None:
            _require(self._observed is None or self._observed == code)
            self._observed = code
        return code

    def reap_after_eof(self, *, deadline):
        """Consume only the observed wait after the original stdout is drained."""
        self._owned(deadline)
        _require(self._observed is not None)
        self._stdio_current()
        reader = self._pipes[1][0]
        poller = select.poll()
        poller.register(reader, select.POLLIN)
        # An empty pipe with no writers reports HUP alone. An unread receipt
        # reports POLLIN as well: keep both the bytes and the wait in that case.
        _require(poller.poll(0) == [(reader, select.POLLHUP)])
        _require(os.read(reader, 1) == b"")
        _require(self.observe_exit(deadline=deadline) == self._observed)
        self._reaped = retirement._wait_pidfd(
            self._pidfd, self._pidfd_stamp, self._identity.pid, peek=False
        )
        _require(self._reaped == self._observed)
        return self._reaped


@contextmanager
def pin_parked_supervisor(placement, policy, stdin, stdout, stderr, *, deadline):
    """Keep original stdio and wait custody after independent sibling placement.

    The engine must already retain the unreaped, never-dispatched direct
    fork, its original pipe ends and its private stderr memfd. It must hold
    the original policy pin from before any staged overlay. The caller
    owns them and is their sole reaper/reader. Closing this local witness
    releases only the borrowed pidfd and issuer-image pin. It does not
    close a pipe, consume a wait, resume a task or grant workspace exec.
    """
    with ExitStack() as pins:
        try:
            held = _ParkedSupervisor(
                pins, placement, policy, stdin, stdout, stderr, deadline
            )
        except (OSError, ValueError, OverflowError):
            raise authority.TerminalAuthorityError() from None
        try:
            yield held
        finally:
            held._live = False

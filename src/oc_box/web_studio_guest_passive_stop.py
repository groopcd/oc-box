"""Qualify and prove the passive init that the conversion offer installs.

The admitted profile is an actual Podman init with an observable unblocked
TERM handler. Bare sleep as PID 1 and synchronous signal-wait init profiles
are not presumed equivalent; they need their own positive contract. A failed
or timed-out TERM attempt does not authorize escalation.
"""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import hashlib
import errno
import os
from pathlib import Path
import re
import select
import signal
import stat
import subprocess
from time import monotonic, sleep

if __package__:
    from . import workspace_control, workspace_service
    from . import web_named_protocol as engine
    from . import web_studio_guest_durable_fence as fence
    from . import web_studio_guest_native_retirement as retirement
    from .history_recovery import passive_workspace_mounts
else:
    import workspace_control
    import workspace_service
    import web_named_protocol as engine
    import web_studio_guest_durable_fence as fence
    import web_studio_guest_native_retirement as retirement
    from history_recovery import passive_workspace_mounts


_INIT = b"/run/podman-init\0--\0/bin/sh\0-c\0exec /bin/sleep infinity\0"
_TERM = 1 << (signal.SIGTERM - 1)
_TERM_CHLD = _TERM | (1 << (signal.SIGCHLD - 1))
_INIT_LIMIT = 8 * 1024 * 1024
_FD_LIMIT = 32
_CATATONIT_LIBEXEC = "/usr/libexec/catatonit"
_SYSTEM_CATATONIT = (
    "/usr/bin/catatonit",
    "/usr/libexec/podman/catatonit",
    "/usr/lib/podman/catatonit",
    _CATATONIT_LIBEXEC,
)


class CustodyError(ValueError):
    def __init__(self):
        super().__init__("The original resident guest exec could not be verified.")


def _require(ok):
    if not ok:
        raise CustodyError()


def _read_proc(directory, name):
    fd = os.open(name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        raw = stream.read(8193)
    _require(0 < len(raw) <= 8192)
    return raw


def _mask(raw, field):
    observed = re.findall(rb"^" + field + rb":[\t ]+([0-9a-f]{1,32})$", raw, re.M)
    _require(len(observed) == 1)
    return int(observed[0], 16)


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class CatatonitInit:
    """Exact provisionally qualified stock helper, never inferred from argv."""

    identity: tuple
    digest: str


def _digest_init(fd, info):
    _require(
        stat.S_ISREG(info.st_mode)
        and info.st_uid == 0
        and not info.st_mode & (0o022 | stat.S_ISUID | stat.S_ISGID)
        and bool(info.st_mode & 0o111)
        and 4 <= info.st_size <= _INIT_LIMIT
        and os.pread(fd, 4, 0) == b"\x7fELF"
    )
    digest = hashlib.sha256()
    offset = 0
    while offset < info.st_size:
        data = os.pread(fd, min(65536, info.st_size - offset), offset)
        _require(data)
        digest.update(data)
        offset += len(data)
    _require(_init_stamp(os.fstat(fd)) == _init_stamp(info))
    return digest.hexdigest()


def bind_catatonit(fd, *, digest):
    """Pin only an independently qualified exact digest on a private host fd."""
    _require(type(digest) is str and re.fullmatch(r"[a-f0-9]{64}", digest))
    info = os.fstat(fd)
    _require(_digest_init(fd, info) == digest)
    return CatatonitInit(_init_stamp(info), digest)


def _catatonit_mask(status, fdinfo):
    """Synchronous TERM/CHLD admission; the actual TERM/exit proof is separate."""
    threads = re.findall(rb"^Threads:[\t ]+([0-9]{1,8})$", status, re.M)
    return (
        threads == [b"1"]
        and _mask(status, b"SigBlk") & _TERM_CHLD == _TERM_CHLD
        and not ((_mask(status, b"SigCgt") | _mask(status, b"SigIgn")) & _TERM_CHLD)
        and not ((_mask(status, b"SigPnd") | _mask(status, b"ShdPnd")) & _TERM)
        and _mask(fdinfo, b"sigmask") & _TERM_CHLD == _TERM_CHLD
    )


def _catatonit_signalfd(directory):
    with ExitStack() as stack:
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        fds = os.open("fd", flags, dir_fd=directory)
        stack.callback(os.close, fds)
        tables = os.open("fdinfo", flags, dir_fd=directory)
        stack.callback(os.close, tables)
        found = []
        with os.scandir(fds) as entries:
            for count, item in enumerate(entries, start=1):
                _require(count <= _FD_LIMIT and re.fullmatch(r"[0-9]{1,10}", item.name))
                if os.readlink(item.name, dir_fd=fds) == "anon_inode:[signalfd]":
                    found.append(item.name)
        _require(len(found) == 1)
        table = _read_proc(tables, found[0])
        _require(os.readlink(found[0], dir_fd=fds) == "anon_inode:[signalfd]")
        return table


def _system_catatonit():
    """Select one root-managed helper, not a PATH or workspace-supplied program."""
    seen = {}
    for candidate in _SYSTEM_CATATONIT:
        path = Path(candidate)
        try:
            candidate_info = path.lstat()
        except FileNotFoundError:
            continue
        if candidate == _CATATONIT_LIBEXEC and stat.S_ISDIR(candidate_info.st_mode):
            # Some packages place the helper one level below this fixed name.
            _require(candidate_info.st_uid == 0 and not candidate_info.st_mode & 0o022)
            path /= "catatonit"
        path = path.resolve(strict=True)
        _require(path.is_relative_to("/usr"))
        for parent in path.parents:
            row = parent.lstat()
            _require(
                stat.S_ISDIR(row.st_mode)
                and row.st_uid == 0
                and not row.st_mode & 0o022
            )
        row = path.lstat()
        _require(stat.S_ISREG(row.st_mode) and row.st_uid == 0)
        seen.setdefault(_init_stamp(row), path)
    _require(len(seen) == 1)
    return next(iter(seen.values()))


def _no_file_capabilities(fd):
    try:
        value = os.getxattr(fd, "security.capability")
    except OSError as exc:
        if exc.errno not in (errno.ENODATA, errno.ENOTSUP):
            raise
    else:
        _require(not value)


_PROBE_ARGV = ("catatonit", "--", "/bin/sleep", "2")
_PROBE_CMDLINE = b"\0".join(part.encode("ascii") for part in _PROBE_ARGV) + b"\0"


def _probe_child(pid, directory):
    child = _read_proc(directory, f"task/{pid}/children").strip()
    _require(re.fullmatch(rb"[1-9][0-9]{0,9}", child))
    with ExitStack() as stack:
        fd = os.open(
            f"/proc/{int(child)}",
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
        )
        stack.callback(os.close, fd)
        status = _read_proc(fd, "status")
        return (
            re.findall(rb"^PPid:[\t ]+([0-9]+)$", status, re.M)
            == [str(pid).encode("ascii")]
            and _read_proc(fd, "cmdline") == b"/bin/sleep\x002\x00"
            and os.path.samestat(os.stat("exe", dir_fd=fd), os.stat("/bin/sleep"))
        )


def _probe_catatonit(fd, approved, deadline):
    """Exercise exact helper bytes with one finite synthetic child, no Podman."""
    _require(hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"))
    fence._remaining(deadline)
    with ExitStack() as stack:
        process = None
        pidfd = None
        try:
            process = subprocess.Popen(
                _PROBE_ARGV,
                executable=f"/proc/self/fd/{fd}",
                pass_fds=(fd,),
                cwd="/",
                env={"PATH": "/usr/bin:/bin", "LANG": "C"},
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            pidfd = os.pidfd_open(process.pid)
            stack.callback(os.close, pidfd)
            watch = select.poll()
            watch.register(pidfd, select.POLLIN)
            directory = os.open(
                f"/proc/{process.pid}", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            )
            stack.callback(os.close, directory)
            while True:
                _require(not watch.poll(0))
                try:
                    ready = (
                        _init_stamp(os.stat("exe", dir_fd=directory))
                        == approved.identity
                        and _read_proc(directory, "cmdline") == _PROBE_CMDLINE
                        and _catatonit_mask(
                            _read_proc(directory, "status"),
                            _catatonit_signalfd(directory),
                        )
                        and _probe_child(process.pid, directory)
                    )
                except (OSError, CustodyError):
                    ready = False  # A just-execed child may not have set up signals.
                if ready:
                    break
                _require(
                    not watch.poll(min(10, int(fence._remaining(deadline) * 1000)))
                )
            fence._remaining(deadline)
            signal.pidfd_send_signal(pidfd, signal.SIGTERM)
            _require(
                process.wait(timeout=fence._remaining(deadline)) == 128 + signal.SIGTERM
            )
        finally:
            # Only the disposable probe has this cleanup, never the Podman
            # candidate. Its fixed sleep also has a finite lifetime.
            if process is not None and process.returncode is None:
                try:
                    if pidfd is None:
                        process.kill()
                    else:
                        signal.pidfd_send_signal(pidfd, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait(timeout=2)


@contextmanager
def qualified_catatonit(*, deadline):
    """Hold the observed helper for a later real staged TERM-only check."""
    path = _system_catatonit()
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        _no_file_capabilities(fd)
        info = os.fstat(fd)
        _require(_init_stamp(path.lstat()) == _init_stamp(info))
        approved = CatatonitInit(_init_stamp(info), _digest_init(fd, info))
        _probe_catatonit(fd, approved, min(deadline, monotonic() + 2.0))

        def current():
            return (
                _system_catatonit() == path
                and _init_stamp(path.lstat()) == approved.identity
                and _init_stamp(os.fstat(fd)) == approved.identity
            )

        _require(current())
        yield path, fd, approved, current
    finally:
        os.close(fd)


class _Init:
    """Keep the original host PID identity, not authorization by command text."""

    def __init__(self, stack, pid, *, approved_init=None):
        _require(type(pid) is int and pid > 1)
        self._pid = pid
        self._approved_init = approved_init
        self._pidfd = os.pidfd_open(pid)
        stack.callback(os.close, self._pidfd)
        self._directory = os.open(
            f"/proc/{pid}", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        )
        stack.callback(os.close, self._directory)
        self._active = True
        stack.callback(self._invalidate)
        self._poller = select.poll()
        self._poller.register(self._pidfd, select.POLLIN)
        self.current()

    def _invalidate(self):
        self._active = False

    def current(self):
        _require(self._active and not self._poller.poll(0))
        directory = self._directory
        executable = os.stat("exe", dir_fd=directory)
        mounted = os.stat("root/run/podman-init", dir_fd=directory)
        _require(
            os.path.samestat(executable, mounted)
            and stat.S_ISREG(executable.st_mode)
            and not executable.st_mode & 0o022
            and _read_proc(directory, "cmdline") == _INIT
            and (
                self._approved_init is None
                or _init_stamp(executable)
                == (
                    self._approved_init.identity
                    if type(self._approved_init) is CatatonitInit
                    else self._approved_init
                )
            )
        )
        status = _read_proc(directory, "status")
        nspid = re.findall(rb"^NSpid:\s+([0-9\t ]+)$", status, re.MULTILINE)
        _require(
            len(nspid) == 1
            and len(nspid[0].split()) >= 2
            and nspid[0].split()[0] == str(self._pid).encode("ascii")
            and nspid[0].split()[-1] == b"1"
        )
        if type(self._approved_init) is CatatonitInit:
            fd = os.open("exe", os.O_RDONLY | os.O_CLOEXEC, dir_fd=directory)
            try:
                running = os.fstat(fd)
                _require(
                    _init_stamp(running) == self._approved_init.identity
                    and _digest_init(fd, running) == self._approved_init.digest
                )
            finally:
                os.close(fd)
            _require(
                _catatonit_mask(status, _catatonit_signalfd(directory))
                and _catatonit_mask(
                    _read_proc(directory, "status"), _catatonit_signalfd(directory)
                )
            )
        else:
            # A payload command or --init in saved create argv is insufficient.
            _require(
                _mask(status, b"SigCgt") & _TERM
                and not (_mask(status, b"SigIgn") | _mask(status, b"SigBlk")) & _TERM
            )
        _require(not self._poller.poll(0))

    def wait(self, *, current, deadline):
        while True:
            current(deadline)
            events = retirement._poll(self._poller, deadline)
            if events:
                _require(
                    events.get(self._pidfd)
                    in (select.POLLIN, select.POLLIN | select.POLLHUP)
                )
                return


def hold_running_init(
    stack,
    box,
    data,
    *,
    container_id,
    started_at,
    expected_mounts,
    prefix,
    env,
    deadline,
    approved_init=None,
    held_init=None,
):
    """Pin or recheck the exact passive init without a lifecycle action."""
    fence._remaining(deadline)
    _require(
        engine._match(engine._HEX64, container_id)
        and engine._match(engine._STARTED, started_at)
    )
    observed = engine._inspect_one(
        box,
        "container",
        container_id,
        env=env,
        deadline=deadline,
        engine=prefix,
    )
    state = observed["State"]
    _require(
        observed.get("Id") == container_id
        and state.get("StartedAt") == started_at
        and state.get("Status") == "running"
        and state.get("Running") is True
        and state.get("Paused") is False
        and state.get("Restarting") is False
        and observed["HostConfig"].get("Privileged") is False
        and len(observed["Mounts"]) == 2
        and all(row.get("RW") is True for row in observed["Mounts"])
        and passive_workspace_mounts(box, data, observed) == expected_mounts
    )
    if held_init is not None:
        _require(
            type(held_init) is _Init
            and type(approved_init) is CatatonitInit
            and held_init._approved_init is approved_init
            and type(state.get("Pid")) is int
            and held_init._pid == state["Pid"]
            and not os.get_inheritable(held_init._pidfd)
        )
        held_init.current()
        fence._remaining(deadline)
        return held_init
    init = (
        _Init(stack, state["Pid"])
        if approved_init is None
        else _Init(stack, state["Pid"], approved_init=approved_init)
    )
    fence._remaining(deadline)
    return init


def _init_stamp(info):
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_uid,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


_ACCESS = 'test -d "$1" && test -r "$1" && test -w "$1" && test -x "$1"'


def prove_staged_init(
    pending, *, box, data, prefix, env, run, init_fd, deadline, catatonit=None
):
    """Prove boot and one TERM-only stop for the existing converter's candidate.

    The caller holds the separately qualified original helper fd and pinned
    local engine. This cannot qualify a helper, replace a container, publish a
    registry, consume an uncertain run, or close somebody else's container.
    """
    if __package__:
        from . import entrypoint_migration as migration
    else:
        import entrypoint_migration as migration

    lock = workspace_service.LIFECYCLE_LOCK.get()
    _require(
        type(pending) is migration.PendingGracefulInit
        and type(lock) is tuple
        and lock[0] == pending.path
        and workspace_service._original_lifecycle_context()
        and pending.workspace_id == data["id"]
        and engine._match(engine._HEX64, pending.candidate_id)
        and pending.candidate_id != pending.source_id
        and type(init_fd) is int
    )
    info = os.fstat(init_fd)
    _require(stat.S_ISREG(info.st_mode) and not info.st_mode & 0o022)
    approved = _init_stamp(info)
    if catatonit is not None:
        _require(
            type(catatonit) is CatatonitInit
            and catatonit.identity == approved
            and _digest_init(init_fd, info) == catatonit.digest
        )
    until = min(deadline, monotonic() + fence._MAX_SECONDS)

    def check(_):
        fence._remaining(until)
        _require(
            workspace_service.LIFECYCLE_LOCK.get() is lock
            and workspace_service._original_lifecycle_context()
            and workspace_control.unchanged(pending.path, pending.stop_token)
            and _init_stamp(os.fstat(init_fd)) == approved
        )

    def exact(args):
        check(until)
        result = run(
            "--remote=false", *args, check=True, timeout=fence._remaining(until)
        )
        _require(type(result) is subprocess.CompletedProcess and result.returncode == 0)
        check(until)

    def observe(phase):
        check(until)
        state = pending.recheck(phase, deadline=deadline)
        check(until)
        return state

    candidate = pending.candidate_id
    with workspace_control.admission(
        pending.path, timeout=min(2.0, fence._remaining(until))
    ):
        observe("fresh")
        exact(("start", candidate))
    state = observe("running")
    started = state["StartedAt"]
    with ExitStack() as stack:
        init = hold_running_init(
            stack,
            box,
            data,
            container_id=candidate,
            started_at=started,
            expected_mounts=pending.mounts,
            prefix=prefix,
            env=env,
            deadline=until,
            approved_init=catatonit if catatonit is not None else approved,
        )
        for directory in (pending.mounts[1], pending.mounts[3]):
            _require(directory.startswith("/"))
            exact(
                (
                    "exec",
                    "--workdir",
                    "/",
                    candidate,
                    "/bin/sh",
                    "-ec",
                    _ACCESS,
                    "oc-box",
                    directory,
                )
            )
        with workspace_control.admission(
            pending.path, timeout=min(2.0, fence._remaining(until))
        ):
            state = observe("running")
            _require(state["StartedAt"] == started and state["Pid"] == init._pid)
            init.current()
            exact(("container", "kill", "--signal=TERM", candidate))
        init.wait(current=check, deadline=until)
        while True:
            check(until)
            observed = engine._inspect_one(
                box, "container", candidate, env=env, deadline=until, engine=prefix
            )
            state = observed["State"]
            _require(
                observed.get("Id") == candidate
                and state.get("StartedAt") == started
                and passive_workspace_mounts(box, data, observed) == pending.mounts
            )
            if migration._stopped(observed, ("exited", "stopped")):
                _require(
                    state.get("OOMKilled") is False
                    and type(state.get("ExitCode")) is int
                    and state["ExitCode"] in (0, 143)
                    and engine._match(engine._STARTED, state.get("FinishedAt"))
                    and state["FinishedAt"] != started
                    and migration._generation(state["FinishedAt"])
                    >= migration._generation(started)
                )
                check(until)
                return migration.GracefulInitProof(
                    pending, started, state["FinishedAt"]
                )
            _require(
                migration.running_replacement(observed) and state["Pid"] == init._pid
            )
            sleep(min(0.05, fence._remaining(until)))

"""Private direct-child carrier for the Studio stopped-store native import.

The parent must already own the exact original stopped workspace, its exclusive
admission and the original guest-visible mount projection. This module does
not obtain those facts, run Podman, publish a fence, or authorize release.
"""

from contextlib import ExitStack
from dataclasses import dataclass
from enum import Enum
import hashlib
from itertools import islice
import os
import re
import signal
import stat
import subprocess
from threading import active_count, current_thread, main_thread
from time import monotonic, sleep

if __package__:
    from . import history_overlap_writer as child_io
    from . import history_recovery, private_memory, session_backups
    from . import studio_stopped_restore as restore
    from . import web_studio_guest_prepared_profile as prepared
    from . import web_studio_guest_prepared_supervisor as guest
    from . import web_studio_guest_resident_supervisor as resident
else:
    import history_overlap_writer as child_io
    import history_recovery
    import private_memory
    import session_backups
    import studio_stopped_restore as restore
    import web_studio_guest_prepared_profile as prepared
    import web_studio_guest_prepared_supervisor as guest
    import web_studio_guest_resident_supervisor as resident


_COMMAND = ("opencode", "session", "import-existing")
_MAX_SECONDS = 30  # prepared pin/recheck bound


class WriterRefusal(ValueError):
    """Fixed local refusal; native output and paths stay private."""

    def __init__(self):
        super().__init__("The original stopped Studio writer could not be verified.")


def _require(ok):
    if not ok:
        raise WriterRefusal()


def _left(deadline):
    _require(type(deadline) in (float, int))
    remaining = deadline - monotonic()
    _require(0 < remaining <= _MAX_SECONDS)
    return remaining


class Phase(Enum):
    PROBE = "probe"
    ARM = "arm"
    DISPATCH = "dispatch"


@dataclass(frozen=True, slots=True, repr=False)
class OriginalView:
    """Expected guest path/scope and shared evidence from the original owner."""

    cwd: str
    home: str
    project: str
    evidence: prepared.PreparedEvidence


@dataclass(frozen=True, slots=True)
class Observation:
    acknowledgment: restore.NativeAcknowledgment
    writer_started: bool
    input_attempted: bool
    writer_reaped: bool
    child_pending: bool  # Either the capability probe or the writer.


def _guest_view(pins):
    return type(pins) is prepared._Pins and pins._guest is True


def _database(pins, view):
    device, inode = pins.evidence.database[:2]
    return {
        "path": view.home + "/.local/share/opencode/" + prepared._DB,
        "device": str(device),
        "inode": str(inode),
    }


def _check_request(request, pins, view, limits):
    _require(
        type(request) is restore._NativeRequest
        and type(request.fresh_ids) is tuple
        and 0 < len(request.fresh_ids) <= limits["sessions"]
        and type(request.payload) is bytes
        and 0
        < len(request.payload)
        <= min(limits["bytes"], restore._NATIVE_INPUT_LIMIT)
    )
    row = session_backups._decode(request.payload.decode("utf-8"))
    _require(
        type(row) is dict
        and row.keys() == {"version", "database", "scope", "sessions"}
        and type(row["version"]) is int
        and row["version"] == restore._NATIVE_PROTOCOL
        and row["database"] == _database(pins, view)
        and row["scope"]
        == {"directory": view.cwd, "projectID": view.project, "subpath": ""}
        and type(members := row["sessions"]) is list
        and len(members) == len(request.fresh_ids)
    )
    count = 0
    for member, ident in zip(members, request.fresh_ids, strict=True):
        _require(
            type(member) is dict
            and member.keys() == {"info", "messages"}
            and type(member["info"]) is dict
            and type(ident) is str
            and re.fullmatch(r"ses_[a-f0-9]{32}", ident) is not None
            and member["info"].get("id") == ident
            and type(member["messages"]) is list
        )
        count += len(member["messages"])
    _require(
        count <= limits["messages"] and len(set(request.fresh_ids)) == len(members)
    )


def _environment(view, scratch, temporary):
    # Bun extracts a helper into TMPDIR even for the capability query. Each
    # process gets its own fresh temp directory and config-free HOME.
    return {
        "HOME": scratch,
        "PWD": view.cwd,
        "LANG": "C.UTF-8",
        "PATH": "/usr/bin:/bin",
        "TMPDIR": scratch + "/" + temporary,
        "XDG_CACHE_HOME": scratch,
        "XDG_CONFIG_HOME": scratch,
        "XDG_CONFIG_DIRS": scratch,
        "XDG_DATA_HOME": view.home + "/.local/share",
        "XDG_DATA_DIRS": scratch,
        "XDG_RUNTIME_DIR": scratch,
        "XDG_STATE_HOME": scratch,
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
    }


def _binary_stamp(fd):
    info = os.fstat(fd)
    _require(
        stat.S_ISREG(info.st_mode)
        and stat.S_IMODE(info.st_mode) == 0o500
        and info.st_uid == os.geteuid()
        and 64 <= info.st_size <= resident._LIMIT
        and private_memory.is_sealed(fd)
    )
    return resident._snapshot(info)


def _check_digest(fd, stamp, expected, deadline):
    _require(
        type(expected) is str
        and re.fullmatch(r"[a-f0-9]{64}", expected) is not None
        and os.pread(fd, 7, 0) == b"\x7fELF\x02\x01\x01"
    )
    digest = hashlib.sha256()
    size = os.fstat(fd).st_size
    offset = 0
    while offset < size:
        _left(deadline)
        chunk = os.pread(fd, min(1024 * 1024, size - offset), offset)
        _require(chunk)
        digest.update(chunk)
        offset += len(chunk)
    _require(digest.hexdigest() == expected and _binary_stamp(fd) == stamp)


class Writer:
    """One bounded run with a process-local, independently verified parent gate.

    ``run`` borrows live guest ``prepared.pin(..., guest=True)`` pins, a
    caller-reviewed sealed native ELF and a private empty scratch directory.
    ``gate(phase, pins, fresh_ids, pid, deadline)`` must return those exact pins
    only after independently rechecking original stop, projection and held
    exclusion. At ARM it must also durably record the exact approved IDs
    before the writer starts; at DISPATCH it receives the still-owned child
    PID and must verify the same admission remains held. PROBE has no IDs or
    child PID. The parent holds custody between checks, through cleanup and
    independent stopped-store readback, including on an uncertain return.
    The parent also owns cleanup of the scratch directory and both temp
    children; a pending child can still need that directory.

    ``admit_spawn(pins, fresh_ids, deadline)`` holds the matching one-shot
    dispatch authority and yields the original pins solely around immediate
    writer creation. The separate post-spawn DISPATCH check must still admit
    that exact child before any stdin is sent.

    ``build_request`` receives the exact reaped capability result as keyword
    arguments ``capability_exit``, ``capability_reply`` and ``deadline``.
    The parent qualifies the ELF's early one-shot command, including that
    it never loads project/provider config or serves a listener. A capability
    string alone cannot supply that evidence.
    """

    def __init__(self):
        self._owner = os.getpid()
        self._spent = False
        self._child = self._pidfd = None
        self._ack = restore.NativeAcknowledgment.UNCONFIRMED
        self._writer_started = self._input = self._writer_reaped = False

    def _owner_current(self):
        _require(os.getpid() == self._owner and current_thread() is main_thread())

    def _observation(self):
        return Observation(
            self._ack,
            self._writer_started,
            self._input,
            self._writer_reaped,
            self._child is not None,
        )

    def _start(self, option, native, pins, env, deadline):
        with child_io._defer_sigint() as deliver:
            _left(deadline)
            _require(
                self._child is None
                and active_count() == 1
                and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL
                and signal.getsignal(signal.SIGPIPE) == signal.SIG_IGN
            )
            self._child = subprocess.Popen(
                (*_COMMAND, option),
                executable=f"/proc/{self._owner}/fd/{native}",
                cwd=f"/proc/{self._owner}/fd/{pins.cwd}",
                env=env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                close_fds=True,
                start_new_session=True,
                bufsize=0,
                umask=0o077,
            )
            self._writer_started = option == "--stdio"
            self._pidfd = os.pidfd_open(self._child.pid)
            deliver()

    def _exact_wait(self, deadline):
        if self._pidfd is None:
            # The direct child was never polled or waited by a different path.
            self._pidfd = os.pidfd_open(self._child.pid)
        if self._child.returncode is None and not child_io._exact_wait(
            self._child, self._pidfd, deadline
        ):
            return False
        self._writer_reaped = self._writer_started
        return True

    def _observe_cleanup(self, deadline):
        if self._child is None:
            return
        # A writer denied at the last gate receives an empty EOF. A writer
        # already sent input keeps its uncertain result if exchange failed.
        self._child.stdin.close()
        if self._exact_wait(deadline):
            with child_io._defer_sigint() as deliver:
                self._child.stdout.close()
                self._child.stderr.close()
                os.close(self._pidfd)
                self._child = self._pidfd = None
                deliver()

    def observe_cleanup(self, *, deadline):
        """Only observe/reap the same child. This cannot recover an acknowledgment."""
        self._owner_current()
        _left(deadline)
        try:
            self._observe_cleanup(deadline)
        except (KeyboardInterrupt, OSError, ValueError):
            pass
        return self._observation()

    def _capabilities(self, deadline):
        output, errors = history_recovery._bounded_exchange(
            self._child,
            b"",
            _left(deadline),
            (restore._NATIVE_REPLY_LIMIT, 0),
            reap=self._exact_wait,
        )
        code = self._child.returncode
        self._observe_cleanup(deadline)
        _require(not errors)
        return code, output, restore._native_limits(code, output)

    def _wait_exec(self, native, deadline):
        # Linux closes O_CLOEXEC errpipe and wakes vfork() inside execve()
        # before load_elf_binary() finishes swapping mm/exe_file and running
        # create_elf_tables() (which populates /proc/<pid>/cmdline and environ).
        # Wait briefly only while the still-alive direct child is visibly in
        # that in-flight execve() transition; _child_current() still performs
        # the full strict identity check immediately afterward.
        child = self._child
        proc = f"/proc/{child.pid}"
        settle_until = min(deadline, monotonic() + 5.0)
        with ExitStack() as stack:
            parent_exe = prepared._open(stack, "/proc/self/exe", guest._PROC)
            while True:
                _left(deadline)
                _require(os.waitid(os.P_PIDFD, self._pidfd, guest._PEEK) is None)
                with ExitStack() as probe:
                    try:
                        current_exe = prepared._open(probe, proc + "/exe", guest._PROC)
                    except FileNotFoundError:
                        # Transient NULL mm->exe_file during exec_mmap(); a
                        # zombie child fails the waitid check immediately.
                        _require(
                            os.waitid(os.P_PIDFD, self._pidfd, guest._PEEK) is None
                        )
                        settling = True
                    else:
                        if guest._same_fd(current_exe, native):
                            settling = not prepared._read_proc(
                                child.pid, "cmdline"
                            ) or not prepared._read_proc(child.pid, "environ")
                        elif guest._same_fd(current_exe, parent_exe):
                            settling = True
                        else:
                            return
                if not settling or monotonic() >= settle_until:
                    return
                sleep(min(0.002, max(0.0, settle_until - monotonic())))

    def _child_current(self, native, pins, env, deadline):
        _left(deadline)
        child = self._child
        _require(
            os.getsid(child.pid) == child.pid
            and os.waitid(os.P_PIDFD, self._pidfd, guest._PEEK) is None
        )
        proc = f"/proc/{child.pid}"
        _require(
            os.path.samestat(os.stat(proc + "/ns/mnt"), os.stat("/proc/self/ns/mnt"))
        )
        with ExitStack() as stack:
            for path, fd in (
                ("cwd", pins.cwd),
                ("exe", native),
            ):
                current = prepared._open(stack, proc + "/" + path, guest._PROC)
                _require(guest._same_fd(current, fd))
            root = prepared._open(stack, proc + "/root", guest._PROC)
            local = prepared._open(stack, "/", guest._PROC)
            _require(guest._same_fd(root, local))
            for index, pipe in enumerate((child.stdin, child.stdout, child.stderr)):
                info = os.fstat(pipe.fileno())
                _require(
                    stat.S_ISFIFO(info.st_mode)
                    and os.path.samestat(info, os.stat(f"{proc}/fd/{index}"))
                )
        _require(
            prepared._read_proc(child.pid, "cmdline")
            == b"\0".join(part.encode("ascii") for part in (*_COMMAND, "--stdio"))
            + b"\0"
        )
        expected = {os.fsencode(f"{name}={value}") for name, value in env.items()}
        observed = prepared._read_proc(child.pid, "environ").split(b"\0")
        _require(
            observed[-1] == b""
            and len(observed) == len(expected) + 1
            and set(observed[:-1]) == expected
            and os.waitid(os.P_PIDFD, self._pidfd, guest._PEEK) is None
        )
        _left(deadline)

    def run(
        self,
        pins,
        view,
        *,
        native_fd,
        sha256,
        scratch,
        gate,
        admit_spawn,
        build_request,
        deadline,
    ):
        self._owner_current()
        _require(not self._spent)
        self._spent = True
        try:
            _left(deadline)
            _require(
                hasattr(os, "P_PIDFD")
                and os.uname().machine == "x86_64"
                and _guest_view(pins)
                and type(view) is OriginalView
                and (view.cwd, view.home) == pins._paths
                and type(view.evidence) is prepared.PreparedEvidence
                and view.evidence == pins.evidence
                and all(fd is None for fd in pins.sqlite[1:])
                and type(view.project) is str
                and guest._PROJECT_ID.fullmatch(view.project) is not None
                and view.project != "global"
                and callable(admit_spawn)
            )
            scratch_path = prepared._path(scratch)
            _require(
                all(
                    not root.is_relative_to(scratch_path)
                    and not scratch_path.is_relative_to(root)
                    for root in (prepared._path(view.cwd), prepared._path(view.home))
                )
            )
            probe_env = _environment(view, scratch, "probe")
            writer_env = _environment(view, scratch, "writer")
            _require(
                sum(len(os.fsencode(value)) for value in writer_env.values()) <= 3072
            )
            with ExitStack() as stack:
                # Check pidfd support before allowing even a capability process.
                os.close(os.pidfd_open(self._owner))
                native = os.dup(native_fd)
                stack.callback(os.close, native)
                stamp = _binary_stamp(native)
                _check_digest(native, stamp, sha256, deadline)
                temp = stack.enter_context(resident._directory(scratch))
                resident._Profile._checked(temp)
                with os.scandir(temp) as rows:
                    _require(next(rows, None) is None)
                temp_mount = prepared._mount(temp)
                temps = {}
                for name in ("probe", "writer"):
                    os.mkdir(name, mode=0o700, dir_fd=temp)
                    temps[name] = prepared._inside(
                        stack, temp, name, prepared._DIR, temp_mount
                    )
                    resident._Profile._checked(temps[name])

                def check(*, empty=None):
                    _left(deadline)
                    pins.check(deadline)
                    _require(
                        prepared._file_stamp(os.fstat(pins.sqlite[0]))
                        == view.evidence.database
                        and prepared._mount(pins.sqlite[0]) == pins._mounts[1]
                        and not view.evidence.database[2] & 0o077
                        and _binary_stamp(native) == stamp
                    )
                    with resident._directory(scratch) as current:
                        _require(guest._same_fd(temp, current))
                        resident._Profile._checked(current)
                        with os.scandir(current) as rows:
                            _require(
                                {row.name for row in islice(rows, 3)} == temps.keys()
                            )
                        with ExitStack() as children:
                            for name, fd in temps.items():
                                path = prepared._inside(
                                    children, current, name, prepared._DIR, temp_mount
                                )
                                _require(guest._same_fd(fd, path))
                                resident._Profile._checked(path)
                    if empty is not None:
                        with os.scandir(temps[empty]) as rows:
                            _require(next(rows, None) is None)
                    resident._no_system_config()
                    _left(deadline)

                check()
                _require(gate(Phase.PROBE, pins, (), None, deadline) is pins)
                check(empty="probe")
                self._start("--capabilities", native, pins, probe_env, deadline)
                code, output, limits = self._capabilities(deadline)
                _require(gate(Phase.PROBE, pins, (), None, deadline) is pins)
                check()
                request = build_request(
                    capability_exit=code, capability_reply=output, deadline=deadline
                )
                _check_request(request, pins, view, limits)
                _require(
                    gate(Phase.ARM, pins, request.fresh_ids, None, deadline) is pins
                )
                check(empty="writer")
                with admit_spawn(pins, request.fresh_ids, deadline) as admitted:
                    _require(admitted is pins)
                    self._start("--stdio", native, pins, writer_env, deadline)
                self._wait_exec(native, deadline)
                self._child_current(native, pins, writer_env, deadline)
                _require(
                    gate(
                        Phase.DISPATCH,
                        pins,
                        request.fresh_ids,
                        self._child.pid,
                        deadline,
                    )
                    is pins
                )
                check()
                self._child_current(native, pins, writer_env, deadline)
                self._input = True
                result = request.exchange(self._child, self._pidfd, deadline=deadline)
                self._ack, self._writer_reaped = result.acknowledgment, result.reaped
        except (KeyboardInterrupt, Exception):
            pass
        finally:
            try:
                self._observe_cleanup(deadline)
            except (KeyboardInterrupt, Exception):
                pass
        return self._observation()

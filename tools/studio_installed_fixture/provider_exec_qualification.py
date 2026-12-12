"""Verify the preserved-FD ABI with the original workspace terminal bound."""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import re
import select
import signal
import stat
import subprocess
from subprocess import Popen
from time import monotonic
from weakref import WeakSet

from oc_box import web_named_protocol, workspace_control, workspace_podman
from oc_box.history_recovery import passive_workspace_mounts
from oc_box.opencode_v2_io import _wait_exact_child
from oc_box.studio_init_offer import _store_roots
from oc_box.web_manager_foreground import _ForegroundLaunch
from oc_box.web_studio_guest_durable_fence import _StartupReservation
from oc_box.web_studio_guest_passive_stop import CatatonitInit, _Init
from oc_box.web_studio_guest_prepared_carrier import Custody
from oc_box.web_studio_guest_resident_producer import HeldResidentOwner, _EnginePin
from oc_box.web_studio_installed import PassiveGeneration
from studio_guest_provider_driver import _pipe_stamp

from .provider_bootstrap import (
    CheckedFixtureProvider,
    _ENDPOINT,
    _ENV,
    _PYTHON,
    _bound_terminal,
)
from .provider_exec_fd import (
    CheckedPreservedFD,
    CredentialHandoff,
    GUEST_HANDOFF,
    QUALIFICATION_ROLES,
)
from .provider_guest_process import GuestProcess, _PROC_DIR, _read
from .provider_receipts import ProviderEvidenceRefused, _require as require


_REFUSED = "fixture-provider-preserved-fd-unqualified"
_UNCERTAIN = "fixture-provider-preserved-fd-cleanup-unverified"
_MAX_ELF = 256 * 1024 * 1024
_MAX_INFO = 128 * 1024
_SPENT = WeakSet()
_CASES = tuple(zip(QUALIFICATION_ROLES, (0, 47), strict=True))
_READY = b"studio-preserved-fd-ready\n"
_CONTROL = b"FINISH\n"
_FINISHED = b"studio-preserved-fd-finished\n"
_GUEST = (
    GUEST_HANDOFF
    + """\
import os
import resource
import select
import socket
import stat
import sys
from time import monotonic

def main():
    if not (
        len(sys.argv) == 1 and sys.flags.isolated and sys.flags.no_site
        and sys.dont_write_bytecode and os.getcwd() == "/"
        and dict(os.environ) == {"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"}
    ):
        return 1
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    control, report = os.fstat(0), os.fstat(1)
    if (
        not stat.S_ISFIFO(control.st_mode) or not stat.S_ISFIFO(report.st_mode)
        or (control.st_dev, control.st_ino) == (report.st_dev, report.st_ino)
    ):
        return 1
    verify_provider_fd(fd, hello)
    if os.write(1, ready) != len(ready):
        return 1
    until, received = monotonic() + 6, b""
    while select.select([0], [], [], max(0, until - monotonic()))[0]:
        chunk = os.read(0, len(finish) + 1 - len(received))
        if not chunk:
            if received == finish and os.write(1, finished) == len(finished):
                return code
            return 1
        received += chunk
        if not finish.startswith(received) or monotonic() >= until:
            return 1
    return 1

try:
    status = main()
except (Exception, KeyboardInterrupt):
    status = 1
sys.exit(status)
"""
)


def _before(deadline):
    remaining = deadline - monotonic()
    require(remaining > 0, _REFUSED)
    return remaining


def _argv(handoff, code):
    require(type(code) is int and (handoff.role, code) in _CASES, _REFUSED)
    return (
        _PYTHON,
        "-I",
        "-S",
        "-B",
        "-c",
        f"fd = {handoff.fd}\nhello = {handoff.hello!r}\n"
        f"ready = {_READY!r}\nfinish = {_CONTROL!r}\nfinished = {_FINISHED!r}\n"
        f"code = {code}\n{_GUEST}",
    )


@dataclass(frozen=True, repr=False, slots=True)
class ReviewedArtifacts:
    """Canonical path and independently approved SHA-256 for each deployed ELF."""

    podman: tuple[str, str]
    conmon: tuple[str, str]
    crun: tuple[str, str]


def _artifact(stack, review, deadline):
    require(type(review) is tuple and len(review) == 2, _REFUSED)
    path, digest = review
    require(
        type(path) is str
        and Path(path).is_relative_to("/usr")
        and type(digest) is str
        and re.fullmatch(r"[a-f0-9]{64}", digest),
        _REFUSED,
    )
    pin = workspace_podman._pin(stack, path, 0, owner=0, directory=False)
    actual = sha256()
    with open(f"/proc/self/fd/{pin.fd}", "rb") as stream:
        info = os.fstat(stream.fileno())
        require(
            os.path.samestat(info, os.fstat(pin.fd))
            and 4 <= info.st_size <= _MAX_ELF
            and info.st_mode & 0o111
            and not info.st_mode & 0o7022,
            _REFUSED,
        )
        magic = stream.read(4)
        require(magic == b"\x7fELF", _REFUSED)
        actual.update(magic)
        left = info.st_size - len(magic)
        while left:
            _before(deadline)
            chunk = stream.read(min(left, 256 * 1024))
            require(chunk, _REFUSED)
            actual.update(chunk)
            left -= len(chunk)
        require(not stream.read(1) and actual.hexdigest() == digest, _REFUSED)
    pin.recheck()
    return pin


def _monitor_args(raw, container, runtime, roots):
    """Check stock conmon exec identity without exposing its raw arguments."""
    require(raw.endswith(b"\0"), _REFUSED)
    args = raw[:-1].split(b"\0")
    require(len(args) >= 16, _REFUSED)
    session = args[6]
    require(re.fullmatch(rb"[a-f0-9]{64}", session), _REFUSED)
    candidates = roots if isinstance(roots, tuple) else (roots,)
    matched = any(
        args[1:13]
        == [
            b"--api-version",
            b"1",
            b"-c",
            container.encode("ascii"),
            b"-u",
            session,
            b"-r",
            os.fsencode(runtime),
            b"-b",
            os.fsencode(
                root
                / "overlay-containers"
                / container
                / "userdata"
                / session.decode("ascii")
            ),
            b"-p",
            os.fsencode(
                root
                / "overlay-containers"
                / container
                / "userdata"
                / session.decode("ascii")
                / "exec_pid"
            ),
        ]
        for root in candidates
    )
    require(
        matched
        and all(args.count(flag) == 1 for flag in (b"-i", b"-e", b"--exec-attach"))
        and b"-t" not in args
        and b"--terminal" not in args,
        _REFUSED,
    )
    return session


def _parent(guest):
    rows = re.findall(
        rb"^PPid:[\t ]+([0-9]+)$", _read(guest._guest, "status", 16384), re.M
    )
    require(len(rows) == 1 and int(rows[0]) > 1, _REFUSED)
    return int(rows[0])


def _monitor(guest, conmon, crun, generation, deadline, *, startup=False):
    """The live subreaper must be the reviewed conmon for this exec/store."""
    for _ in range(2):
        _before(deadline)
        guest.live()
        pid = _parent(guest)
        with ExitStack() as stack:
            handle = os.pidfd_open(pid)
            stack.callback(os.close, handle)
            directory = os.open(str(pid), _PROC_DIR, dir_fd=guest._proc)
            stack.callback(os.close, directory)
            watch = select.poll()
            watch.register(handle, select.POLLIN)
            executable = os.stat("exe", dir_fd=directory)
            require(_parent(guest) == pid and not watch.poll(0), _REFUSED)
            if startup and os.path.samestat(executable, os.fstat(crun.fd)):
                # HELLO can arrive before crun exits and conmon adopts this
                # same guest. Wait once for that pinned process to exit.
                startup = False
                require(watch.poll(max(1, int(_before(deadline) * 1000))), _REFUSED)
                continue
            require(os.path.samestat(executable, os.fstat(conmon.fd)), _REFUSED)
            session = _monitor_args(
                _read(directory, "cmdline", 16384),
                generation.container_id,
                crun.path,
                (generation.store[0][0], generation.store[1][0]),
            )
            require(_parent(guest) == pid and not watch.poll(0), _REFUSED)
            guest.live()
            return pid, session
    require(False, _REFUSED)


class _Streams:
    """One direct child. Cancellation only closes original pipes and waits."""

    def __init__(self, child):
        self.child = child
        self.pid = child.pid
        self.streams = child.stdin, child.stdout
        self.stamps = tuple(_pipe_stamp(stream) for stream in self.streams)
        self.closed = set()
        require(
            type(child) is Popen
            and child.stderr is None
            and child.returncode is None
            and self.streams[0].writable()
            and self.streams[1].readable()
            and self.stamps[0][1:] != self.stamps[1][1:],
            _REFUSED,
        )
        for fd, *_ in self.stamps:
            os.set_blocking(fd, False)

    def _fd(self, index):
        stream = self.streams[index]
        require(
            (self.child.stdin, self.child.stdout)[index] is stream
            and _pipe_stamp(stream) == self.stamps[index]
            and not os.get_blocking(stream.fileno()),
            _REFUSED,
        )
        return stream.fileno()

    def original(self, command, executable):
        require(
            signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL
            and self.child.pid == self.pid
            and self.child.args == command
            and self.child.returncode is None
            and os.waitid(os.P_PID, self.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            is None
            and os.path.samestat(
                os.stat(f"/proc/{self.pid}/exe"), os.fstat(executable.fd)
            ),
            _REFUSED,
        )

    def expect(self, data, deadline):
        fd = self._fd(1)
        watch = select.poll()
        watch.register(fd, select.POLLIN)
        while True:
            require(watch.poll(max(1, int(_before(deadline) * 1000))), _REFUSED)
            _before(deadline)
            part = os.read(self._fd(1), len(data) or 1)
            if not data:
                require(part == b"", _REFUSED)
                return
            require(part and data.startswith(part), _REFUSED)
            data = data[len(part) :]
            if not data:
                return

    def _close(self, index):
        if index not in self.closed:
            self._fd(index)
            self.streams[index].close()
            self.closed.add(index)

    def finish(self, code, deadline):
        _before(deadline)
        require(os.write(self._fd(0), _CONTROL) == len(_CONTROL), _REFUSED)
        self._close(0)
        self.expect(_FINISHED, deadline)
        self.expect(b"", deadline)
        self._close(1)
        self.wait(deadline)
        require(self.child.returncode == code, _REFUSED)

    def wait(self, deadline):
        require(
            self.child.pid == self.pid
            and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL,
            _REFUSED,
        )
        _wait_exact_child(self.child, _before(deadline))

    def cancel(self, deadline):
        for index in (0, 1):
            try:
                self._close(index)
            except (OSError, ValueError):
                pass
        if self.child.returncode is None:
            self.wait(deadline)
        return len(self.closed) == 2


class PreservedFDQualification:
    """One owner-thread qualification; retain this object if cleanup is uncertain."""

    def __init__(self, run, artifacts, *, image_id, observe_profile):
        self.run, self.artifacts = run, artifacts
        self.image, self.observe_profile = image_id, observe_profile
        self._resources = ExitStack()
        self._streams = self._guest = self._child = None
        self._started = self._cleaned = self._live = self._used = False

    @property
    def cleanup_confirmed(self):
        return not self._started or self._cleaned

    def _capture(self, deadline):
        run = self.run
        require(type(run) is _ForegroundLaunch and run not in _SPENT, _REFUSED)
        _SPENT.add(run)
        require(
            type(owner := run.owner) is HeldResidentOwner
            and type(custody := owner.custody) is Custody
            and custody._fixture is None
            and run._workspace_only is True
            and run._send_only_chat is True
            and type(self.artifacts) is ReviewedArtifacts
            and type(self.image) is str
            and re.fullmatch(r"[a-f0-9]{64}", self.image)
            and callable(self.observe_profile)
            and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL,
            _REFUSED,
        )
        self.owner, self.identity = owner, owner.identity
        self.producer = producer = owner._producer
        self.scope = owner.owner._retained_studio
        self.generation = generation = self.scope._passive_generation
        require(
            type(generation) is PassiveGeneration
            and type(generation.prefix) is _EnginePin
            and type(generation.init) is CatatonitInit
            and type(generation.reservation) is _StartupReservation
            and generation.reservation is producer._startup
            and generation.prefix is producer._engine is producer._proof._engine
            and generation.native_send_review is owner.native_send_review
            and (
                bound := _bound_terminal(
                    run, custody, self.identity, generation.native_send_review.root
                )
            )
            is not None
            and generation.container_id == self.identity.container_id
            and generation.started_at == self.identity.started_at
            and generation.workspace == self.identity.workspace_id
            and generation.environment == producer._plan.engine_environment,
            _REFUSED,
        )
        self.terminal = bound
        self.prefix = generation.prefix()
        self.env = dict(generation.environment)
        self.init = None
        require(
            type(self.prefix) is tuple
            and len(self.prefix) == 2
            and self.prefix[1] == "--remote=false"
            and re.fullmatch(rf"/proc/{os.getpid()}/fd/[1-9][0-9]*", self.prefix[0]),
            _REFUSED,
        )
        self._local()
        self.podman, self.conmon, self.crun = (
            _artifact(self._resources, artifact, deadline)
            for artifact in (
                self.artifacts.podman,
                self.artifacts.conmon,
                self.artifacts.crun,
            )
        )
        pins = (self.podman, self.conmon, self.crun)
        require(len({pin.stamp[:2] for pin in pins}) == len(pins), _REFUSED)
        self._current(deadline)
        profile = self.observe_profile(self.identity, min(deadline, monotonic() + 25))
        require(
            type(profile) is CheckedFixtureProvider
            and profile.owner is self.identity
            and profile.review is generation.native_send_review
            and profile.terminal is self.terminal
            and profile.endpoint == _ENDPOINT
            and profile.synthetic_text_only is True
            and profile.credential_free is True,
            _REFUSED,
        )
        self._current(deadline)

    def _local(self):
        require(
            self.owner._control_withheld()
            and self.scope._original_resident_launch() is self.run
            and self.scope._passive_generation is self.generation
            and self.run.owner is self.owner
            and self.run.outcome is None
            and self.run._identity is self.owner.identity is self.identity
            and _bound_terminal(
                self.run,
                self.owner.custody,
                self.identity,
                self.generation.native_send_review.root,
            )
            is self.terminal
            and self.owner.native_send_review is self.generation.native_send_review
            and self.producer._engine is self.generation.prefix
            and self.generation.prefix() == self.prefix
            and workspace_control.unchanged(self.producer._path, self.owner.stop_token),
            _REFUSED,
        )

    def _current(self, deadline):
        self._local()
        for pin in (self.podman, self.conmon, self.crun):
            pin.recheck()
        require(
            os.path.samestat(os.stat(self.prefix[0]), os.fstat(self.podman.fd)),
            _REFUSED,
        )
        ident, producer = self.identity, self.producer
        fence_until = min(deadline, monotonic() + 9)
        self.owner.run.check_live_borrow(ident, deadline=fence_until)
        require(producer._active(fence_until) is ident, _REFUSED)
        box = producer._box
        with box.captured_output(private=True) as output:
            result = box.run(
                [*self.prefix, "info", "--format=json"],
                cwd="/",
                env=self.env,
                private=True,
                check=False,
                timeout=_before(deadline),
                stdin=subprocess.DEVNULL,
                stdout=output,
                stderr=subprocess.DEVNULL,
            )
            output.seek(0)
            raw = output.read(_MAX_INFO + 1)
        require(result.returncode == 0 and 0 < len(raw) <= _MAX_INFO, _REFUSED)
        info = workspace_podman._json(raw)
        host = info["host"]
        require(
            _store_roots(info) == self.generation.store
            and host["conmon"]["path"] == self.conmon.path
            and host["ociRuntime"]["path"] == self.crun.path,
            _REFUSED,
        )
        container = web_named_protocol._inspect_one(
            box,
            "container",
            ident.container_id,
            env=self.env,
            engine=self.prefix,
            deadline=deadline,
        )
        state, config, network = (
            container["State"],
            container["HostConfig"],
            container["NetworkSettings"],
        )
        require(
            container["Id"] == ident.container_id
            and container["Image"].removeprefix("sha256:") == self.image
            and state["StartedAt"] == ident.started_at
            and state["Status"] == "running"
            and state["Running"] is True
            and state["Paused"] is False
            and state["Restarting"] is False
            and container["OCIRuntime"] == "crun"
            and config["NetworkMode"] == "none"
            and config["Privileged"] is False
            and config["PublishAllPorts"] is False
            and config["PortBindings"] in (None, {})
            and network["Ports"] in (None, {})
            and passive_workspace_mounts(box, producer._proof.data, container)
            == self.generation.mounts,
            _REFUSED,
        )
        if self.init is None:
            self.init = _Init(
                self._resources, state["Pid"], approved_init=self.generation.init
            )
        require(self.init._pid == state["Pid"], _REFUSED)
        self.init.current()
        self._local()
        _before(deadline)

    def _probe(self, role, code, deadline):
        self._current(deadline)
        self._streams = self._guest = None
        with CredentialHandoff(role) as handoff:
            argv = _argv(handoff, code)
            with workspace_control.admission(
                self.producer._path, timeout=min(5, _before(deadline))
            ):
                self._local()
                fd = handoff.launch_fd()
                command = (
                    *self.prefix,
                    "exec",
                    "-i",
                    "--detach-keys=",
                    "--privileged=false",
                    f"--preserve-fd={fd}",
                    "--workdir",
                    "/",
                    self.identity.container_id,
                    *_ENV,
                    *argv,
                )
                self._started, self._cleaned = True, False
                self._child = Popen(
                    command,
                    cwd="/",
                    env=self.env,
                    close_fds=True,
                    pass_fds=(fd,),
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    bufsize=0,
                    shell=False,
                    text=False,
                )
                self._streams = _Streams(self._child)
                handoff.launched()
            self._streams.original(command, self.podman)
            with handoff.claim(deadline) as (pid, pidfd):
                self._guest = GuestProcess(
                    self._resources,
                    pid=pid,
                    pidfd=pidfd,
                    endpoint=(fd, handoff.stamp),
                    transport=self._child,
                    init=self.init,
                    argv=argv,
                    native_pid=self.identity.native_pid,
                )
            monitor = _monitor(
                self._guest,
                self.conmon,
                self.crun,
                self.generation,
                deadline,
                startup=True,
            )
            self._streams.original(command, self.podman)
            self._local()
            handoff.release(deadline)
        self._streams.expect(_READY, deadline)
        self._guest.endpoint_dropped()
        require(
            _monitor(self._guest, self.conmon, self.crun, self.generation, deadline)
            == monitor,
            _REFUSED,
        )
        self._streams.original(command, self.podman)
        self._local()
        self._streams.finish(code, deadline)
        self._guest.reaped(deadline)
        self._cleaned = True
        self._current(deadline)
        return monitor[1]

    @contextmanager
    def open(self, *, deadline):
        """Return the checked capability for the lifetime of these exact pins."""
        require(not self._used, _REFUSED)
        self._used = True
        try:
            require(0 < _before(deadline) <= 90, _REFUSED)
            self._capture(deadline)
            sessions = []
            for role, code in _CASES:
                sessions.append(
                    self._probe(role, code, min(deadline, monotonic() + 15))
                )
            require(len(set(sessions)) == len(_CASES), _REFUSED)
        except (Exception, KeyboardInterrupt) as error:
            if self._started and not self._cleaned and self._streams is not None:
                try:
                    until = monotonic() + 2
                    if self._streams.cancel(until) and self._guest is not None:
                        self._guest.reaped(until)
                        self._cleaned = True
                except (Exception, KeyboardInterrupt):
                    pass
            if self.cleanup_confirmed:
                self._resources.close()
            if isinstance(error, KeyboardInterrupt):
                raise
            raise ProviderEvidenceRefused(
                _REFUSED if self.cleanup_confirmed else _UNCERTAIN
            ) from None

        def current(until):
            if not self._live:
                return None
            self._live = False  # Refusal, re-entry and interruption are sticky.
            try:
                self._current(min(until, deadline))
            except Exception:
                return None
            self._live = True
            return checked

        checked = CheckedPreservedFD(self.identity, self.generation.prefix, current)
        self._live = True
        try:
            yield checked
        finally:
            self._live = False
            self._resources.close()

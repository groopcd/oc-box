"""Providerless exec admission for an already registered Studio relay."""

import base64
from contextlib import ExitStack
import math
import os
from pathlib import Path
import socket
import subprocess
import sys
from threading import Event, current_thread
from time import monotonic

if __package__:
    from . import (
        web_guest_duplex_host,
        web_guest_duplex_worker,
        web_guest_worker_drain,
        web_named_native_profile,
        web_studio_guest_binding,
        web_studio_guest_prepared_profile,
        web_studio_send,
        web_studio_guest_terminal_loan,
        workspace_control,
    )
else:
    import web_guest_duplex_host
    import web_guest_duplex_worker
    import web_guest_worker_drain
    import web_named_native_profile
    import web_studio_guest_binding
    import web_studio_guest_prepared_profile
    import web_studio_send
    import web_studio_guest_terminal_loan
    import workspace_control


class GuestExecError(ValueError):
    def __init__(self):
        super().__init__("The original Studio guest relay could not be admitted.")


_LOAN_WORKER = """\
import os, socket, sys, types
fd, port = (int(item) for item in sys.argv[1:])
try:
    if fd < 3 or not os.get_inheritable(fd):
        raise ValueError()
    os.set_inheritable(fd, False)
    module = types.ModuleType("_studio_duplex_loan")
    sys.modules[module.__name__] = module
    exec(compile(source, "<studio-duplex-worker>", "exec"), vars(module))
    module.run_owner_verified(socket.socket(fileno=fd), port)
except (OSError, ValueError):
    raise SystemExit(1)
"""


def _worker_source():
    with Path(web_guest_duplex_worker.__file__).open("rb") as stream:
        source = stream.read(65537)
    if not 0 < len(source) <= 65536:
        raise GuestExecError()
    return source


def _command(binding):
    port = web_named_native_profile.named_native_port(binding.identity.endpoint)
    owner = binding.owner
    resident = _resident_lease(binding)
    # Read only the installed, fixed worker; neither request paths nor a
    # caller-selected executable, endpoint, or environment reach the command.
    source = _worker_source()
    return owner.owner.box.ContainerCommand(
        [
            *(("podman",) if resident is None else owner._producer._engine()),
            "exec",
            "-i",
            "--workdir",
            "/",
            binding.identity.container_id,
            "/usr/bin/env",
            "-i",
            "PATH=/usr/bin:/bin",
            "/usr/bin/python3",
            "-I",
            "-S",
            "-B",
            "-c",
            source.decode("utf-8"),
            str(port),
            *(() if resident is None else (str(binding.identity.native_pid),)),
        ],
        dict(
            owner._engine_env
            if resident is None
            else owner._producer._plan.engine_environment
        ),
    )


def _resident_lease(binding):
    if type(binding) is web_studio_guest_binding._ResidentLease:
        return binding
    if type(binding) is web_studio_guest_binding._ManagedBinding:
        return binding._resident
    return None


def _bound_socket_client(owner, identity):
    """Select the original carrier's transport before any worker can spawn."""
    custody = owner.custody
    held = getattr(custody, "_held", None)
    channel = getattr(custody, "_terminal_socket_client", None)
    scope = getattr(held, "_scope", None)
    if (
        held is not None
        and type(scope) is not web_studio_guest_prepared_profile.PreparedScope
    ):
        raise GuestExecError()
    intent = None if scope is None else scope.terminal_intent
    if intent is None:
        if channel is not None:
            raise GuestExecError()
        return None
    if (
        type(intent) is not web_studio_guest_prepared_profile.TerminalIntent
        or type(channel) is not web_studio_guest_terminal_loan.OwnerSocketClient
        or channel._seal != scope.seal
        or channel._seal != custody._seal
        or channel._port
        != web_named_native_profile.named_native_port(identity.endpoint)
        or scope.run
        != (
            identity.workspace_id,
            identity.container_id,
            identity.started_at,
            identity.generation,
        )
    ):
        raise GuestExecError()
    if __package__:
        from .web_studio_guest_prepared_carrier import _TerminalBinding
    else:
        from web_studio_guest_prepared_carrier import _TerminalBinding

    bound = custody._first_terminal
    if (
        type(bound) is not _TerminalBinding
        or custody._terminal_uncertain is not False
        or getattr(bound.pin.foreground, "_terminal_binding", None) is not bound
        or bound.created.identity is not identity
        or bound.created.session_id != intent.root
        or bound.created.directory != scope.cwd
    ):
        raise GuestExecError()
    return channel


def _observe_native(tunnel, resident, check, deadline):
    """The original native PID must authenticate on this very TCP connection."""
    ident = resident.identity
    authority = ident.endpoint.removeprefix("http://")
    auth = base64.b64encode(
        ("opencode:" + resident.owner.ready.password).encode("ascii")
    )
    request = (
        web_guest_duplex_worker._INFO_REQUEST_LINE
        + b"Host: "
        + authority.encode("ascii")
        + b"\r\nAuthorization: Basic "
        + auth
        + b"\r\nAccept: application/json\r\nAccept-Encoding: identity"
        + b"\r\nConnection: keep-alive\r\n\r\n"
    )
    pending = None

    def step():
        left = deadline - monotonic()
        if left <= 0 or not check() or tunnel.ended:
            raise GuestExecError()
        tunnel.advance(milliseconds=min(25, int(left * 1000)))

    def recv(size):
        nonlocal pending
        while not pending:
            frame = tunnel.receive()
            if frame is not None:
                pending = memoryview(frame)
                break
            step()
        chunk = bytes(pending[:size])
        pending = pending[len(chunk) :]
        if not pending:
            pending = None
            tunnel.consumed()
        return chunk

    tunnel.open()
    while not tunnel.ready:
        step()
    if not check() or not tunnel.send(request):
        raise GuestExecError()
    raw = web_studio_send._read_reply(recv, closing=False, limit=8192, raw=True)
    observed = web_named_native_profile.named_native_info(
        web_named_native_profile.named_native_json(raw), ident.version, ident.endpoint
    )
    if pending or observed["pid"] != ident.native_pid or not check():
        raise GuestExecError()
    # Readiness is not a second connection. Flush the last credit and ensure
    # no extra HTTP bytes were already queued before handing the stream over.
    while tunnel._queued_data is not None or tunnel._rx_credit is not None:
        step()
    tunnel.advance(milliseconds=0)
    if (
        tunnel.ended
        or tunnel.receive() is not None
        or tunnel._header is not None
        or tunnel._input
        or not check()
    ):
        raise GuestExecError()
    tunnel._seal_native_borrow(ident)


class _DuplexProcess:
    """Private process mechanics. The caller must own and count the scope."""

    def __init__(self):
        self._thread = current_thread()
        self._spent = self._attempted = self._retired = self._confirmed = False
        self._child = self._tunnel = None

    def _thread_check(self):
        if current_thread() is not self._thread:
            raise GuestExecError()

    def _begin(self, deadline):
        self._thread_check()
        if (
            self._retired
            or self._spent
            or type(deadline) not in (int, float)
            or not monotonic() < deadline < math.inf
        ):
            raise GuestExecError()
        self._spent = True

    def _spawn_socket_worker(self, channel, *, deadline, current):
        until = min(deadline, monotonic() + web_studio_guest_terminal_loan._WINDOW)
        with ExitStack() as held:
            stream = channel.take(deadline=until, into=held)
            fd, port = stream.fileno(), channel._port
            if (
                not current(deadline)
                or fd < 3
                or os.get_inheritable(fd)
                or stream.family != socket.AF_INET
                or stream.type != socket.SOCK_STREAM
                or stream.getpeername() != ("127.0.0.1", port)
                or stream.getsockname()[0] != "127.0.0.1"
            ):
                raise GuestExecError()
            bootstrap = "source = " + repr(_worker_source()) + "\n" + _LOAN_WORKER
            if not current(deadline):
                raise GuestExecError()
            self._attempted = True
            self._child = subprocess.Popen(
                [sys.executable, "-I", "-S", "-B", "-c", bootstrap, str(fd), str(port)],
                env={},
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                bufsize=0,
                close_fds=True,
                pass_fds=(fd,),
                cwd="/",
                start_new_session=True,
            )

    def _spawn_exec_worker(self, command):
        # Set before Popen. A startup exception does not prove that no exact
        # exec entered the container.
        self._attempted = True
        self._child = subprocess.Popen(
            command,
            env=command.environment,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            bufsize=0,
            close_fds=True,
            cwd="/",
            start_new_session=True,
        )

    def start(self, binding, *, deadline, current, running=None, inspect=True):
        self._begin(deadline)
        try:
            resident = _resident_lease(binding)
            if not current(deadline):
                raise GuestExecError()
            channel = (
                None
                if resident is None
                else _bound_socket_client(resident.owner, resident.identity)
            )
            command = _command(binding) if channel is None else None
            owner = binding.owner.owner
            with workspace_control.admission(
                owner.path, timeout=min(10.0, max(0.0, deadline - monotonic()))
            ):
                if not current(deadline):
                    raise GuestExecError()
                if resident is not None and (
                    resident.current(deadline, inspect=inspect) is not binding.identity
                    or _bound_socket_client(resident.owner, resident.identity)
                    is not channel
                    or not current(deadline)
                ):
                    raise GuestExecError()
                if channel is None:
                    self._spawn_exec_worker(command)
                else:
                    self._spawn_socket_worker(
                        channel, deadline=deadline, current=current
                    )
                self._tunnel = web_guest_duplex_host.DuplexHost(self._child)
            if not current(deadline):
                raise GuestExecError()
            if resident is not None:
                _observe_native(self._tunnel, resident, running, deadline)
                if not current(deadline):
                    raise GuestExecError()
            return self._tunnel
        except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
            raise GuestExecError() from None

    def retire(self):
        self._thread_check()
        if self._retired:
            return self._confirmed
        self._retired = True
        self._confirmed = not self._attempted or (
            self._tunnel is not None and self._tunnel.close() is True
        )
        return self._confirmed


class GuestDuplexExec:
    """Spend one registered tunnel activity, not an OpenCode job receipt.

    The private caller owns the original owner/gateway and must close this
    activity before leaving its worker. Retain the same object on uncertainty.
    Never force local termination or replace a missing transport receipt.
    """

    def __init__(self, binding, workers, use):
        if (
            type(workers) is not web_guest_worker_drain.AcceptedWorkers
            or type(use) is not web_guest_worker_drain.AcceptedWorker
            or not web_studio_guest_binding._accepts_worker_registry(binding, workers)
        ):
            raise GuestExecError()
        self._binding = binding
        self._workers = workers
        self._use = use
        self._process = _DuplexProcess()
        self._canceled = Event()
        # A failed receipt must leave the exact attempted exec reachable
        # from its pinned worker record, not just a disconnected Event.
        self._activity = workers.admit(use, wake=self._wake)
        if self._activity is None:
            raise GuestExecError()
        self._retired = self._confirmed = False

    @property
    def _child(self):
        return self._process._child

    @property
    def _tunnel(self):
        return self._process._tunnel

    def _wake(self):
        self._canceled.set()

    def _live(self, deadline):
        binding = self._binding
        return (
            monotonic() < deadline
            and not self._canceled.is_set()
            and self._workers.current(self._use)
            and binding.current() is binding.native.binding
            and not self._canceled.is_set()
            and self._workers.current(self._use)
            and monotonic() < deadline
        )

    def start(self, *, deadline):
        if _resident_lease(self._binding) is None:
            return self._process.start(
                self._binding, deadline=deadline, current=self._live
            )
        try:
            return self._process.start(
                self._binding,
                deadline=deadline,
                current=self._live,
                running=lambda: (
                    not self._canceled.is_set() and self._workers.current(self._use)
                ),
            )
        except Exception:
            # The same Gateway may not try a different native listener.
            self._binding._retired.set()
            raise

    def retire(self):
        """Discharge only this activity, with no native work or history claim."""
        self._process._thread_check()
        if self._retired:
            return self._confirmed
        self._retired = True
        try:
            eligible = self._process.retire()
        except BaseException:
            self._workers.complete(self._use, self._activity, confirmed=False)
            raise
        self._confirmed = self._workers.complete(
            self._use, self._activity, confirmed=eligible
        )
        return self._confirmed

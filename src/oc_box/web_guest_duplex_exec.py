"""Providerless exec admission for an already registered Studio relay."""

import base64
import math
from pathlib import Path
import subprocess
from threading import current_thread
from time import monotonic

if __package__:
    from . import (
        web_guest_duplex_host,
        web_guest_duplex_worker,
        web_named_native_profile,
        web_studio_send,
        workspace_control,
    )
else:
    import web_guest_duplex_host
    import web_guest_duplex_worker
    import web_named_native_profile
    import web_studio_send
    import workspace_control


class GuestExecError(ValueError):
    def __init__(self):
        super().__init__("The original Studio guest relay could not be admitted.")


def _worker_source():
    with Path(web_guest_duplex_worker.__file__).open("rb") as stream:
        source = stream.read(65537)
    if not 0 < len(source) <= 65536:
        raise GuestExecError()
    return source


def _command(binding):
    port = web_named_native_profile.named_native_port(binding.identity.endpoint)
    owner = binding.owner
    # Read only the installed, fixed worker; neither request paths nor a
    # caller-selected executable, endpoint, or environment reach the command.
    source = _worker_source()
    return owner.owner.box.ContainerCommand(
        [
            "podman",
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
        ],
        dict(owner._engine_env),
    )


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

    def start(self, binding, *, deadline, current):
        self._begin(deadline)
        try:
            if not current(deadline):
                raise GuestExecError()
            command = _command(binding)
            owner = binding.owner.owner
            with workspace_control.admission(
                owner.path, timeout=min(10.0, max(0.0, deadline - monotonic()))
            ):
                if not current(deadline):
                    raise GuestExecError()
                self._spawn_exec_worker(command)
                self._tunnel = web_guest_duplex_host.DuplexHost(self._child)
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

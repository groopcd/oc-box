"""One opt-in Factory coordinator for an existing private oc-box workspace."""

import fcntl
import os
import socket
import stat
import uuid
from contextlib import contextmanager, suppress

if __package__:
    from . import factory_client, workspace_service
    from . import factory_orch_protocol as orch_protocol
    from .factory_client import FactoryError
else:
    import factory_client
    import factory_orch_protocol as orch_protocol
    import workspace_service
    from factory_client import FactoryError

_DIR_FLAGS = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC


def _owned(info, kind):
    return (
        kind(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077
    )


@contextmanager
def _state_directory(registration, workspace_id):
    if (
        registration.parent.name != workspace_id
        or registration.name != "workspace.json"
    ):
        raise FactoryError("unavailable")
    outer = os.open(registration.parent, _DIR_FLAGS)
    directory = lock = None
    try:
        if not _owned(os.fstat(outer), stat.S_ISDIR):
            raise FactoryError("storage")
        try:
            os.mkdir("factory", mode=0o700, dir_fd=outer)
        except FileExistsError:
            pass
        os.fsync(outer)
        directory = os.open("factory", _DIR_FLAGS, dir_fd=outer)
        if not _owned(os.fstat(directory), stat.S_ISDIR):
            raise FactoryError("storage")
        lock = os.open(
            "lock",
            os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            0o600,
            dir_fd=directory,
        )
        info = os.fstat(lock)
        if not _owned(info, stat.S_ISREG) or info.st_nlink != 1:
            raise FactoryError("storage")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise FactoryError("already-serving") from None
        yield directory
    finally:
        for descriptor in (lock, directory, outer):
            if descriptor is not None:
                os.close(descriptor)


def _snapshot(orchestrator):
    """The reply that says the launching window is still there. Older releases
    also expect a queue state and the workflow and run lists, which stay empty."""
    return {
        "workspace_id": orchestrator.workspace_id,
        "generation": orchestrator.generation,
        "ready": True,
        "paused": False,
        "capabilities": [orch_protocol.CAPABILITY, *orch_protocol.FEATURES],
        "workflows": [],
        "runs": [],
    }


def _answer(stream, orchestrator, owner_is_current):
    stream.settimeout(1)
    if not factory_client.same_user(stream):
        return
    workspace_id = orchestrator.workspace_id
    response = {"version": factory_client.VERSION, "workspace_id": workspace_id}
    limit, ascii_only = factory_client.REPLY_LIMIT, True
    try:
        request = factory_client.read_record(stream, orch_protocol.REQUEST_LIMIT)
        if (
            set(request) - {"generation"}
            != {"version", "workspace_id", "action", "payload"}
            or request["version"] != factory_client.VERSION
            or request["workspace_id"] != workspace_id
            or not isinstance(request["action"], str)
            or type(request["payload"]) is not dict
        ):
            raise FactoryError("invalid")
        action = request["action"]
        if action in orch_protocol.ACTIONS:
            # Orchestrator actions check the container, not the launching owner.
            limit, ascii_only = factory_client.reply_limit(action), False
            generation = request.get("generation")
            if generation not in (None, orchestrator.generation) or (
                generation is None and action in orch_protocol.WRITE_ACTIONS
            ):
                raise FactoryError("unavailable")
            response["data"] = orchestrator.handle(action, request["payload"])
        else:
            factory_client.encode_record(
                request, factory_client.REQUEST_LIMIT, ensure_ascii=False
            )
            if not owner_is_current():
                raise FactoryError("owner-gone")
            generation = request.get("generation", orchestrator.generation)
            if generation != orchestrator.generation:
                raise FactoryError("unavailable")
            if action != "snapshot" or request["payload"]:
                raise FactoryError("invalid")
            response["data"] = _snapshot(orchestrator)
    except FactoryError as exc:
        response["error"] = exc.code
    except (ValueError, RecursionError):
        response["error"] = "invalid"
    stream.sendall(
        factory_client.encode_record(response, limit, ensure_ascii=ascii_only)
    )


def _owner_socket_stamp(address):
    try:
        info = address.lstat()
    except OSError:
        return None
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid():
        return None
    return info.st_dev, info.st_ino, info.st_ctime_ns


def _owner_is_ready(address, stamp, peer_pid, workspace_id):
    if _owner_socket_stamp(address) != stamp:
        return False
    try:
        with socket.socket(socket.AF_UNIX) as stream:
            stream.settimeout(0.5)
            stream.connect(str(address))
            if not factory_client.same_user(stream, peer_pid=peer_pid):
                return False
            stream.sendall(
                factory_client.encode_record(
                    {"action": "factory-readiness", "workspace": workspace_id}, 512
                )
            )
            ready = factory_client.read_record(stream, 512, timeout=0.5) == {
                "ready": True
            }
            return ready and _owner_socket_stamp(address) == stamp
    except (OSError, ValueError, RecursionError):
        return False


def _serving(owner_is_current, orchestrator, detached):
    """Whether the coordinator has a reason to keep answering."""
    if orchestrator.shutdown_requested:
        return False
    if not detached:
        return owner_is_current() or orchestrator.active()
    if orchestrator.lost:
        return False
    if owner_is_current():
        return not orchestrator.idle_expired()
    # Unfinished runs keep it, a ready one included: its plan, findings and check
    # output exist only here.
    return orchestrator.keeps_serving() or orchestrator.asked_within(
        orch_protocol.GRACE_SECONDS
    )


def _listen(endpoint, orchestrator, owner_is_current, *, ready=None, detached=False):
    with socket.socket(socket.AF_UNIX) as server:
        if os.path.lexists(endpoint):
            if not _owned(endpoint.lstat(), stat.S_ISSOCK):
                raise FactoryError("storage")
            with socket.socket(socket.AF_UNIX) as probe:
                probe.settimeout(1)
                try:
                    probe.connect(str(endpoint))
                except ConnectionRefusedError:
                    endpoint.unlink()
                else:
                    raise FactoryError("already-serving")
        server.bind(str(endpoint))
        address_id = endpoint.lstat().st_ino
        try:
            endpoint.chmod(0o600)
            server.listen(8)
            server.settimeout(0.5)
            orchestrator.start()
            if ready is not None:
                ready.set()
            while _serving(owner_is_current, orchestrator, detached):
                try:
                    stream, _ = server.accept()
                except TimeoutError:
                    continue
                with stream, suppress(OSError, FactoryError):
                    _answer(stream, orchestrator, owner_is_current)
        finally:
            orchestrator.close()
            with suppress(FileNotFoundError):
                if endpoint.lstat().st_ino == address_id:
                    endpoint.unlink()


def serve(box, path, data, *, detached=False):
    """Explicit launch. Idle observation does not hold a native lease.

    ``detached`` is the terminal-less coordinator that ``factory_orch_daemon``
    starts: its orchestrator runs go on after the owner's window closes.
    """
    if __package__:
        from . import factory_alerts, factory_orch, factory_orch_host, native_preflight
    else:
        import factory_alerts
        import factory_orch
        import factory_orch_host
        import native_preflight

    workspace_id = data.get("id")
    with _state_directory(path, workspace_id) as directory:
        owner_address = workspace_service.socket_path(box, data, create=False)
        stamp = _owner_socket_stamp(owner_address)
        with workspace_service._attach_control(
            box, path, data, create_runtime=False
        ) as owner:
            if stamp is None or _owner_socket_stamp(owner_address) != stamp:
                raise FactoryError("unavailable")
            peer_pid = owner.peer_pid

        def owner_is_current():
            # This pathname check only revokes the already verified attachment.
            return _owner_is_ready(owner_address, stamp, peer_pid, workspace_id)

        address = factory_client.address(
            workspace_id, state_root=box.state_root(), create=True
        )
        host = factory_orch_host.WorkspaceHost(box, path, data)
        orchestrator = factory_orch.Orchestrator(
            host,
            directory,
            workspace_id,
            uuid.uuid4().hex,
            alerts=factory_alerts.Alerts(host.alerts_enabled),
        )
        with native_preflight._termination():
            _listen(address, orchestrator, owner_is_current, detached=detached)

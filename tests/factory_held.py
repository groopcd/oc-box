"""A real Factory coordinator whose window is gone, holding a saved ``ready`` run.

For tests of other commands on a real workspace registration: the coordinator
keeps its files open below it and watches the container, whose identity the test
sets. No Podman, engine or owner is involved.
"""

import contextlib
import json
import os
import threading
import time
from types import SimpleNamespace

from oc_box import factory_client, factory_native, factory_orch, factory_orch_host
from oc_box import factory_orch_protocol as protocol
from oc_box import factory_service

RUN = "F-" + "5" * 16


def _saved():
    models = {role: "x/m" for role in protocol.ROLES}
    return {
        "version": 1,
        "runs": [
            {
                "id": RUN,
                "state": "ready",
                "reason": None,
                "source": "cli",
                "created_at": 1,
                "base": "a" * 40,
                "head": "b" * 40,
                "approval": "start",
                "permissions": "ask",
                "max_agents": 3,
                "models": models,
                "paused": False,
                "checks_passed": True,
                "reviews": [],
                "agents": [],
                "removed": False,
            }
        ],
    }


def files(registration):
    """Every file the coordinator could write, with what a write would change."""
    found = {}
    kept = [registration.parent / name for name in ("factory", "control")]
    for path in sorted(item for folder in kept for item in folder.rglob("*")):
        info = path.lstat()
        found[str(path.relative_to(registration.parent))] = (
            info.st_mode,
            info.st_size,
            info.st_mtime_ns,
        )
    return found


@contextlib.contextmanager
def holding(box, registration, data):
    """Yields ``serving`` (its thread), ``identity`` (the container, to change)
    and ``view()``."""
    held = SimpleNamespace(identity=("c" * 64, "start", 1))
    with factory_service._state_directory(registration, data["id"]) as directory:
        descriptor = os.open(
            protocol.STATE_FILE, os.O_CREAT | os.O_WRONLY, 0o600, dir_fd=directory
        )
        with os.fdopen(descriptor, "w") as stream:
            json.dump(_saved(), stream)
        book = factory_service._RunBook(directory, data["id"])
        host = factory_orch_host.WorkspaceHost(box, registration, data)
        host.identity = lambda: held.identity
        orchestrator = factory_orch.Orchestrator(
            host, directory, data["id"], book.generation, interval=0.02
        )
        endpoint = factory_client.address(
            data["id"], state_root=box.state_root(), create=True
        )
        stop, ready = threading.Event(), threading.Event()
        held.serving = threading.Thread(
            target=factory_service._listen,
            args=(endpoint, book, None, factory_native.NativeError, lambda: False),
            kwargs={
                "stop": stop,
                "ready": ready,
                "orchestrator": orchestrator,
                "detached": True,
            },
            daemon=True,
        )
        held.serving.start()
        assert ready.wait(10)
        held.view = lambda: factory_client.orch(
            data["id"], "orch_snapshot", state_root=box.state_root()
        )
        deadline = time.monotonic() + 10
        while orchestrator.runs[RUN].identity is None:  # until it watches
            assert time.monotonic() < deadline
            time.sleep(0.02)
        try:
            yield held
        finally:
            orchestrator.shutdown_requested = True
            held.serving.join(20)

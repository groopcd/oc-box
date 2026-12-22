"""Start the detached Factory coordinator, only on an explicit user action.

``factory serve --detached`` runs in its own session with no terminal, so runs
survive closing the window that started them. The coordinator's private lock
keeps it single.
"""

import subprocess
import sys
import time
from pathlib import Path

if __package__:
    from . import factory_client, factory_orch_host
    from . import factory_orch_protocol as protocol
    from .factory_client import FactoryError
else:
    import factory_client
    import factory_orch_host
    import factory_orch_protocol as protocol
    from factory_client import FactoryError


_START_SECONDS = 30


def command(workspace_id):
    """The detached coordinator's argv; it carries no secret."""
    launcher = Path(__file__).resolve().with_name("oc_box.py")
    return [
        sys.executable,
        "-B",
        str(launcher),
        "factory",
        "serve",
        "--detached",
        "--workspace",
        workspace_id,
    ]


def ensure(box, path, data):
    """Make sure this workspace's coordinator runs and can orchestrate.

    Returns None once it answers, or raises ``FactoryError``: ``owner-required``
    without an open workspace, ``orch-unsupported`` for an older coordinator.
    """
    workspace_id = data.get("id") if isinstance(data, dict) else None
    if not isinstance(workspace_id, str) or not protocol.WORKSPACE_ID.fullmatch(
        workspace_id
    ):
        raise FactoryError("invalid")
    state_root = box.state_root()
    view = factory_client.snapshot(workspace_id, state_root=state_root)
    if view is None:
        if not factory_orch_host.WorkspaceHost(box, path, data).owner_ready():
            raise FactoryError("owner-required")
        try:
            process = subprocess.Popen(
                command(workspace_id),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
                cwd="/",
            )
        except OSError:
            raise FactoryError("unavailable") from None
        deadline = time.monotonic() + _START_SECONDS
        while view is None:
            exited = process.poll() is not None
            view = factory_client.snapshot(workspace_id, state_root=state_root)
            if view is None and (exited or time.monotonic() > deadline):
                raise FactoryError("unavailable")
            if view is None:
                time.sleep(0.1)
    if protocol.CAPABILITY not in view["capabilities"]:
        raise FactoryError("orch-unsupported")


def working(workspace_id, *, state_root=None):
    """True while a run still works or waits, which keeps the workspace open."""
    try:
        view = factory_client.orch(workspace_id, "orch_snapshot", state_root=state_root)
    except FactoryError:
        return False
    return any(
        run["state"] not in (*protocol.FINISHED_STATES, "ready") for run in view["runs"]
    )

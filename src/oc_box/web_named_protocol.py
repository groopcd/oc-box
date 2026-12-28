"""Exact owned running-container identity, read once and never retried by name."""

from datetime import datetime
import json
import re
import subprocess
from time import monotonic

# A loaded or slow machine can take seconds to answer. A deadline passed in by the
# caller still caps it.
_INSPECT_TIMEOUT = 15
_INSPECT_LIMIT = 1024 * 1024
_HEX32 = re.compile(r"[a-f0-9]{32}")
_HEX64 = re.compile(r"[a-f0-9]{64}")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
_STARTED = re.compile(
    r"(?:19[7-9][0-9]|[2-9][0-9]{3})-[0-9]{2}-[0-9]{2}T"
    r"[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|[+-](?:0[0-9]|1[0-4]):[0-5][0-9])"
)
class OwnerLeaseError(ValueError):
    """Fixed refusal without paths, identities, or subprocess diagnostics."""

    def __init__(self):
        super().__init__("Named workspace owner lease could not be verified.")


def _match(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def _unique(items):
    value = dict(items)
    if len(value) != len(items):
        raise OwnerLeaseError()
    return value


def _inspect_one(box, kind, target, *, env, deadline, engine=None):
    with box.captured_output(private=True) as output:
        timeout = _INSPECT_TIMEOUT
        if deadline is not None:
            timeout = min(timeout, deadline - monotonic())
            if not timeout > 0:
                raise OwnerLeaseError()
        argv = (kind, "inspect", target)
        options = dict(
            private=True,
            check=False,
            timeout=timeout,
            env=box.maintenance_host_env() if env is None else env,
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=subprocess.DEVNULL,
        )
        result = (
            box.podman(*argv, **options)
            if engine is None
            else box.run([*engine, *argv], cwd="/", **options)
        )
        if result.returncode:
            raise OwnerLeaseError()
        output.seek(0)
        payload = output.read(_INSPECT_LIMIT + 1)
    if not 0 < len(payload) <= _INSPECT_LIMIT:
        raise OwnerLeaseError()
    entries = json.loads(payload, object_pairs_hook=_unique)
    if type(entries) is not list or len(entries) != 1 or type(entries[0]) is not dict:
        raise OwnerLeaseError()
    return entries[0]


def _running_instance(
    box,
    data,
    target,
    *,
    env=None,
    require_passive=False,
    deadline=None,
    prepared_mounts=False,
    engine=None,
):
    """Read the real owned running instance, never retry by mutable name."""
    info = _inspect_one(
        box, "container", target, env=env, deadline=deadline, engine=engine
    )
    container = info.get("Id")
    state = info["State"]
    started = state.get("StartedAt")
    labels = info["Config"]["Labels"]
    host = info["HostConfig"]
    network = host.get("NetworkMode")
    mounts = info["Mounts"]
    if (
        not _match(_HEX64, container)
        or labels.get(box.LABEL) != data["id"]
        or state.get("Status") != "running"
        or state.get("Running") is not True
        or state.get("Paused") is not False
        or state.get("Restarting") is not False
        or not _match(_STARTED, started)
        or info.get("Pod") not in (None, "")
        or type(network) is not str
        or network.split(":", 1)[0]
        not in ("pasta", "slirp4netns", "bridge", "private", "none")
        or host.get("PortBindings") not in (None, {})
        or type(mounts) is not list
        or any(type(mount) is not dict for mount in mounts)
    ):
        raise OwnerLeaseError()
    # Validate the calendar without normalizing away Podman's nanoseconds.
    datetime.fromisoformat(started[:19])
    project = [
        mount
        for mount in mounts
        if mount.get("Destination") == box.container_project(data)
    ]
    home = [mount for mount in mounts if mount.get("Destination") == data["home"]]
    if (
        len(project) != 1
        or project[0].get("Type") != "bind"
        or project[0].get("Source") != data["project"]
        or len(home) != 1
        or home[0].get("Type") != "volume"
        or home[0].get("Name") != data["home_volume"]
    ):
        raise OwnerLeaseError()
    if require_passive or prepared_mounts:
        if __package__:
            from .history_recovery import passive_workspace_mounts
        else:
            from history_recovery import passive_workspace_mounts

        # Use the same inspection, not a second lookup or the weaker
        # attach-only exception for legacy PATH-selected startup.
        signature = passive_workspace_mounts(box, data, info)
        if prepared_mounts:
            if (
                container != target
                or len(mounts) != 2
                or any(item.get("RW") is not True for item in mounts)
                or host.get("Privileged") is not False
            ):
                raise OwnerLeaseError()
            return container, started, signature
    return container, started

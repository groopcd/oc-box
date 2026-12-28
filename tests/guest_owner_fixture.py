"""Original guest workspace owner with synthetic registrations and readiness."""

import contextlib
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from oc_box import oc_box as box
from oc_box import opencode_v2_io as worker
from oc_box import web_studio_guest_owner as guest
from oc_box import workspace_control, workspace_service as service

from smoke_session_sync_v2 import require


_CONTAINER = "e" * 64
_ENDPOINT = "http://127.0.0.1:22001"
_PID = 341


def fixture_inspect(data):
    info = {
        "Id": _CONTAINER,
        "State": {
            "Status": "running",
            "Running": True,
            "Paused": False,
            "Restarting": False,
            "StartedAt": "2026-02-01T04:05:06.123456789Z",
        },
        "Config": {"Labels": {box.LABEL: data["id"]}},
        "HostConfig": {"NetworkMode": "pasta", "PortBindings": {}},
        "Mounts": [
            {"Type": "bind", "Source": data["project"], "Destination": data["project"]},
            {
                "Type": "volume",
                "Name": data["home_volume"],
                "Destination": data["home"],
            },
        ],
    }

    def inspect(*args, **options):
        require(
            args[:2] == ("container", "inspect")
            and args[-1] in (data["container"], _CONTAINER)
            and options["private"]
            and options["stderr"] == subprocess.DEVNULL,
            "Unsafe native fixture inspection.",
        )
        options["stdout"].write(json.dumps([info]).encode())
        return subprocess.CompletedProcess(args, 0)

    return inspect


def frame():
    return {
        "protocol": worker.GUEST_OWNER_PROTOCOL,
        "endpoint": {"url": _ENDPOINT, "password": "a" * 42 + "A"},
        "native": {"version": "2.4.1", "pid": _PID, "urls": [_ENDPOINT]},
    }


def wire(row=None):
    return json.dumps(frame() if row is None else row).encode("ascii") + b"\n"


def set_up_guest_owner(test, stack):
    root = Path(stack.enter_context(TemporaryDirectory(prefix="ocb-guest-owner-")))
    project = root / "project"
    project.mkdir(mode=0o700)
    stack.enter_context(
        patch.dict(
            os.environ,
            {
                "OC_BOX_STATE_HOME": str(root / "state"),
                "XDG_RUNTIME_DIR": str(root),
                "OC_BOX_CONTAINER": "0",
            },
        )
    )
    stack.enter_context(patch.object(guest, "_regular_host", return_value=True))
    test.path, test.data = box.create_workspace(project, "tumbleweed")
    test.data.update(ready=True, opencode_version="2.4.1")
    box.atomic_json(test.path, test.data)
    test.podman = stack.enter_context(
        patch.object(box, "podman", side_effect=fixture_inspect(test.data))
    )
    test.token = workspace_control.capture(test.path)
    test.owner = service.Owner(box, test.path, test.data, guest_stop_token=test.token)


class GuestOwnerFixture:
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        set_up_guest_owner(self, stack)

    def seal(self, stack, *, endpoint=_ENDPOINT, child=None):
        stack.enter_context(box.workspace_lock(self.path))
        proof = self.owner._guest_proof = guest.GuestOwnerProof(self.owner, self.token)
        self.assertEqual(proof.pinned_data()["container"], _CONTAINER)
        with workspace_control.admission(self.path):
            proof.before_spawn()
        if child is None:
            child = Mock()
            child.poll.return_value = None
        self.owner.child = child
        ready = frame()
        ready["endpoint"]["url"] = endpoint
        ready["native"]["urls"] = [endpoint]
        self.owner.connection = proof.seal(wire(ready))
        self.owner.publish(None)
        return proof

"""The exact running-container check, with synthetic inspect replies."""

import json
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from oc_box import oc_box as box
from oc_box import web_named_protocol as protocol


_CONTAINER = "e" * 64
_STARTED = "2026-02-01T04:05:06.123456789Z"


class RunningInstanceTests(unittest.TestCase):
    def setUp(self):
        self.data = {
            "id": "a" * 32,
            "container": "oc-box-synthetic",
            "project": "/work/demo",
            "home": "/home/example",
            "home_volume": "oc-box-synthetic-home",
        }
        self.info = {
            "Id": _CONTAINER,
            "State": {
                "Status": "running",
                "Running": True,
                "Paused": False,
                "Restarting": False,
                "StartedAt": _STARTED,
            },
            "Config": {"Labels": {box.LABEL: self.data["id"]}},
            "HostConfig": {"NetworkMode": "pasta", "PortBindings": {}},
            "Pod": "",
            "Mounts": [
                {"Type": "bind", "Source": "/work/demo", "Destination": "/work/demo"},
                {
                    "Type": "volume",
                    "Name": self.data["home_volume"],
                    "Destination": self.data["home"],
                },
            ],
        }
        self.returncode = 0
        self.podman = Mock(side_effect=self.inspect)
        self.box = SimpleNamespace(
            LABEL=box.LABEL,
            captured_output=box.captured_output,
            maintenance_host_env=dict,
            container_project=lambda data: data["project"],
            podman=self.podman,
        )

    def inspect(self, *args, **options):
        options["stdout"].write(json.dumps([self.info]).encode())
        return subprocess.CompletedProcess(args, self.returncode)

    def running(self):
        return protocol._running_instance(self.box, self.data, self.data["container"])

    def test_exact_owned_running_container_is_read_once(self):
        self.assertEqual(self.running(), (_CONTAINER, _STARTED))
        self.assertEqual(
            self.podman.call_args.args,
            ("container", "inspect", self.data["container"]),
        )
        self.podman.assert_called_once()

    def test_anything_else_is_refused(self):
        changes = (
            ("Id", "short"),
            ("State", {"Running": False}),
            ("State", {"Status": "exited"}),
            ("State", {"Paused": True}),
            ("State", {"Restarting": True}),
            ("State", {"StartedAt": "yesterday"}),
            ("Config", {"Labels": {box.LABEL: "b" * 32}}),
            ("HostConfig", {"NetworkMode": "host"}),
            ("HostConfig", {"PortBindings": {"80/tcp": []}}),
            ("Pod", "pod"),
            ("Mounts", []),
        )
        for key, value in changes:
            with self.subTest(key=key, value=value):
                original = self.info[key]
                self.info[key] = original | value if isinstance(value, dict) else value
                with self.assertRaises(protocol.OwnerLeaseError):
                    self.running()
                self.info[key] = original
        self.returncode = 1
        with self.assertRaises(protocol.OwnerLeaseError):
            self.running()


if __name__ == "__main__":
    unittest.main()

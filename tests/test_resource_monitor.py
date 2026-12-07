"""Verify host-only policy and pressure publication without a Podman store."""

import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest import mock

from oc_box import resource_monitor as monitor, resource_monitor_guest


class ResourceMonitorTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.path = root / "workspaces" / ("a" * 32) / "workspace.json"
        self.path.parent.mkdir(parents=True)
        self.path.write_text(json.dumps({"id": self.path.parent.name}))
        self.container = "b" * 64
        self.started = "2026-12-02T10:52:50.1019999Z"

    def test_policy_is_independent_private_and_supports_off(self):
        original = self.path.read_bytes()
        self.assertEqual(monitor.read_policy(self.path), {})
        self.assertEqual(set(self.path.parent.iterdir()), {self.path})
        monitor.save_policy(self.path, {"tasks": 4096, "cpu": 8500})
        monitor.save_policy(self.path, {"tasks": None, "memory": 5 * 1024**3})
        self.assertEqual(
            monitor.read_policy(self.path), {"cpu": 8500, "memory": 5 * 1024**3}
        )
        self.assertEqual(
            (self.path.parent / "resource-policy.json").stat().st_mode & 0o777, 0o600
        )
        self.assertEqual(self.path.read_bytes(), original)
        with self.assertRaises(monitor.PolicyError):
            monitor.save_policy(self.path, {"memory": -1})

    def test_unsafe_policy_is_never_replaced_or_followed(self):
        donor = self.path.parent / "other.json"
        donor.write_text("test data")
        (self.path.parent / "resource-policy.json").symlink_to(donor)
        with self.assertRaises(monitor.PolicyError):
            monitor.save_policy(self.path, {"tasks": 4096})
        self.assertEqual(donor.read_text(), "test data")

    def test_pressure_read_validates_run_freshness_and_display_fields(self):
        sample = {
            "version": 1,
            "container": self.container,
            "started_at": self.started,
            "observed_at": 90.0,
            "status": "critical",
            "resources": {
                "tasks": {
                    "used": 2036,
                    "limit": 2048,
                    "level": "critical",
                    "peak": 2048,
                    "denials": 2,
                    "private": "do not forward",
                }
            },
        }
        monitor._publish(self.path, sample)
        self.assertIsNone(
            monitor.read_status(self.path, self.container, self.started, now=96)
        )
        self.assertIsNone(
            monitor.read_status(self.path, "c" * 64, self.started, now=91)
        )
        self.assertIsNone(
            monitor.read_status(
                self.path, self.container, "2026-12-02T10:52:51Z", now=91
            )
        )
        observed = monitor.read_status(self.path, self.container, self.started, now=91)
        self.assertEqual(observed["resources"]["tasks"]["denials"], 2)
        self.assertNotIn("private", observed["resources"]["tasks"])
        self.assertEqual(
            monitor.read_status(
                self.path, self.container, self.started, now=1000, allow_stale=True
            ),
            observed,
        )

    def test_increase_requires_finite_pressure_and_reserve(self):
        for name, step in monitor._STEPS.items():
            with self.subTest(name=name):
                item = {"limit": 2 * step, "increase_room": step, "constrained": True}
                self.assertEqual(
                    monitor._choice(name, item, 4 * step), (3 * step, None)
                )
                increment = (
                    os.sysconf("SC_PAGE_SIZE") if name in ("memory", "swap") else 1
                )
                self.assertEqual(
                    monitor._choice(name, item, 2 * step + increment),
                    (2 * step + increment, None),
                )
                self.assertEqual(
                    monitor._choice(name, item, 2 * step), (None, "ceiling")
                )
                item["increase_room"] = step - 1
                self.assertEqual(
                    monitor._choice(name, item, 4 * step), (None, "reserve")
                )
                item["limit"] = None
                self.assertEqual(monitor._choice(name, item, 4 * step), (None, None))

    def test_host_budget_serializes_and_does_not_follow_links(self):
        with monitor._budget(self.path) as admitted:
            self.assertTrue(admitted)
            with monitor._budget(self.path) as other:
                self.assertFalse(other)
            with self.assertRaisesRegex(monitor.PolicyError, "in progress"):
                monitor.save_policy(self.path, {"tasks": None})
        lock = self.path.parents[2] / ".resource-budget.lock"
        lock.unlink()
        os.symlink(self.path, lock)
        with self.assertRaises(OSError), monitor._budget(self.path):
            self.fail("a symlink cannot authorize a budget")

    def test_guest_requires_own_ipc_and_own_shared_memory_mount(self):
        bundle = self.path.parent / "overlay-containers" / self.container / "userdata"
        info = {
            "Id": self.container,
            "OCIConfigPath": str(bundle / "config.json"),
            "HostConfig": {"IpcMode": "shareable"},
        }
        spec = {
            "linux": {"namespaces": [{"type": "ipc"}]},
            "mounts": [
                {
                    "destination": "/dev/shm",
                    "source": str(bundle / "shm"),
                    "type": "bind",
                }
            ],
        }
        with mock.patch.object(
            monitor.guarded_devices, "_read_bundle", return_value=spec
        ):
            self.assertTrue(monitor._private_shm(info))
            spec["linux"]["namespaces"][0]["path"] = "/proc/123/ns/ipc"
            self.assertFalse(monitor._private_shm(info))
            del spec["linux"]["namespaces"][0]["path"]
            spec["mounts"][0]["source"] = "/dev/shm"
            self.assertFalse(monitor._private_shm(info))

    def test_host_advisory_matches_guest_closed_schema(self):
        info = {
            "Id": self.container,
            "State": {"Pid": 123, "StartedAt": self.started, "CgroupPath": "/fixture"},
        }
        worker = monitor.Monitor(None, self.path, {}, info, {}, -1, allow_updates=False)
        worker.guest = mock.Mock()
        worker.guest.poll.return_value = None
        read_fd, write_fd = os.pipe()
        self.addCleanup(os.close, read_fd)
        self.addCleanup(os.close, write_fd)
        worker.guest.stdin.fileno.return_value = write_fd
        value = monitor._public(
            {
                "version": 1,
                "container": self.container,
                "started_at": self.started,
                "observed_at": 1234,
                "status": "warning",
                "action": {"resource": "tasks", "outcome": "reserve"},
                "resources": {
                    "tasks": {
                        "used": 1800,
                        "limit": 2048,
                        "level": "warning",
                        "limit_kind": "finite",
                        "new_denials": 2,
                        "ceiling": 4096,
                        "mode": "auto",
                    }
                },
            },
            self.container,
            self.started,
        )
        worker._send(value)
        decoded = resource_monitor_guest._decode(os.read(read_fd, 4096))
        self.assertEqual(decoded["action"], {"resource": "tasks", "outcome": "reserve"})
        self.assertEqual(decoded["resources"]["tasks"]["used"], 1800)
        self.assertNotIn("ceiling", decoded["resources"]["tasks"])

    def test_automatic_update_retains_original_owning_stop_token(self):
        state = {"Pid": 123, "StartedAt": self.started, "CgroupPath": "/fixture"}
        token = monitor.workspace_control.capture(self.path)
        with self.path.with_name("lock").open("x+") as lifetime:
            worker = monitor.Monitor(
                None,
                self.path,
                {"opencode_version": "2.4.3"},
                {"Id": self.container, "State": state},
                {},
                -1,
                allow_updates=True,
                lifetime=lifetime,
                stop_token=token,
            )
            worker.owner = mock.Mock(bound=True, closing=False)
            worker.owner.child.poll.return_value = None
            worker.active.set()
            self.assertTrue(worker._may_apply())
            sample = {
                "version": 1,
                "started_at": self.started,
                "container": self.container,
                "observed_at": time.time(),
                "status": "warning",
                "resources": {},
            }
            worker._publish_sample(sample)
            private = self.path.with_name(monitor._PRESSURE)
            self.assertEqual(private.stat().st_mode & 0o777, 0o600)
            self.assertEqual(
                json.loads(private.read_bytes())[monitor._OWNER_STOP_TOKEN], token
            )
            self.assertEqual(
                monitor.read_status(self.path, self.container, self.started), sample
            )
            self.assertNotIn(monitor._OWNER_STOP_TOKEN, sample)
            worker.guest = mock.Mock()
            worker.guest.poll.return_value = None
            with mock.patch.object(monitor.os, "write") as send:
                worker._send(sample)
            self.assertEqual(json.loads(send.call_args.args[1]), sample)
            self.assertTrue(
                monitor.owner_stop_matches(
                    self.path,
                    self.container,
                    self.started,
                    sample["observed_at"],
                    token,
                )
            )
            monitor.workspace_control.request_stop(self.path)
            self.assertFalse(worker._may_apply())
            worker._publish_sample(sample)
            self.assertNotIn(
                monitor._OWNER_STOP_TOKEN, json.loads(private.read_bytes())
            )

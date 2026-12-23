"""Reset routing and exact stopped-limit publication through the launcher."""

import contextlib
from io import StringIO
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import ANY, Mock, patch

import oc_box
from oc_box import activity_log, workspace_preferences, workspace_reset
from oc_box import factory_orch_daemon
from oc_box import oc_box as box

import factory_held


_WITNESS = {"container": "1" * 64, "binding": "2" * 64, "post": "3" * 64}


class FixtureLimitError(ValueError):
    def __init__(self, reason):
        self.reason = reason


class ResetTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="oc-box-reset-")
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(
            patch.dict(
                os.environ,
                {"OC_BOX_STATE_HOME": str(root / "state"), "OC_BOX_CONTAINER": "0"},
            )
        )
        self.project = root / "project"
        self.project.mkdir()
        self.path, self.data = box.create_workspace(self.project, "tumbleweed")
        self.data.update(ready=True, opencode_version="2.4.1")
        box.atomic_json(self.path, self.data)
        self.before = self.path.read_bytes()
        self.output = self.stack.enter_context(contextlib.redirect_stdout(StringIO()))
        self.backend = self.stack.enter_context(patch.object(box, "check_backend"))
        self.remove = self.stack.enter_context(patch.object(box, "remove_resources"))
        self.create = self.stack.enter_context(patch.object(box, "create_container"))
        self.inspect = self.stack.enter_context(
            patch.object(
                box, "inspect_owned", return_value={"Id": _WITNESS["container"]}
            )
        )
        self.launch = self.stack.enter_context(
            patch.object(box, "launch", return_value=0)
        )
        self.credentials = self.stack.enter_context(
            patch.object(
                box,
                "launch_credentials",
                side_effect=lambda *args: contextlib.nullcontext(),
            )
        )
        self.release = self.stack.enter_context(
            patch.object(box, "detect_opencode_release", return_value="2.4.1")
        )
        self.stack.enter_context(patch.object(box, "check_resource_controllers"))
        self.stack.enter_context(patch.object(box, "check_private_output"))
        self.stack.enter_context(
            patch.object(
                box,
                "validate_host_drop",
                side_effect=box.HostImportUnavailable("not interactive"),
            )
        )
        self.controller = self.stack.enter_context(
            patch.object(
                box.workspace_service, "controller_running", return_value=False
            )
        )
        self.offline = Mock()
        self.policy = Mock()
        self.stack.enter_context(
            patch.object(
                oc_box,
                "resource_limit_apply",
                SimpleNamespace(offline=self.offline, LimitError=FixtureLimitError),
                create=True,
            )
        )
        self.stack.enter_context(
            patch.object(
                oc_box,
                "resource_monitor",
                SimpleNamespace(save_policy=self.policy),
                create=True,
            )
        )

    def reset(self, *options):
        return box.main(["reset", "--workspace", self.data["id"], *options])

    def test_a_factory_coordinator_left_serving_does_not_disturb_reset(self):
        self.offline.side_effect = lambda box_module, path, data, changes, **_: changes
        with factory_held.holding(box, self.path, self.data) as held:
            self.assertEqual(self.reset("--cpus", "4", "--memory", "8g"), 0)
            self.assertTrue(held.serving.is_alive())  # same container
            self.assertEqual(self.reset("--recreate"), 0)
            self.remove.assert_called_once_with(ANY, keep_home=True)
            held.identity = ("d" * 64, "recreated", 2)  # what a new one reports
            held.serving.join(20)
            self.assertFalse(held.serving.is_alive())
        rows = factory_orch_daemon.saved_runs(self.path)
        self.assertEqual(
            [(row["id"], row["state"]) for row in rows], [(factory_held.RUN, "ready")]
        )

    def assert_no_lifecycle(self):
        for operation in (
            self.backend,
            self.remove,
            self.create,
            self.inspect,
            self.launch,
            self.credentials,
            self.release,
        ):
            operation.assert_not_called()

    def test_plan_and_unchanged_creation_settings_are_read_only(self):
        before_entries = list(self.path.parent.iterdir())
        with (
            patch.object(
                activity_log, "record_event", side_effect=AssertionError("journal")
            ),
            patch.object(box, "workspace_lock", side_effect=AssertionError("lock")),
        ):
            for options, label in (
                ([], "Rebuild"),
                (["--distro", "debian", "--cpus", "8"], "--recreate is required"),
                (["--resume"], "existing container"),
                (["--pids-limit", "3072"], "in-place"),
                (["--host-clipboard"], "future clients"),
                (["--auto-cpus-max", "off"], "Automatic ceilings: cpus=off"),
            ):
                with self.subTest(options=options):
                    self.output.seek(0)
                    self.output.truncate(0)
                    argv = [
                        "oc-box",
                        "--workspace",
                        self.data["id"],
                        "reset",
                        "--plan",
                        *options,
                    ]
                    with patch.object(sys, "argv", argv):
                        self.assertEqual(box.entrypoint(), 0)
                    self.assertIn(label, self.output.getvalue())
            self.assertEqual(self.reset("--distro", "opensuse", "--clear-devices"), 0)
        self.assert_no_lifecycle()
        self.offline.assert_not_called()
        self.policy.assert_not_called()
        self.assertEqual(list(self.path.parent.iterdir()), before_entries)
        self.assertEqual(self.path.read_bytes(), self.before)

    def test_host_preferences_and_policy_do_not_launch_or_discover_helpers(self):
        with patch.object(
            box, "workspace_lock", side_effect=AssertionError("lifecycle lock")
        ):
            self.assertEqual(
                self.reset("--no-host-drop", "--no-host-clipboard-symlinks"), 0
            )
            self.assertEqual(
                self.reset(
                    "--auto-pids-max",
                    "4096",
                    "--auto-cpus-max",
                    "6.5",
                    "--auto-memory-max",
                    "12g",
                    "--auto-swap-max",
                    "off",
                ),
                0,
            )
        saved = workspace_preferences.read(self.path, self.data["id"])
        self.assertFalse(saved["host_drop"])
        self.assertFalse(saved.get("host_clipboard", False))
        self.assertFalse(saved["host_clipboard_symlinks"])
        self.policy.assert_called_once_with(
            self.path,
            {"tasks": 4096, "cpu": 6500, "memory": 12 * 1024**3, "swap": None},
        )
        self.assert_no_lifecycle()
        self.assertEqual(self.path.read_bytes(), self.before)

    def test_invalid_or_unapproved_mixes_do_not_take_effect(self):
        for options, message in (
            (["--distro", "debian"], "--recreate"),
            (["--new", "--cpus", "3"], "separately"),
            (["--recreate", "--auto-pids-max", "4096"], "separately"),
            (["--swap", "-1", "--no-host-drop"], "--swap"),
            (["--auto-swap-max", "0"], "--auto-swap-max"),
            (["--recreate", "--memory", "junk"], "--memory"),
            (["--model", "invalid", "--no-host-drop"], "provider/model"),
            (["--podman-arg=--memory-swap=4g"], "--swap"),
            (["--podman-arg=--cpu-quota=4000"], "--cpus"),
            (
                ["--new", "--no-host-clipboard", "--host-clipboard-symlinks"],
                "require --host-clipboard",
            ),
        ):
            with (
                self.subTest(options=options),
                self.assertRaisesRegex(box.BoxError, message),
            ):
                self.reset(*options)
        for command in ("start", "sync", "stop", "status", "purge"):
            with (
                self.subTest(command=command),
                self.assertRaisesRegex(box.BoxError, "only to reset"),
            ):
                box.main([command, "--auto-pids-max", "off"])
        self.assert_no_lifecycle()
        self.offline.assert_not_called()
        self.policy.assert_not_called()
        self.assertEqual(self.path.read_bytes(), self.before)
        self.assertFalse(self.path.with_name("ui-preferences.json").exists())

    def test_native_client_keeps_original_os_and_missing_container_refuses_before_unlock(
        self,
    ):
        self.assertEqual(self.reset("--new"), 0)
        self.assertTrue(self.launch.call_args.args[2].new)
        self.assertEqual(self.path.read_bytes(), self.before)
        self.launch.reset_mock()
        self.credentials.reset_mock()
        self.inspect.return_value = None
        with self.assertRaisesRegex(box.BoxError, "container is missing"):
            self.reset("--new", "--no-host-drop")
        for operation in (self.launch, self.remove, self.create, self.credentials):
            operation.assert_not_called()
        self.assertFalse(self.path.with_name("ui-preferences.json").exists())

    def test_legacy_and_explicit_rebuild_retain_home_and_encode_swap_only(self):
        self.assertEqual(self.reset(), 0)
        self.remove.assert_called_once_with(self.data, keep_home=True)
        self.assertNotIn(
            "--memory-swap", box.container_create_args(self.data, self.project)
        )
        self.assertEqual(
            self.reset(
                "--recreate", "--distro", "debian", "--memory", "6g", "--swap", "2g"
            ),
            0,
        )
        saved = box.read_json(self.path)
        self.assertEqual(saved["distro"], "debian")
        self.assertEqual(saved["home_volume"], self.data["home_volume"])
        self.assertEqual(saved["swap"], 2 * 1024**3)
        command = box.container_create_args(saved, self.project)
        self.assertEqual(command[command.index("--memory-swap") + 1], str(8 * 1024**3))
        small_cpu = box.container_create_args({**saved, "cpus": "0.001"}, self.project)
        self.assertIn("--cpu-period=1000000", small_cpu)
        self.assertIn("--cpu-quota=1000", small_cpu)

    def test_fixed_limits_require_observation_even_when_saved_values_match(self):
        def verify(box_module, path, data, changes, *, expected, prepare):
            self.assertEqual(
                box_module.workspace_service.LIFECYCLE_LOCK.get()[0], self.path
            )
            self.assertEqual(changes, {"cpu": 4000, "memory": 8 * 1024**3})
            self.assertIsNone(expected)
            return changes

        self.offline.side_effect = FixtureLimitError("stopped update unsupported")
        with self.assertRaisesRegex(box.BoxError, "unsupported"):
            self.reset("--cpus", "4", "--memory", "8g")
        self.offline.side_effect = verify
        self.assertEqual(self.reset("--cpus", "4", "--memory", "8g"), 0)
        self.assertIn("already match the stopped container", self.output.getvalue())
        self.assert_no_lifecycle()
        self.assertEqual(self.path.read_bytes(), self.before)
        self.assertIsNone(workspace_reset.pending(box, self.path, self.data))

    def test_verified_engine_update_recovers_failed_registry_publication_only_on_exact_retry(
        self,
    ):
        def apply(box_module, path, data, changes, *, expected, prepare):
            self.assertIsNone(expected)
            self.assertEqual(changes, {"tasks": 3072, "swap": 2 * 1024**3})
            prepare(dict(_WITNESS))
            self.assertEqual(self.path.read_bytes(), self.before)
            self.assertEqual(
                workspace_reset.pending(box, self.path, data)["witness"], _WITNESS
            )
            return changes

        self.offline.side_effect = apply
        with (
            patch.object(box, "atomic_json", side_effect=OSError("write failed")),
            self.assertRaisesRegex(box.BoxError, "registry publication"),
        ):
            self.reset("--pids-limit", "3072", "--swap", "2g")
        self.assertEqual(self.path.read_bytes(), self.before)
        self.offline.reset_mock()
        for options in (("--recreate",), ("--pids-limit", "3072", "--swap", "3g")):
            with self.assertRaisesRegex(box.BoxError, "original stopped container"):
                self.reset(*options)
        self.offline.assert_not_called()
        self.offline.side_effect = FixtureLimitError("stale")
        with self.assertRaisesRegex(box.BoxError, "could not be reverified"):
            self.reset("--pids-limit", "3072", "--swap", "2g")
        self.assertEqual(self.offline.call_args.kwargs["expected"], _WITNESS)
        self.assertEqual(self.path.read_bytes(), self.before)
        self.assertIsNotNone(workspace_reset.pending(box, self.path, self.data))
        self.offline.side_effect = lambda *a, **k: a[
            3
        ]  # Verified same-resource engine no-op.
        self.assertEqual(self.reset("--pids-limit", "3072", "--swap", "2g"), 0)
        self.assertEqual(self.offline.call_args.kwargs["expected"], _WITNESS)
        self.assertIsNone(workspace_reset.pending(box, self.path, self.data))
        self.assertEqual(box.read_json(self.path)["pids"], 3072)
        self.assertEqual(box.read_json(self.path)["swap"], 2 * 1024**3)
        self.assert_no_lifecycle()


if __name__ == "__main__":
    unittest.main()

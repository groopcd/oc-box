"""Offline tests of the external Studio store guard, never a Podman run."""

import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tools import preflight_web_studio_guest_podman as runner
from tools import test_global_vault_podman as fixture
from tools import test_session_sync_podman as history


_BOOT = b"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa\n"


class GuestHostPreflightGuards(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="studio-host-preflight-unit-")
        self.addCleanup(temporary.cleanup)
        self.parent = Path(temporary.name)

    def args(self):
        return [
            "--source",
            "/synthetic/source",
            "--expect-commit",
            "a" * 40,
            "--work-dir",
            str(self.parent),
            "--opencode-v2",
            "/synthetic/native",
            "--confirm-disposable-host",
        ]

    def test_outside_host_refusal_precedes_source_or_engine_probe(self):
        with (
            patch.object(runner.os, "getuid", return_value=0),
            patch.object(runner, "_history_helper") as source,
            patch.object(runner, "_system_podman") as engine,
            patch.object(runner.tempfile, "mkdtemp") as allocate,
            contextlib.redirect_stderr(io.StringIO()) as errors,
        ):
            self.assertEqual(runner.main(self.args()), 1)
        self.assertEqual(
            errors.getvalue(), "Studio guest preflight refused: host-only\n"
        )
        source.assert_not_called()
        engine.assert_not_called()
        allocate.assert_not_called()

    def test_rejected_source_pin_does_not_allocate_or_probe_engine(self):
        with (
            patch.object(runner, "_host_guard"),
            patch.object(runner.sys, "flags", SimpleNamespace(isolated=1, no_site=1)),
            patch.object(runner.sys, "dont_write_bytecode", True),
            patch.object(runner, "_history_helper", return_value=(history, "a" * 64)),
            patch.object(history, "host_guard"),
            patch.object(
                history, "load_source", side_effect=history.Refusal("private details")
            ) as load,
            patch.object(runner, "_system_podman") as engine,
            patch.object(runner.tempfile, "mkdtemp") as allocate,
            contextlib.redirect_stderr(io.StringIO()) as errors,
        ):
            self.assertEqual(runner.main(self.args()), 1)
        load.assert_called_once_with(Path("/synthetic/source"), "a" * 40)
        self.assertEqual(
            errors.getvalue(), "Studio guest preflight refused: source-pin\n"
        )
        allocate.assert_not_called()
        engine.assert_not_called()

    def test_source_is_rechecked_before_info_and_report_never_grants_acceptance(self):
        source = self.parent / "candidate"
        source.mkdir(mode=0o700)
        ident = {"commit": "a" * 40, "sha256": {"synthetic": "b" * 64}}
        args = self.args()
        args[1] = str(source)
        for changed in (True, False):
            with (
                self.subTest(changed=changed),
                patch.object(runner, "_host_guard"),
                patch.object(
                    runner.sys, "flags", SimpleNamespace(isolated=1, no_site=1)
                ),
                patch.object(runner.sys, "dont_write_bytecode", True),
                patch.object(
                    runner, "_history_helper", return_value=(history, "c" * 64)
                ),
                patch.object(history, "host_guard"),
                patch.object(fixture, "host_guard"),
                patch.object(
                    history,
                    "load_source",
                    return_value=SimpleNamespace(identity=ident, fixture=fixture),
                ),
                patch.object(
                    history,
                    "file_hash",
                    side_effect=lambda path: (
                        "c" * 64
                        if path.name == "test_session_sync_podman.py"
                        else "d" * 64
                    ),
                ),
                patch.object(
                    history, "source_snapshot", return_value={} if changed else ident
                ) as snapshot,
                patch.object(runner, "_native_digest", return_value=runner._NATIVE_SHA),
                patch.object(
                    runner,
                    "_system_podman",
                    return_value=Path(sys.executable).resolve(),
                ),
                patch.object(runner.resource, "setrlimit"),
                patch.object(runner, "_verify_store") as engine,
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()) as errors,
            ):
                existing = set(self.parent.iterdir())
                self.assertEqual(runner.main(args), int(changed))
                (root,) = set(self.parent.iterdir()) - existing
            report = root / runner._REPORT
            if changed:
                engine.assert_not_called()
                self.assertEqual(snapshot.call_count, 1)
                self.assertIn("refused: source-recheck", errors.getvalue())
                self.assertFalse(report.exists())
            else:
                engine.assert_called_once_with(fixture, root)
                self.assertEqual(snapshot.call_count, 2)
                data = fixture.private_json(root, runner._REPORT)
                self.assertEqual(data["scope"], "empty-store-only")
                self.assertIs(data["external_chat_acceptance"], False)
                self.assertEqual(data["source"], ident)
                self.assertEqual(data["native_input"]["sha256"], runner._NATIVE_SHA)
                self.assertIs(data["native_input"]["executed"], False)

    def test_container_markers_or_any_non_loopback_interface_refuse(self):
        for marker, env, links in (
            (True, {}, [(1, "lo")]),
            (False, {"OC_BOX_CONTAINER": "1"}, [(1, "lo")]),
            (False, {"container": "podman"}, [(1, "lo")]),
            (False, {}, [(1, "lo"), (2, "eth0")]),
        ):
            with (
                self.subTest(marker=marker, env=env, links=links),
                patch.object(runner.sys, "platform", "linux"),
                patch.object(
                    runner.os, "uname", return_value=SimpleNamespace(machine="x86_64")
                ),
                patch.object(runner.os, "getuid", return_value=1000),
                patch.object(runner.os, "geteuid", return_value=1000),
                patch.object(runner.os.path, "lexists", return_value=marker),
                patch.dict(os.environ, env, clear=True),
                patch.object(runner.socket, "if_nameindex", return_value=links),
                patch.object(runner.socket, "socket") as probe,
                self.assertRaises(runner.Refused),
            ):
                runner._host_guard()
            probe.assert_not_called()

    def test_parent_must_be_private_and_outside_both_checkouts_and_retained_store(self):
        source = self.parent / "source"
        work = self.parent / "work"
        checkout = self.parent / "runner"
        for path in (source, work, checkout):
            path.mkdir(mode=0o700)
        self.assertEqual(runner._private_parent(history, work, source, checkout), work)
        for path in (source, checkout):
            with self.assertRaises(runner.Refused):
                runner._private_parent(history, path, source, checkout)
        work.chmod(0o750)
        with self.assertRaises(runner.Refused):
            runner._private_parent(history, work, source, checkout)
        work.chmod(0o700)
        (work / ".oc-box-id").write_text("synthetic-project\n")
        with self.assertRaises(runner.Refused):
            runner._private_parent(history, work, source, checkout)
        (work / ".oc-box-id").unlink()
        (work / "fixture.json").write_text("{}")
        with self.assertRaises(history.Refusal):
            runner._private_parent(history, work, source, checkout)
        link = self.parent / "link"
        link.symlink_to(work, target_is_directory=True)
        with self.assertRaises(history.Refusal):
            runner._private_parent(history, link, source, checkout)

    def test_native_pin_checks_exact_regular_input_without_execution(self):
        path = self.parent / "native"
        native = b"fixture binary bytes"
        sha = hashlib.sha256(native).hexdigest()
        path.write_bytes(native)
        path.chmod(0o700)
        link = self.parent / "link"
        link.symlink_to(path)
        with (
            patch.object(runner, "_NATIVE_SIZE", len(native)),
            patch.object(runner, "_NATIVE_SHA", sha),
            patch.object(
                subprocess, "Popen", side_effect=AssertionError("no execution")
            ),
        ):
            self.assertEqual(runner._native_digest(path), sha)
            with self.assertRaises(OSError):
                runner._native_digest(link)
            path.chmod(0o722)
            with self.assertRaises(runner.Refused):
                runner._native_digest(path)
            path.chmod(0o700)
            for other in (native.upper(), native + b"\0"):
                with self.subTest(other=other):
                    path.write_bytes(other)
                    with self.assertRaises(runner.Refused):
                        runner._native_digest(path)


class GuestPrivateStorePreflightTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix=fixture.PREFIX + "studio-unit-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        fixture.prepare_root(self.root, "tumbleweed", profiled=True)
        # Only the shape of the selector is checked; this ELF is not called.
        fixture.prepare_podman_cli(self.root, Path(sys.executable).resolve())
        (self.root / "runtime").mkdir(mode=0o700)
        boot = patch.object(fixture, "system_boot_id", return_value=_BOOT)
        boot.start()
        self.addCleanup(boot.stop)

    def info(self):
        return {
            "host": {"security": {"rootless": True}, "serviceIsRemote": False},
            "store": {
                "graphDriverName": "overlay",
                "graphRoot": str(self.root / "data/containers/storage"),
                "runRoot": str(self.root / "podman-run"),
                "volumePath": str(self.root / "data/containers/storage/volumes"),
                "configFile": str(self.root / "config/containers/storage.conf"),
                "imageCopyTmpDir": str(self.root / "temporary"),
                "graphOptions": {},
                "transientStore": False,
                "containerStore": dict.fromkeys(
                    ("number", "running", "paused", "stopped"), 0
                ),
                "imageStore": {"number": 0},
            },
        }

    def answer(self, data=None, boot=_BOOT):
        (self.root / "podman-tmp/alive").write_bytes(boot)
        return SimpleNamespace(stdout=json.dumps(self.info() if data is None else data))

    def test_only_info_in_separate_runtime_with_both_selector_envelopes(self):
        with (
            patch.dict(
                os.environ,
                {
                    "XDG_RUNTIME_DIR": "/synthetic/ambient-runtime",
                    "DBUS_SESSION_BUS_ADDRESS": "unix:path=/synthetic/bus",
                    "CONTAINERS_CONF": "/synthetic/public-conf",
                    "CONTAINER_HOST": "ssh://synthetic",
                    "PROVIDER_TOKEN": "synthetic",
                },
                clear=True,
            ),
            patch.object(subprocess, "Popen", side_effect=AssertionError("no engine")),
            patch.object(
                fixture.box, "run", side_effect=lambda *a, **k: self.answer()
            ) as engine,
        ):
            runner._verify_store(fixture, self.root)
            self.assertEqual(os.environ["CONTAINER_HOST"], "ssh://synthetic")
        self.assertEqual(engine.call_count, 2)
        first, owner = engine.call_args_list
        for call in (first, owner):
            self.assertEqual(call.args, (list(runner._INFO),))
            self.assertEqual(call.kwargs["timeout"], 30)
            self.assertEqual(call.kwargs["cwd"], self.root)
            self.assertTrue(call.kwargs["private"])
            env = call.kwargs["env"]
            self.assertEqual(env["XDG_RUNTIME_DIR"], str(self.root / "runtime"))
            self.assertEqual(env["HOME"], str(self.root / "host-home"))
            self.assertEqual(env["PATH"].split(os.pathsep)[0], str(self.root / "bin"))
            self.assertFalse(
                {"CONTAINER_HOST", "DBUS_SESSION_BUS_ADDRESS", "PROVIDER_TOKEN"}
                & env.keys()
            )
        self.assertEqual(
            first.kwargs["env"]["CONTAINERS_CONF"],
            str(self.root / "config/containers/containers.conf"),
        )
        self.assertNotIn("CONTAINERS_CONF", owner.kwargs["env"])
        self.assertFalse(any((self.root / "registry/workspaces").iterdir()))

    def test_wrong_store_or_nonempty_in_both_profiles_fails_closed(self):
        for category, key, bad in (
            ("host", "serviceIsRemote", True),
            ("store", "graphRoot", "/synthetic/shared-store"),
            ("store", "imageStore", {"number": 1}),
            ("store", "containerStore", {"number": False}),
            ("store", "graphOptions", {"overlay.additionalImageStores": ["/outside"]}),
            ("store", "transientStore", True),
        ):
            for failing_call in (1, 2):
                data = self.info()
                data[category][key] = bad
                replies = [self.answer()] * (failing_call - 1) + [self.answer(data)]
                with (
                    self.subTest(key=key, failing_call=failing_call),
                    patch.object(fixture.box, "run", side_effect=replies) as engine,
                    self.assertRaises((runner.Refused, fixture.FixtureError)),
                ):
                    runner._verify_store(fixture, self.root)
                self.assertEqual(engine.call_count, failing_call)

    def test_retained_boot_mismatch_or_selector_tampering_precedes_engine(self):
        with patch.object(fixture.box, "run") as engine:
            marker = self.root / "podman-tmp/alive"
            marker.write_bytes(_BOOT.replace(b"a", b"b"))
            with self.assertRaises(fixture.FixtureError):
                runner._verify_store(fixture, self.root)
            marker.write_bytes(_BOOT)
            (self.root / "config/containers/storage.conf").write_text("wrong selector")
            with self.assertRaises(fixture.FixtureError):
                runner._verify_store(fixture, self.root)
        engine.assert_not_called()

    def test_post_probe_boot_mismatch_stops_before_second_envelope(self):
        with (
            patch.object(
                fixture.box,
                "run",
                side_effect=lambda *a, **k: self.answer(boot=_BOOT.replace(b"a", b"b")),
            ) as engine,
            self.assertRaises(fixture.FixtureError),
        ):
            runner._verify_store(fixture, self.root)
        self.assertEqual(engine.call_count, 1)

    def test_runtime_substitution_after_first_probe_refuses_second(self):
        def substitute(*_args, **_kwargs):
            runtime = self.root / "runtime"
            runtime.rename(self.root / "prior-runtime")
            runtime.mkdir(mode=0o700)
            return self.answer()

        with (
            patch.object(fixture.box, "run", side_effect=substitute) as engine,
            self.assertRaises(runner.Refused),
        ):
            runner._verify_store(fixture, self.root)
        self.assertEqual(engine.call_count, 1)

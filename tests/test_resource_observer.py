from contextlib import ExitStack
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from oc_box import resource_observer as observer, workspace_identity


STARTED = "2026-01-02T03:04:05.123456789Z"


class FixtureEngine(observer._Engine):
    def __init__(self, rows):
        self.rows = {row[0]: row for row in rows}
        self.calls = []
        self.changed_on_recheck = set()

    def check(self, deadline):
        pass

    def _query(self, argv, deadline, limit):
        self.calls.append(argv)
        if argv[: len(observer._PS)] == observer._PS:
            return b"".join(
                f"{row[0]} {row[1]}\n".encode() for row in self.rows.values()
            )
        if argv[: len(observer._INSPECT)] != observer._INSPECT:
            raise AssertionError("Unexpected engine command.")
        changed = len(self.calls) == 3
        rows = [copy.deepcopy(self.rows[cid]) for cid in argv[len(observer._INSPECT) :]]
        for row in rows:
            if changed and row[0] in self.changed_on_recheck:
                row[7] = "2026-01-02T03:04:06Z"
        return b"".join(json.dumps(row).encode() + b"\n" for row in rows)


class ResourceObserverTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.base = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.state = self.base / "state"
        (self.state / "workspaces").mkdir(parents=True)
        self.box = SimpleNamespace(
            state_root=lambda: self.state,
            validate_project=Path,
            BoxError=RuntimeError,
            MARKER=".oc-box-id",
            maintenance_host_env=lambda: os.environ,
        )
        self.root = observer._pin_root(self.stack, self.state, os.geteuid())

    def workspace(self, number):
        ident, container = f"{number:032x}", f"{number:064x}"
        project = self.base / f"project-{number}"
        project.mkdir()
        (project / self.box.MARKER).write_text(ident + "\n")
        path = self.state / "workspaces" / ident / "workspace.json"
        path.parent.mkdir()
        data = {
            "version": 2,
            "id": ident,
            "project": str(project),
            "home": "/home/workspace",
            "container": "oc-box-" + ident,
            "home_volume": "oc-box-home-" + ident,
            "pids": 1024,
        }
        workspace_identity.record(data, *workspace_identity.snapshot(project))
        path.write_text(json.dumps(data))
        return path, [
            container,
            data["container"],
            "running",
            True,
            False,
            False,
            False,
            STARTED,
            500 + number,
            "/fixture/libpod-" + container + ".scope",
            ident,
            "true",
            [
                {"Type": "bind", "Source": str(project), "Destination": str(project)},
                {
                    "Type": "volume",
                    "Name": data["home_volume"],
                    "Destination": data["home"],
                },
            ],
        ]

    def discover(self, engine):
        with mock.patch.object(
            observer.history_overlap_domains,
            "observe_process_start",
            side_effect=lambda pid: pid + 100,
        ):
            return observer._discover(self.box, self.root, engine)

    def test_batch_discovery_checks_ownership_mounts_and_same_live_run(self):
        _, first = self.workspace(1)
        _, second = self.workspace(2)
        _, restarted = self.workspace(3)
        _, bad_mount = self.workspace(4)
        _, bad_label = self.workspace(5)
        symlink_path, symlink_row = self.workspace(6)
        symlink_path.unlink()
        symlink_path.symlink_to(self.base / "missing")
        bad_mount[-1][0]["Source"] = "/wrong"
        bad_label[10] = another = "a" * 32
        unrelated = copy.deepcopy(first)
        unrelated[0], unrelated[1] = "a" * 64, "oc-box-" + another
        engine = FixtureEngine(
            (first, second, restarted, bad_mount, bad_label, symlink_row, unrelated)
        )
        engine.changed_on_recheck.add(restarted[0])

        self.assertEqual(
            [target.container for target in self.discover(engine)],
            [first[0], second[0]],
        )
        ps, inspect, recheck = engine.calls
        self.assertEqual(ps[: len(observer._PS)], observer._PS)
        self.assertTrue(ps[-1].startswith("name=^oc-box-("))
        self.assertNotIn(another, ps[-1])
        self.assertEqual(
            inspect[len(observer._INSPECT) :],
            tuple(
                row[0]
                for row in (first, second, restarted, bad_mount, bad_label, symlink_row)
            ),
        )
        self.assertEqual(
            recheck[len(observer._INSPECT) :], (first[0], second[0], restarted[0])
        )

    def test_discovery_refuses_overflow_before_engine_access(self):
        for index in range(3):
            self.workspace(index + 1)
        engine = FixtureEngine(())
        with (
            mock.patch.object(observer.registry, "MAX_WORKSPACES", 2),
            self.assertRaises(observer._Unavailable),
        ):
            self.discover(engine)
        self.assertEqual(engine.calls, [])

    def test_workspace_gate_and_rechecks_fence_publication(self):
        path, row = self.workspace(1)
        (target,) = self.discover(FixtureEngine((row,)))
        sample = {
            "state": {"identity": [target.pid, target.start_ticks]},
            "resources": {"tasks": {"used": 940, "level": "warning"}},
        }
        sampler = SimpleNamespace(
            SampleUnavailable=RuntimeError, sample=mock.Mock(return_value=sample)
        )
        monitor = mock.Mock()
        monitor.read_policy.return_value = {"tasks": 2048}
        action = {"resource": "tasks", "outcome": "unverified"}
        monitor.read_status.return_value = {"action": action}
        display = {"container": target.container, "status": "warning", "action": action}
        monitor._public.return_value = display

        gate, _ = observer.workspace_control._acquire_workspace_gate(
            path, observer._WORKSPACE_LOCK, 0
        )
        try:
            self.assertIsNone(
                observer._observe(self.root, target, None, sampler, monitor)
            )
            sampler.sample.assert_not_called()
            monitor._publish.assert_not_called()
        finally:
            os.close(gate)

        previous = {"prior": "sample"}
        self.assertIs(
            observer._observe(self.root, target, previous, sampler, monitor), sample
        )
        sampler.sample.assert_called_once_with(
            target.container, STARTED, target.pid, target.cgroup, previous
        )
        projected, container, started = monitor._public.call_args.args
        self.assertEqual((container, started), (target.container, STARTED))
        self.assertEqual(projected["resources"]["tasks"]["saved"], 1024)
        self.assertEqual(projected["resources"]["tasks"]["mode"], "auto")
        self.assertEqual(projected["resources"]["tasks"]["ceiling"], 2048)
        self.assertEqual(projected["action"], action)
        monitor.read_status.assert_called_once_with(
            path, target.container, STARTED, allow_stale=True
        )
        monitor._publish.assert_called_once_with(path, display, durable=True)

        # A PID reused with a new start tick or a rewritten registry entry
        # must not publish as the previously inspected run.
        monitor._publish.reset_mock()
        sample["state"]["identity"][1] += 1
        self.assertIsNone(observer._observe(self.root, target, None, sampler, monitor))
        monitor._publish.assert_not_called()
        sample["state"]["identity"][1] -= 1
        sampler.sample.reset_mock()
        with path.open("a") as stream:
            stream.write("\n")
        self.assertIsNone(observer._observe(self.root, target, None, sampler, monitor))
        sampler.sample.assert_not_called()
        monitor._publish.assert_not_called()

    def test_ensure_uses_exact_existing_root_and_private_singleton(self):
        path, _ = self.workspace(1)
        env = {
            "HOME": str(self.base),
            "PATH": "/normal/launcher/path",
            "XDG_DATA_DIRS": "/usr/share",
            "PROVIDER_TOKEN": "fixture",
            "PYTHONPATH": "/untrusted",
        }
        lock = observer._open_lock(self.root)
        self.addCleanup(os.close, lock)
        self.assertTrue(observer._try_lock(lock))
        spawn = mock.Mock(return_value=True)
        with (
            mock.patch.dict(os.environ, env, clear=True),
            mock.patch.object(
                observer.workspace_podman, "_host_uid", return_value=os.geteuid()
            ),
            mock.patch.object(observer.shutil, "which", return_value=sys.executable),
            mock.patch.object(observer, "_spawn", spawn),
        ):
            self.assertFalse(
                observer.ensure(self.box, path.with_name("not-workspace.json"))
            )
            self.assertTrue(observer.ensure(self.box, path))
            spawn.assert_not_called()
            observer.fcntl.flock(lock, observer.fcntl.LOCK_UN)
            self.assertTrue(observer.ensure(self.box, path))
            child_env = spawn.call_args.args[-1]
            self.assertEqual(
                child_env,
                {
                    "HOME": str(self.base),
                    "XDG_DATA_DIRS": "/usr/share",
                    "PATH": observer._SYSTEM_PATH,
                    "LC_ALL": "C",
                    "LANG": "C",
                    "OC_BOX_STATE_HOME": str(self.state),
                },
            )
            spawn.reset_mock()
            with mock.patch.dict(os.environ, {"CONTAINER_HOST": "fixture"}):
                self.assertFalse(observer.ensure(self.box, path))
            spawn.assert_not_called()
            lock_path = self.state / observer._OBSERVER_LOCK
            lock_path.chmod(0o644)
            self.assertFalse(observer.ensure(self.box, path))
        spawn.assert_not_called()

    def test_spawn_reaps_short_refusal_and_timed_out_child(self):
        lock = observer._open_lock(self.root)
        self.addCleanup(os.close, lock)
        self.assertTrue(observer._try_lock(lock))
        real_popen = subprocess.Popen
        for script, expected in (
            ("raise SystemExit(11)", 11),
            ("import time; time.sleep(10)", -9),
        ):
            with self.subTest(script=script):
                started = []

                def launch(command, **options):
                    self.assertEqual(Path(command[5]).name, "resource_observer.py")
                    self.assertEqual(
                        [options[key] for key in ("stdin", "stdout", "stderr")],
                        [subprocess.DEVNULL] * 3,
                    )
                    self.assertTrue(options["start_new_session"])
                    self.assertEqual(options["pass_fds"][0], lock)
                    process = real_popen(
                        (sys.executable, "-I", "-B", "-c", script), **options
                    )
                    started.append(process)
                    return process

                with (
                    mock.patch.object(
                        observer, "_START_SECONDS", 1 if expected == 11 else 0.1
                    ),
                    mock.patch.object(observer.subprocess, "Popen", side_effect=launch),
                ):
                    self.assertFalse(
                        observer._spawn(self.root, lock, "/fixture/podman", {})
                    )
                self.assertEqual(started[0].returncode, expected)

    def test_child_acknowledges_only_a_verified_engine_before_deadline(self):
        executable = Path("/fixture/podman")
        lock = observer._open_lock(self.root)
        self.addCleanup(os.close, lock)
        self.assertTrue(observer._try_lock(lock))
        for outcome in ("verified", "binding-refused", "late"):
            with self.subTest(outcome=outcome):
                result, ready = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
                engine = object()

                def verify(stack, selected, uid, environment, deadline):
                    self.assertEqual(selected, executable)
                    self.assertEqual(deadline, 1)
                    self.assertNotIn("OC_BOX_STATE_HOME", environment)
                    with self.assertRaises(BlockingIOError):
                        os.read(result, 1)
                    if outcome == "binding-refused":
                        raise observer._Unavailable()
                    return engine

                def run(box, root, inherited, bound_engine, sampler, monitor):
                    self.assertEqual((inherited, bound_engine), (lock, engine))
                    self.assertEqual(os.read(result, 1), b"1")

                try:
                    with (
                        mock.patch.dict(
                            os.environ, {"OC_BOX_STATE_HOME": str(self.state)}
                        ),
                        mock.patch.dict(
                            sys.modules,
                            {
                                "oc_box": self.box,
                                "resource_monitor": object(),
                                "resource_sampler": object(),
                            },
                        ),
                        mock.patch.object(
                            observer.workspace_podman,
                            "_host_uid",
                            return_value=os.geteuid(),
                        ),
                        mock.patch.object(observer, "_Engine", side_effect=verify),
                        mock.patch.object(observer, "_run", side_effect=run) as loop,
                        mock.patch.object(
                            observer.time,
                            "monotonic",
                            return_value=1.1 if outcome == "late" else 0.9,
                        ),
                    ):
                        self.assertEqual(
                            observer._main(executable, lock, ready, 1_000_000_000),
                            0 if outcome == "verified" else 1,
                        )
                    self.assertEqual(loop.call_count, int(outcome == "verified"))
                    self.assertEqual(os.read(result, 1), b"")
                finally:
                    os.close(result)

    def test_transient_inventory_never_masks_a_hard_pin_or_transport_refusal(self):
        engine = observer._Engine.__new__(observer._Engine)
        engine.binary = mock.Mock()
        engine.roots = (mock.Mock(),)
        engine.environment = {}
        inventory_error = observer.workspace_podman.InventoryError
        timeout = inventory_error("engine-timeout")
        changed = inventory_error("engine-binding-changed")
        unreaped = inventory_error("engine-transport-unreaped")
        for outcome, drift, expected in (
            ((125, b""), None, observer._RetryInventory),
            (timeout, None, observer._RetryInventory),
            (timeout, changed, inventory_error),
            (unreaped, None, inventory_error),
        ):
            with self.subTest(outcome=outcome, drift=drift):
                engine.roots[0].recheck.side_effect = (None, drift)
                with (
                    mock.patch.object(
                        observer.workspace_podman, "_capture_pinned"
                    ) as capture,
                    self.assertRaises(expected) as caught,
                ):
                    if isinstance(outcome, Exception):
                        capture.side_effect = outcome
                    else:
                        capture.return_value = outcome
                    engine._query(observer._INFO, 0, 4096)
                if expected is inventory_error:
                    self.assertIs(caught.exception, drift or outcome)
                self.assertEqual(
                    capture.call_args.args[1], ("--remote=false", *observer._INFO)
                )

    def test_detached_child_keeps_scope_after_launcher_closes_its_lock(self):
        wait, release = os.pipe2(os.O_CLOEXEC)
        self.addCleanup(os.close, release)
        lock = observer._open_lock(self.root)
        self.assertTrue(observer._try_lock(lock))
        started = []
        real_popen = subprocess.Popen

        def launch(command, **options):
            ready = options["pass_fds"][1]
            options["pass_fds"] += (wait,)
            process = real_popen(
                (
                    sys.executable,
                    "-I",
                    "-B",
                    "-c",
                    f"import os; os.write({ready}, b'1'); os.close({ready}); os.read({wait}, 1)",
                ),
                **options,
            )
            started.append(process)
            return process

        try:
            with mock.patch.object(observer.subprocess, "Popen", side_effect=launch):
                self.assertTrue(observer._spawn(self.root, lock, "/fixture/podman", {}))
        finally:
            os.close(lock)
            os.close(wait)
        other = observer._open_lock(self.root)
        self.addCleanup(os.close, other)
        try:
            self.assertFalse(observer._try_lock(other))
        finally:
            os.write(release, b"1")
            self.assertEqual(started[0].wait(timeout=2), 0)
        self.assertTrue(observer._try_lock(other))

    def test_idle_unlock_rechecks_for_a_concurrent_launch(self):
        _, row = self.workspace(1)
        (target,) = self.discover(FixtureEngine((row,)))
        lock = observer._open_lock(self.root)
        self.addCleanup(os.close, lock)
        self.assertTrue(observer._try_lock(lock))
        clock = [0.0]
        scans, samples = [], []

        def discovery(*args):
            scans.append(clock[0])
            if scans == [0, 3, 6, 6]:
                # The owning launch saw a locked observer just before it
                # released the singleton. Its running entry is visible now.
                other = observer._open_lock(self.root)
                try:
                    self.assertTrue(observer._try_lock(other))
                finally:
                    os.close(other)
                return (target,)
            return ()

        def observe(root, selected, previous, *args):
            samples.append((clock[0], selected.container, previous))
            return clock[0]

        with (
            mock.patch.object(observer, "_DISCOVERY_INTERVAL", 3),
            mock.patch.object(observer, "_IDLE_SECONDS", 6),
            mock.patch.object(observer.time, "monotonic", side_effect=lambda: clock[0]),
            mock.patch.object(
                observer.time,
                "sleep",
                side_effect=lambda seconds: clock.__setitem__(0, clock[0] + seconds),
            ),
            mock.patch.object(observer, "_discover", side_effect=discovery),
            mock.patch.object(observer, "_observe", side_effect=observe),
        ):
            observer._run(self.box, self.root, lock, None, None, None)
        self.assertEqual(scans, [0, 3, 6, 6, 9, 12, 15, 15])
        self.assertEqual(
            samples,
            [
                (6, target.container, None),
                (7, target.container, 6),
                (8, target.container, 7),
            ],
        )

    def test_inventory_retry_resumes_then_hard_refusal_ends_the_observer(self):
        _, row = self.workspace(1)
        (target,) = self.discover(FixtureEngine((row,)))
        lock = observer._open_lock(self.root)
        self.addCleanup(os.close, lock)
        self.assertTrue(observer._try_lock(lock))
        clock = [0.0]
        scans, samples = [], []
        engine = object()
        hard = observer._Unavailable()

        def discovery(box, root, selected):
            self.assertIs(selected, engine)
            scans.append(clock[0])
            if clock[0] == 3:
                raise observer._RetryInventory()
            if clock[0] == 7:
                raise hard
            return (target,)

        def observe(root, selected, previous, *args):
            samples.append((clock[0], previous))
            return clock[0]

        with (
            mock.patch.object(observer, "_DISCOVERY_INTERVAL", 3),
            mock.patch.object(observer.time, "monotonic", side_effect=lambda: clock[0]),
            mock.patch.object(
                observer.time,
                "sleep",
                side_effect=lambda seconds: clock.__setitem__(0, clock[0] + seconds),
            ),
            mock.patch.object(observer, "_discover", side_effect=discovery),
            mock.patch.object(observer, "_observe", side_effect=observe),
            self.assertRaises(observer._Unavailable) as caught,
        ):
            observer._run(self.box, self.root, lock, engine, None, None)
        self.assertIs(caught.exception, hard)
        self.assertEqual(scans, [0, 3, 4, 7])
        self.assertEqual(
            samples, [(0, None), (1, 0), (2, 1), (4, None), (5, 4), (6, 5)]
        )

    def test_repeated_inventory_failures_use_fixed_backoff_and_stop(self):
        lock = observer._open_lock(self.root)
        self.addCleanup(os.close, lock)
        self.assertTrue(observer._try_lock(lock))
        clock = [0.0]
        attempts = []

        def fail(*args):
            attempts.append(clock[0])
            raise observer._RetryInventory()

        with (
            mock.patch.object(observer.time, "monotonic", side_effect=lambda: clock[0]),
            mock.patch.object(
                observer.time,
                "sleep",
                side_effect=lambda seconds: clock.__setitem__(0, clock[0] + seconds),
            ),
            mock.patch.object(observer, "_discover", side_effect=fail),
            mock.patch.object(observer, "_observe") as observe,
        ):
            observer._run(self.box, self.root, lock, object(), None, None)
        self.assertEqual(attempts, [0, 1, 3, 7])
        observe.assert_not_called()


if __name__ == "__main__":
    unittest.main()

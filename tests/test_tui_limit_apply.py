"""Synthetic local-engine/cgroup witnesses; never run real Podman or resize a host."""

from contextlib import contextmanager, ExitStack
import copy
from dataclasses import replace
import json
import os
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_box import (
    oc_box as launcher,
    resource_limit_apply as compute,
    resource_monitor as monitor,
    tui_limit_apply as live,
    tui_limits,
    workspace_control,
    workspace_identity,
)


WORKSPACE, CONTAINER = "a" * 32, "b" * 64
STARTED = "2026-01-02T03:04:05.123456789Z"
GIB = tui_limits.GIB
LABEL = "io.oc-box.workspace"
CPU_PERIOD = "--cpu-period=100000"
read_live_cgroup = live._cgroup


class FixtureEngine:
    def __init__(self, data, cpu=4, memory=8 * GIB, swap=8 * GIB, *, volume=None):
        self.calls = []
        self.persisted = None
        self.other_resources = {}
        self.scope = Mock(return_value=("fixture-scope",))
        self.roots = ()
        self.observed = live._Live(
            ("pid-generation",), (cpu * 100_000, 100_000), memory, swap, 2048
        )
        name, home = data["container"], data["home_volume"]
        self.name = name
        private_home = str(volume or "/synthetic/local-volume/_data")
        self.container = {
            "Id": CONTAINER,
            "Name": name,
            "Config": {"Labels": {LABEL: WORKSPACE}},
            "State": {
                "Status": "running",
                "Running": True,
                "Paused": False,
                "Restarting": False,
                "Pid": 1234,
                "ConmonPid": 1235,
                "StartedAt": STARTED,
                "FinishedAt": "0001-01-01T00:00:00Z",
                "CgroupPath": "/fixture/libpod-" + CONTAINER + ".scope",
            },
            "Mounts": [
                {"Type": "bind", "Source": data["project"], "Destination": "/project"},
                {
                    "Type": "volume",
                    "Source": private_home,
                    "Name": home,
                    "Destination": data["home"],
                },
            ],
            "HostConfig": {
                "NanoCpus": 0,
                "CpuPeriod": 100_000,
                "CpuQuota": cpu * 100_000,
                "Memory": memory,
                "MemorySwap": memory + swap if swap >= 0 else -1,
                "PidsLimit": 2048,
                "RestartPolicy": {"Name": "no"},
            },
        }
        self.volume = {
            "Name": home,
            "Driver": "local",
            "Scope": "local",
            "Labels": {LABEL: WORKSPACE},
            "Mountpoint": private_home,
        }

    def inspect(self, kind, selector):
        if kind == "volume" and selector == self.volume["Name"]:
            return copy.deepcopy(self.volume)
        if kind == "container" and selector == self.name:
            return copy.deepcopy(self.container)
        raise AssertionError("Wrong inspect target")

    def _run(self, args, limit):
        if (
            args != ("generate", "spec", "--compact", "--name=false", "--", CONTAINER)
            or limit != 1024 * 1024
        ):
            raise AssertionError("Unexpected generated-spec query")
        host = (
            self.persisted
            if self.persisted is not None
            else self.container["HostConfig"]
        )
        resources = copy.deepcopy(self.other_resources)
        resources.setdefault("cpu", {}).update(
            quota=host["CpuQuota"], period=host["CpuPeriod"]
        )
        resources.setdefault("memory", {}).update(
            limit=host["Memory"], swap=host["MemorySwap"]
        )
        resources.setdefault("pids", {})["limit"] = host["PidsLimit"]
        return json.dumps(
            {
                "name": self.name,
                "labels": self.container["Config"]["Labels"],
                "resource_limits": resources,
                "env": {"TOKEN": "PRIVATE_GENERATED_SPEC"},
            }
        ).encode()

    def update(self, ident, flags):
        self.calls.append((ident, tuple(flags)))
        cpu, memory, swap = self.observed.cpu, self.observed.memory, self.observed.swap
        tasks = self.observed.tasks
        limits = (
            self.persisted
            if self.persisted is not None
            else self.container["HostConfig"]
        )
        for flag, value in (arg.split("=", 1) for arg in flags):
            if flag == "--cpu-period":
                cpu = (cpu[0], int(value))
                limits["CpuPeriod"] = cpu[1]
            elif flag == "--cpu-quota":
                cpu = (int(value), cpu[1])
                limits["CpuQuota"] = cpu[0]
            elif flag == "--memory":
                memory = limits["Memory"] = int(value)
            elif flag == "--memory-swap":
                total = limits["MemorySwap"] = int(value)
                swap = -1 if total == -1 else total - memory
            elif flag == "--pids-limit":
                tasks = limits["PidsLimit"] = int(value)
            else:
                raise AssertionError("Unexpected update option")
        self.observed = replace(
            self.observed, cpu=cpu, memory=memory, swap=swap, tasks=tasks
        )


class ApplyTests(unittest.TestCase):
    def setUp(self):
        self.work = ExitStack()
        self.addCleanup(self.work.close)
        temp = Path(self.work.enter_context(tempfile.TemporaryDirectory()))
        directory = temp / "state" / "workspaces" / WORKSPACE
        directory.mkdir(parents=True)
        project = temp / "project"
        project.mkdir()
        (project / ".oc-box-id").write_text(WORKSPACE + "\n")
        self.data = {
            "version": 2,
            "id": WORKSPACE,
            "project": str(project),
            "home": "/home/fixture",
            "distro": "debian",
            "image": "fixture",
            "container": "oc-box-" + WORKSPACE,
            "home_volume": "oc-box-home-" + WORKSPACE,
            "cpus": "3",
            "memory": "6g",
            "ready": True,
            "opencode_version": "2.4.1",
        }
        workspace_identity.record(self.data, *workspace_identity.snapshot(project))
        self.path = directory / "workspace.json"
        self.path.write_text(json.dumps(self.data))
        self.saved = self.path.read_bytes()
        workspace_control.capture(self.path)
        self.box = SimpleNamespace(
            state_root=lambda: temp / "state",
            validate_project=lambda path: path,
            container_project=lambda _: "/project",
            _atomic_json_file=launcher._atomic_json_file,
        )
        self.engine = FixtureEngine(self.data)
        self.work.enter_context(patch.object(live, "_engine", self._engine))
        self.work.enter_context(
            patch.object(
                live,
                "_cgroup",
                side_effect=lambda *args, **kwargs: self.engine.observed,
            )
        )
        self.base = tui_limits.LimitTarget(
            WORKSPACE, CONTAINER, STARTED, 400_000, 8 * GIB
        )

    @contextmanager
    def _engine(self, box, deadline):
        yield self.engine, self.engine.scope()

    def apply(self, draft, **mode):
        live.apply(self.box, draft, **{"demo": False, "read_only": False, **mode})

    def assert_refused(self, reason, draft, **mode):
        with self.assertRaises(tui_limits.LimitError) as caught:
            self.apply(draft, **mode)
        self.assertEqual(caught.exception.reason, reason)
        self.assertEqual(self.engine.calls, [])

    def test_manual_pids_can_increase_and_decrease_without_saving_limits(self):
        self.engine.observed = replace(self.engine.observed, tasks_current=308)
        base = replace(self.base, pids=2048)
        self.apply(tui_limits.LimitDraft(base, pids=2560))
        self.apply(tui_limits.LimitDraft(replace(base, pids=2560), pids=1536))
        self.assertEqual(
            self.engine.calls,
            [
                (CONTAINER, ("--pids-limit=2560",)),
                (CONTAINER, ("--pids-limit=1536",)),
            ],
        )
        self.assertEqual(self.engine.observed.tasks, 1536)
        self.assertEqual(self.engine.observed.cpu, (400_000, 100_000))
        self.assertEqual(self.engine.observed.memory, 8 * GIB)
        self.assertEqual(self.path.read_bytes(), self.saved)

    def test_manual_pids_decrease_refuses_a_late_increase_in_tasks(self):
        base = replace(self.base, pids=2048)
        low = replace(self.engine.observed, tasks_current=308)
        high = replace(low, tasks_current=1600)
        with patch.object(live, "_cgroup", side_effect=(low, high)):
            self.assert_refused("tasks-in-use", tui_limits.LimitDraft(base, pids=1536))
        self.assertFalse(monitor.manual_update_pending(self.path, CONTAINER, STARTED))

    def test_manual_pids_readback_disagreement_retains_the_dispatch_fence(self):
        base = replace(self.base, pids=2048)
        draft = tui_limits.LimitDraft(base, pids=2560)
        native_update = self.engine.update

        def partial_update(container, flags):
            native_update(container, flags)
            self.engine.observed = replace(self.engine.observed, tasks=2048)

        with patch.object(self.engine, "update", side_effect=partial_update):
            with self.assertRaises(tui_limits.LimitError) as first:
                self.apply(draft)
            with self.assertRaises(tui_limits.LimitError) as again:
                self.apply(draft)
        self.assertEqual(first.exception.reason, "unverified")
        self.assertEqual(again.exception.reason, "pending")
        self.assertEqual(self.engine.calls, [(CONTAINER, ("--pids-limit=2560",))])
        self.assertEqual(self.path.read_bytes(), self.saved)

    def test_apply_updates_exact_id_once_and_preserves_saved_limits_and_swap_allowance(
        self,
    ):
        draft = tui_limits.LimitDraft(self.base, cpu=600_000, memory=22 * GIB)
        self.apply(draft)
        self.assertEqual(
            self.engine.calls,
            [
                (
                    CONTAINER,
                    (
                        CPU_PERIOD,
                        "--cpu-quota=600000",
                        f"--memory={22 * GIB}",
                        f"--memory-swap={30 * GIB}",
                    ),
                )
            ],
        )
        self.assertEqual(self.path.read_bytes(), self.saved)
        self.assertEqual(self.engine.observed.swap, 8 * GIB)
        self.assertFalse(monitor.manual_update_pending(self.path, CONTAINER, STARTED))

    def test_single_setting_omits_other_flags_and_retains_unlimited_swap(self):
        self.apply(tui_limits.LimitDraft(self.base, cpu=450_000))
        self.assertEqual(
            self.engine.calls, [(CONTAINER, (CPU_PERIOD, "--cpu-quota=450000"))]
        )
        self.engine = FixtureEngine(self.data, swap=-1)
        self.apply(tui_limits.LimitDraft(self.base, memory=7 * GIB))
        self.assertEqual(
            self.engine.calls,
            [(CONTAINER, (f"--memory={7 * GIB}", "--memory-swap=-1"))],
        )

    def test_mode_and_forged_target_refuse_before_registry_or_engine(self):
        draft = tui_limits.LimitDraft(self.base, cpu=450_000)
        with patch.object(live, "_registration") as registration:
            for mode in ({"read_only": True}, {"demo": True}):
                self.assert_refused("unsupported", draft, **mode)
            self.assert_refused(
                "unsupported", tui_limits.LimitDraft(self.base, cpu=400_001)
            )
            registration.assert_not_called()
        self.assertFalse(self.path.with_name(".live-limits.lock").exists())

    def test_busy_or_uncertain_control_and_concurrent_apply_do_not_dispatch(self):
        draft = tui_limits.LimitDraft(self.base, cpu=450_000)
        with monitor._budget(self.path) as admitted:
            self.assertTrue(admitted)
            self.assert_refused("busy", draft)
        with workspace_control.admission(self.path, timeout=0):
            self.assert_refused("busy", draft)
        record, _ = live._registration(self.box, self.base)
        with live._serialize(record):
            self.assert_refused("busy", draft)
        workspace_control.mark_uncertain(self.path)
        self.assert_refused("busy", draft)

    def test_exact_run_pending_intent_is_checked_under_all_live_update_locks(self):
        name = monitor.manual_intent_name(CONTAINER, STARTED)
        self.path.with_name(name).symlink_to(self.path)
        original = monitor.manual_update_pending

        def guarded_pending(*args):
            with monitor._budget(self.path) as admitted:
                self.assertFalse(admitted)
            for gate in (
                workspace_control.admission,
                workspace_control.live_limit_gate,
            ):
                with self.assertRaises(workspace_control.ControlError):
                    with gate(self.path, timeout=0):
                        self.fail("update lock was not held")
            return original(*args)

        with patch.object(
            monitor, "manual_update_pending", side_effect=guarded_pending
        ):
            self.assert_refused(
                "pending", tui_limits.LimitDraft(self.base, memory=7 * GIB)
            )
        next_start = "2026-01-03T03:04:05Z"
        self.engine.container["State"]["StartedAt"] = next_start
        self.apply(
            tui_limits.LimitDraft(
                replace(self.base, started_at=next_start), cpu=450_000
            )
        )
        self.assertEqual(len(self.engine.calls), 1)
        self.assertTrue(self.path.with_name(name).is_symlink())

    def test_stop_after_intent_publication_refuses_before_dispatch(self):
        publish = live.workspace_preferences._OwnedIntent.publish

        def stop_after_publish(intent, value):
            publish(intent, value)
            workspace_control.request_stop(self.path)

        with patch.object(
            live.workspace_preferences._OwnedIntent, "publish", stop_after_publish
        ):
            self.assert_refused("stale", tui_limits.LimitDraft(self.base, cpu=450_000))
        self.assertFalse(monitor.manual_update_pending(self.path, CONTAINER, STARTED))
        self.assertEqual(self.path.read_bytes(), self.saved)

    def test_stale_resource_matrix_refuses_before_mutation(self):
        draft = tui_limits.LimitDraft(self.base, cpu=450_000)
        for key, value in (
            ("Id", "c" * 64),
            ("Name", "other"),
            ("State", {"Running": False, "Status": "exited"}),
            ("Config", {"Labels": {LABEL: "d" * 32}}),
            ("Mounts", []),
            (
                "HostConfig",
                {
                    "CpuPeriod": 100_000,
                    "CpuQuota": 500_000,
                    "Memory": 8 * GIB,
                    "MemorySwap": 16 * GIB,
                },
            ),
        ):
            with self.subTest(key=key):
                self.engine = FixtureEngine(self.data)
                self.engine.container[key] = value
                self.assert_refused("stale", draft)
        self.engine = FixtureEngine(self.data)
        self.engine.container["State"]["StartedAt"] = "2026-01-02T03:04:06Z"
        self.assert_refused("stale", draft)

    def test_lowering_memory_refuses_an_unverifiable_swap_limit(self):
        self.engine.container["HostConfig"]["MemorySwap"] = 0
        self.assert_refused("stale", tui_limits.LimitDraft(self.base, memory=7 * GIB))

    def test_partial_drafts_require_other_limits_to_agree_before_dispatch(self):
        for field, drift, draft in (
            ("memory", 6 * GIB, tui_limits.LimitDraft(self.base, cpu=450_000)),
            ("swap", 6 * GIB, tui_limits.LimitDraft(self.base, cpu=450_000)),
            (
                "cpu",
                (300_000, 100_000),
                tui_limits.LimitDraft(self.base, memory=7 * GIB),
            ),
        ):
            with self.subTest(field=field):
                self.engine = FixtureEngine(self.data)
                self.engine.observed = replace(self.engine.observed, **{field: drift})
                self.assert_refused("stale", draft)

    def test_fractional_cpu_draft_dispatches_integer_quota(self):
        self.engine.container["HostConfig"]["CpuQuota"] = 410_000
        self.engine.observed = replace(self.engine.observed, cpu=(410_000, 100_000))
        target = replace(self.base, cpu=410_000)
        self.apply(tui_limits.LimitDraft(target, cpu=460_000))
        self.assertEqual(
            self.engine.calls, [(CONTAINER, (CPU_PERIOD, "--cpu-quota=460000"))]
        )

    def test_scope_config_change_refuses_before_mutation(self):
        base = ("graph", "run", "volume", "overlay", {"mountopt": "nodev"}, "/cfg")
        self.engine.scope.side_effect = [
            base,
            (*base[:4], {"mountopt": "noexec"}, base[-1]),
        ]
        self.assert_refused(
            "engine-scope", tui_limits.LimitDraft(self.base, cpu=450_000)
        )

    def test_preflight_names_missing_witness_without_mutation(self):
        draft = tui_limits.LimitDraft(self.base, cpu=450_000)
        self.engine.container["HostConfig"].pop("MemorySwap")
        self.assert_refused("podman-limits", draft)
        self.engine.container["HostConfig"]["MemorySwap"] = 16 * GIB
        self.engine.observed = replace(self.engine.observed, swap=None)
        self.assert_refused("cgroup-controllers", draft)

    def test_preflight_does_not_render_raw_engine_error(self):
        draft = tui_limits.LimitDraft(self.base, cpu=450_000)
        with patch.object(self.engine, "inspect", side_effect=OSError("PRIVATE_DATA")):
            with self.assertRaises(tui_limits.LimitError) as caught:
                self.apply(draft)
        self.assertEqual(caught.exception.reason, "container-inspect")
        self.assertNotIn("PRIVATE_DATA", str(caught.exception))
        self.assertEqual(self.engine.calls, [])

    def test_desktop_search_paths_are_preserved_without_forwarding_other_environment(
        self,
    ):
        source = {
            "XDG_CONFIG_DIRS": "/etc/xdg:/usr/etc/xdg",
            "XDG_DATA_DIRS": "/usr/local/share:/usr/share",
            "OTHER_VALUE": "not forwarded",
        }
        box = SimpleNamespace(maintenance_host_env=lambda: {"PATH": "/usr/bin"})
        with patch.dict(os.environ, source, clear=True):
            self.assertEqual(
                live._local_environment(box),
                {
                    "PATH": "/usr/bin",
                    **{key: source[key] for key in live._XDG_SEARCH_DIRS},
                },
            )
        for key in (
            "CONTAINER_HOST",
            "DOCKER_HOST",
            "CONTAINERS_STORAGE_CONF",
            "STORAGE_DRIVER",
        ):
            with self.subTest(key=key):
                with patch.dict(
                    os.environ, {**source, key: "test-override"}, clear=True
                ):
                    with self.assertRaises(tui_limits.LimitError) as caught:
                        live._local_environment(box)
                self.assertEqual(caught.exception.reason, "engine-selectors")

    def test_desktop_search_path_requires_absolute_entries(self):
        box = SimpleNamespace(maintenance_host_env=lambda: {})
        with patch.dict(
            os.environ, {"XDG_DATA_DIRS": "/usr/share:relative"}, clear=True
        ):
            with self.assertRaises(tui_limits.LimitError) as caught:
                live._local_environment(box)
        self.assertEqual(caught.exception.reason, "engine-selectors")

    def test_ordinary_launcher_stop_waits_for_the_live_update_gate(self):
        real_gate = workspace_control.live_limit_gate
        waiting = threading.Event()
        failures = []

        @contextmanager
        def watch_gate(path, *, timeout):
            waiting.set()
            with real_gate(path, timeout=timeout):
                yield

        def stop():
            try:
                launcher.stop_container(self.data)
            except BaseException as error:
                failures.append(type(error).__name__)

        with (
            patch.object(launcher, "state_root", self.box.state_root),
            patch.object(
                launcher, "inspect_owned", return_value={"State": {"Running": True}}
            ),
            patch.object(launcher, "podman") as podman,
            patch.object(workspace_control, "live_limit_gate", watch_gate),
        ):
            with real_gate(self.path, timeout=0):
                thread = threading.Thread(target=stop)
                thread.start()
                try:
                    self.assertTrue(waiting.wait(3))
                    podman.assert_not_called()
                finally:
                    self.addCleanup(thread.join, 3)
            thread.join(3)
            self.assertFalse(thread.is_alive())
            self.assertEqual(failures, [])
            podman.assert_called_once_with(
                "stop", "--time", "10", self.data["container"], capture=True
            )

    def test_post_dispatch_refusals_never_retry_or_claim_no_change(self):
        for day, mode in enumerate(
            ("command-error", "kernel-unchanged", "new-process", "stop-token"), start=2
        ):
            with self.subTest(mode=mode):
                started = f"2026-01-{day:02d}T03:04:05Z"
                target = replace(self.base, started_at=started)
                draft = tui_limits.LimitDraft(target, cpu=450_000)
                self.engine = FixtureEngine(self.data)
                self.engine.container["State"]["StartedAt"] = started
                real_update = self.engine.update

                def fail_after_update(ident, flags):
                    self.assertTrue(
                        monitor.manual_update_pending(self.path, CONTAINER, started)
                    )
                    prior = self.engine.observed
                    real_update(ident, flags)
                    if mode == "command-error":
                        raise RuntimeError("PRIVATE_DIAGNOSTIC")
                    if mode == "kernel-unchanged":
                        self.engine.observed = prior
                    if mode == "new-process":
                        self.engine.container["State"]["Pid"] += 1
                        new = self.engine.observed
                        self.engine.observed = live._Live(
                            ("new-generation",), new.cpu, new.memory, new.swap
                        )
                    if mode == "stop-token":
                        workspace_control.request_stop(self.path)

                with patch.object(self.engine, "update", side_effect=fail_after_update):
                    with self.assertRaises(tui_limits.LimitError) as caught:
                        self.apply(draft)
                self.assertEqual(caught.exception.reason, "unverified")
                self.assertNotIn("PRIVATE_DIAGNOSTIC", str(caught.exception))
                self.assertEqual(
                    self.engine.calls, [(CONTAINER, (CPU_PERIOD, "--cpu-quota=450000"))]
                )
                self.assertEqual(self.path.read_bytes(), self.saved)
                self.assertTrue(
                    monitor.manual_update_pending(self.path, CONTAINER, started)
                )
                with self.assertRaises(tui_limits.LimitError) as caught:
                    self.apply(
                        tui_limits.LimitDraft(replace(target, cpu=450_000), cpu=500_000)
                    )
                self.assertEqual(caught.exception.reason, "pending")
                self.assertEqual(len(self.engine.calls), 1)

    def test_update_transport_requests_closed_terminal_and_forces_local_target(self):
        binary = Mock()
        with patch.object(
            live.workspace_podman, "_capture_pinned", return_value=(0, b"")
        ) as run:
            engine = live._Engine(binary, {"PATH": "/bin"}, 42)
            engine.update(CONTAINER, (CPU_PERIOD, "--cpu-quota=450000"))
        run.assert_called_once_with(
            binary,
            (
                "--remote=false",
                "update",
                CPU_PERIOD,
                "--cpu-quota=450000",
                "--",
                CONTAINER,
            ),
            {"PATH": "/bin"},
            42,
            4096,
            detach_terminal=True,
        )

    def test_cgroup_parser_binds_to_exact_pid_path_and_reads_real_fixture_limits(self):
        target_path = "/slice/libpod-" + CONTAINER + ".scope"
        path = self.path.parent
        (path / "cpu.max").write_text("450000 100000\n")
        (path / "memory.max").write_text(f"{7 * GIB}\n")
        (path / "memory.swap.max").write_text("max\n")
        (path / "pids.max").write_text("8192\n")

        @contextmanager
        def fake_path_fd(name, uid, *, directory):
            self.assertEqual(name, live._CGROUP_ROOT + target_path)
            self.assertTrue(directory)
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
            try:
                yield fd, os.fstat(fd)
            finally:
                os.close(fd)

        def pin(stack, ident, pid, encoded, parts):
            self.assertEqual(
                (ident, pid, encoded), (CONTAINER, os.getpid(), target_path.encode())
            )
            fd, info = stack.enter_context(
                fake_path_fd(
                    live._CGROUP_ROOT + target_path, os.geteuid(), directory=True
                )
            )
            return live.resource_sampler._PinnedScope(
                -1,
                -1,
                (fd,),
                None,
                frozenset(),
                True,
                [pid, 42, 33, info.st_dev, info.st_ino],
            )

        with (
            patch.object(live.workspace_podman, "_path_fd", fake_path_fd),
            patch.object(live.resource_sampler, "_pin", side_effect=pin),
        ):
            result = read_live_cgroup(os.getpid(), target_path, CONTAINER, tasks=True)
            self.assertEqual(result.identity[:3], (os.getpid(), 42, target_path))
            self.assertEqual(
                (result.cpu_units(), result.memory, result.swap), (450_000, 7 * GIB, -1)
            )
            self.assertEqual(result.tasks, 8192)
            with self.assertRaises(tui_limits.LimitError):
                read_live_cgroup(os.getpid(), "/other/foreign.scope", CONTAINER)

    def test_apply_retains_uncertainty_when_unrequested_split_scope_cpu_changes(self):
        self.engine.observed = replace(
            self.engine.observed, scope_cpu=(400000, 100000), subgroup_cpu=True
        )
        update = self.engine.update

        def reapply_with_scope_drift(ident, flags):
            update(ident, flags)
            self.engine.observed = replace(
                self.engine.observed, scope_cpu=(401000, 100000)
            )

        with patch.object(self.engine, "update", side_effect=reapply_with_scope_drift):
            with self.assertRaises(tui_limits.LimitError) as caught:
                self.apply(tui_limits.LimitDraft(self.base, memory=10 * GIB))
        self.assertEqual(caught.exception.reason, "unverified")
        self.assertEqual(len(self.engine.calls), 1)
        self.assertTrue(monitor.manual_update_pending(self.path, CONTAINER, STARTED))

    def test_apply_rejects_unified_resource_override_before_dispatch(self):
        self.engine.container["HostConfig"]["CgroupConf"] = {"cpu.max": "400000 100000"}
        self.assert_refused(
            "podman-limits", tui_limits.LimitDraft(self.base, cpu=450_000)
        )
        self.assertFalse(monitor.manual_update_pending(self.path, CONTAINER, STARTED))

    def setup_compute(self, *, stopped=False):
        root = self.path.parent / "volumes"
        self.home = root / self.data["home_volume"] / "_data"
        self.home.mkdir(parents=True, exist_ok=True)
        self.engine = FixtureEngine(self.data, volume=self.home)
        self.engine.scope.return_value = (
            str(self.path.parent / "graph"),
            "run",
            str(root),
            "overlay",
            {},
            "/fixture",
        )
        if stopped:
            self.engine.container["State"].update(
                Status="exited",
                Running=False,
                Pid=0,
                FinishedAt="2026-01-03T03:04:05Z",
            )
            # Native inspect omits the zero conmon PID.
            self.engine.container["State"].pop("ConmonPid")

    def compute_live(self, changes, **kwargs):
        return compute.live(self.box, WORKSPACE, CONTAINER, STARTED, changes, **kwargs)

    def compute_offline(self, changes, **kwargs):
        with launcher.workspace_lock(self.path):
            return compute.offline(self.box, self.path, self.data, changes, **kwargs)

    def test_compute_live_four_limits_and_last_moment_admission(self):
        self.setup_compute()
        self.engine.container["HostConfig"]["NanoCpus"] = 4 * 10**9
        changes = {"cpu": 4501, "memory": 10 * GIB, "swap": 0, "tasks": 4096}
        order = []

        def snapshot(*args, **kwargs):
            order.append("snapshot")
            return self.engine.observed

        def admit():
            order.append("admit")
            self.assertEqual(self.engine.calls, [])
            with self.assertRaises(workspace_control.ControlError):
                with workspace_control.admission(self.path, timeout=0):
                    self.fail("admission was not held")
            with self.assertRaises(workspace_control.ControlError):
                with workspace_control.live_limit_gate(self.path, timeout=0):
                    self.fail("update gate was not held")

        admission = Mock(side_effect=admit)
        update = self.engine.update

        def native_update(ident, flags):
            update(ident, flags)
            self.engine.container["HostConfig"]["NanoCpus"] = 4_501_000_000

        with (
            patch.object(live, "_cgroup", side_effect=snapshot),
            patch.object(self.engine, "update", side_effect=native_update),
        ):
            result = self.compute_live(
                changes,
                expected={
                    "tasks": 2048,
                    "cpu": 4000,
                    "memory": 8 * GIB,
                    "swap": 8 * GIB,
                },
                admit=admission,
                dispatch=lambda: order.append("dispatch"),
            )
        self.assertEqual(result, changes)
        self.assertEqual(
            order, ["snapshot", "admit", "snapshot", "dispatch", "snapshot"]
        )
        admission.assert_called_once_with()
        self.assertEqual(
            self.engine.calls,
            [
                (
                    CONTAINER,
                    (
                        "--pids-limit=4096",
                        CPU_PERIOD,
                        "--cpu-quota=450100",
                        f"--memory={10 * GIB}",
                        f"--memory-swap={10 * GIB}",
                    ),
                )
            ],
        )
        self.assertEqual(self.path.read_bytes(), self.saved)

    def test_compute_live_preserves_swap_only_and_other_limits(self):
        self.setup_compute()
        self.assertEqual(self.compute_live({"memory": 6 * GIB}), {"memory": 6 * GIB})
        self.assertEqual(self.compute_live({"swap": GIB}), {"swap": GIB})
        self.assertEqual(
            self.engine.calls,
            [
                (CONTAINER, (f"--memory={6 * GIB}", f"--memory-swap={14 * GIB}")),
                (CONTAINER, (f"--memory={6 * GIB}", f"--memory-swap={7 * GIB}")),
            ],
        )
        self.assertEqual(self.engine.observed.memory, 6 * GIB)
        self.assertEqual(self.engine.observed.cpu_units(), 400_000)
        self.assertEqual(self.engine.observed.tasks, 2048)

    def test_compute_live_requires_the_sampler_scope_and_member_identity(self):
        self.setup_compute()
        identity = (1234, 192, self.engine.container["State"]["CgroupPath"], (12, 34))
        self.engine.observed = replace(self.engine.observed, identity=identity)
        with self.assertRaises(compute.LimitError) as caught:
            self.compute_live(
                {"tasks": 4096}, expected_cgroup=(*identity[:3], (12, 35))
            )
        self.assertEqual(caught.exception.reason, "stale")
        self.assertEqual(self.engine.calls, [])
        self.assertEqual(
            self.compute_live({"tasks": 4096}, expected_cgroup=identity),
            {"tasks": 4096},
        )

    def test_compute_live_refuses_stale_limits_and_interrupted_policy_admission(self):
        self.setup_compute()
        admit = Mock()
        with self.assertRaises(compute.LimitError) as caught:
            self.compute_live({"tasks": 4096}, expected={"tasks": 1024}, admit=admit)
        self.assertEqual(caught.exception.reason, "stale")
        admit.assert_not_called()
        admit.side_effect = compute.LimitError("busy")
        with self.assertRaises(compute.LimitError) as caught:
            self.compute_live({"tasks": 4096}, expected={"tasks": 2048}, admit=admit)
        self.assertEqual(caught.exception.reason, "busy")
        admit.side_effect = lambda: workspace_control.request_stop(self.path)
        with self.assertRaises(compute.LimitError) as caught:
            self.compute_live({"tasks": 4096}, expected={"tasks": 2048}, admit=admit)
        self.assertEqual(caught.exception.reason, "stale")
        self.assertEqual(self.engine.calls, [])

    def test_compute_live_rechecks_companion_ram_after_swap_admission(self):
        self.setup_compute()

        def admit():
            # An external edit kept the same swap-only allowance, but the
            # previously planned combined flag is now wrong.
            self.engine.container["HostConfig"].update(
                Memory=10 * GIB, MemorySwap=18 * GIB
            )
            self.engine.observed = replace(self.engine.observed, memory=10 * GIB)

        dispatch = Mock()
        with self.assertRaises(compute.LimitError) as caught:
            self.compute_live(
                {"swap": 4 * GIB},
                expected={"swap": 8 * GIB},
                admit=admit,
                dispatch=dispatch,
            )
        self.assertEqual(caught.exception.reason, "stale")
        dispatch.assert_not_called()
        self.assertEqual(self.engine.calls, [])

    def test_compute_live_rechecks_stop_intent_after_dispatch_callback(self):
        self.setup_compute()
        with self.assertRaises(compute.LimitError) as caught:
            self.compute_live(
                {"cpu": 4500},
                dispatch=lambda: workspace_control.request_stop(self.path),
            )
        self.assertEqual(caught.exception.reason, "stale")
        self.assertEqual(self.engine.calls, [])

    def test_compute_matches_unlimited_swap_semantics_in_native_readback(self):
        self.setup_compute()
        self.engine.container["HostConfig"]["MemorySwap"] = 0
        self.engine.observed = replace(self.engine.observed, swap=-1)
        update = self.engine.update

        def unset_unlimited_swap(ident, flags):
            update(ident, flags)
            self.engine.container["HostConfig"]["MemorySwap"] = 0

        with patch.object(self.engine, "update", side_effect=unset_unlimited_swap):
            self.assertEqual(
                self.compute_live({"memory": 4 * GIB}, expected={"swap": -1}),
                {"memory": 4 * GIB},
            )
        self.assertEqual(
            self.engine.calls,
            [(CONTAINER, (f"--memory={4 * GIB}", "--memory-swap=-1"))],
        )
        self.setup_compute(stopped=True)
        self.engine.container["HostConfig"]["MemorySwap"] = 0
        prepare = Mock()
        self.assertEqual(
            self.compute_offline({"memory": 4 * GIB}, prepare=prepare),
            {"memory": 4 * GIB},
        )
        self.assertEqual(self.engine.container["HostConfig"]["MemorySwap"], -1)
        self.engine.container["HostConfig"]["MemorySwap"] = 0
        self.assertEqual(
            self.compute_offline(
                {"memory": 4 * GIB}, expected=prepare.call_args.args[0]
            ),
            {"memory": 4 * GIB},
        )
        self.assertEqual(len(self.engine.calls), 1)

    def test_compute_live_requires_pids_kernel_agreement_before_and_after_update(self):
        self.setup_compute()
        self.engine.observed = replace(self.engine.observed, tasks=None)
        with self.assertRaises(compute.LimitError) as caught:
            self.compute_live({"cpu": 5000})
        self.assertEqual(caught.exception.reason, "cgroup-controllers")
        self.assertEqual(self.engine.calls, [])
        self.engine.observed = replace(self.engine.observed, tasks=2048)
        update = self.engine.update

        def no_kernel_change(ident, flags):
            before = self.engine.observed
            update(ident, flags)
            self.engine.observed = before

        with patch.object(self.engine, "update", side_effect=no_kernel_change):
            with self.assertRaises(compute.LimitError) as caught:
                self.compute_live({"tasks": 4096})
        self.assertEqual(caught.exception.reason, "unverified")
        self.assertEqual(self.engine.calls, [(CONTAINER, ("--pids-limit=4096",))])

    def test_compute_offline_binds_stopped_resource_and_verifies_same_state_retry(self):
        self.setup_compute(stopped=True)
        changes = {"tasks": 4096, "cpu": 5250, "memory": 10 * GIB, "swap": 4 * GIB}
        prepared = []

        def prepare(witness):
            self.assertEqual(self.engine.calls, [])
            prepared.append(json.loads(json.dumps(witness)))

        with patch.object(live, "_cgroup") as cgroup:
            self.assertEqual(self.compute_offline(changes, prepare=prepare), changes)
            self.assertEqual(set(prepared[0]), {"container", "binding", "post"})
            self.assertEqual(prepared[0]["container"], CONTAINER)
            self.assertEqual(len(prepared[0]["binding"]), 64)
            self.assertEqual(len(prepared[0]["post"]), 64)
            self.assertEqual(
                self.compute_offline(changes, expected=prepared[0]), changes
            )
            cgroup.assert_not_called()
        self.assertEqual(
            self.engine.calls,
            [
                (
                    CONTAINER,
                    (
                        "--pids-limit=4096",
                        CPU_PERIOD,
                        "--cpu-quota=525000",
                        f"--memory={10 * GIB}",
                        f"--memory-swap={14 * GIB}",
                    ),
                )
            ],
        )
        self.assertEqual(self.path.read_bytes(), self.saved)
        self.engine.container["State"]["FinishedAt"] = "2026-01-05T00:00:00Z"
        with self.assertRaises(compute.LimitError) as caught:
            self.compute_offline(changes, expected=prepared[0])
        self.assertEqual(caught.exception.reason, "stale")
        self.assertEqual(len(self.engine.calls), 1)

    def test_compute_offline_refuses_running_unlocked_and_replaced_resources(self):
        changes = {"cpu": 5000}
        self.setup_compute()
        with self.assertRaises(compute.LimitError) as caught:
            self.compute_offline(changes)
        self.assertEqual(caught.exception.reason, "stale")
        self.setup_compute(stopped=True)
        with self.assertRaises(compute.LimitError) as caught:
            compute.offline(self.box, self.path, self.data, changes)
        self.assertEqual(caught.exception.reason, "busy")

        def replace_home(_):
            self.home.rename(self.home.with_name("old-home"))
            self.home.mkdir()

        with self.assertRaises(compute.LimitError) as caught:
            self.compute_offline(changes, prepare=replace_home)
        self.assertEqual(caught.exception.reason, "stale")
        self.assertEqual(self.engine.calls, [])

    def test_compute_offline_unverified_readback_is_not_replayed(self):
        self.setup_compute(stopped=True)
        update = self.engine.update

        def partial_update(ident, flags):
            update(ident, flags)
            self.engine.container["HostConfig"]["MemorySwap"] -= GIB

        with patch.object(self.engine, "update", side_effect=partial_update):
            with self.assertRaises(compute.LimitError) as caught:
                self.compute_offline({"memory": 4 * GIB})
        self.assertEqual(caught.exception.reason, "unverified")
        self.assertEqual(
            self.engine.calls,
            [(CONTAINER, (f"--memory={4 * GIB}", f"--memory-swap={12 * GIB}"))],
        )
        self.assertEqual(self.path.read_bytes(), self.saved)

    def test_compute_offline_retry_verifies_complete_post_state_without_redispatch(
        self,
    ):
        self.setup_compute(stopped=True)
        changes = {"cpu": 5000}
        prepare = Mock()
        with patch.object(
            self.engine, "update", side_effect=OSError("lost dispatch")
        ) as update:
            with self.assertRaises(compute.LimitError) as caught:
                self.compute_offline(changes, prepare=prepare)
            self.assertEqual(caught.exception.reason, "unverified")
            update.assert_called_once()
        witness = prepare.call_args.args[0]
        replay = Mock()
        host = self.engine.container["HostConfig"]
        for scenario in (
            "not-applied",
            "companion-changed",
            "unrelated-resource-changed",
        ):
            with self.subTest(scenario=scenario):
                if scenario == "companion-changed":
                    host.update(CpuQuota=500_000, Memory=10 * GIB)
                if scenario == "unrelated-resource-changed":
                    host["Memory"] = 8 * GIB
                    self.engine.other_resources["cpu"] = {"shares": 1024}
                with self.assertRaises(compute.LimitError) as caught:
                    self.compute_offline(changes, expected=witness, prepare=replay)
                self.assertEqual(caught.exception.reason, "unverified")
        self.engine.other_resources.clear()
        self.assertEqual(
            self.compute_offline(changes, expected=witness, prepare=replay), changes
        )
        replay.assert_not_called()
        self.assertEqual(self.engine.calls, [])
        self.assertEqual(self.path.read_bytes(), self.saved)

    def test_compute_offline_sub_hundredth_core_and_no_op_preflight(self):
        self.setup_compute(stopped=True)
        prepare = Mock()
        self.assertEqual(
            self.compute_offline({"cpu": 4000}, prepare=prepare), {"cpu": 4000}
        )
        prepare.assert_not_called()
        self.assertEqual(self.compute_offline({"cpu": 1}), {"cpu": 1})
        self.assertEqual(
            self.engine.calls,
            [(CONTAINER, ("--cpu-period=1000000", "--cpu-quota=1000"))],
        )

    def test_compute_refuses_storage_and_unrepresentable_bytes_before_open(self):
        with patch.object(live, "_engine") as engine:
            for changes in ({"disk": 1}, {"tasks": True}, {"swap": 1}):
                with self.subTest(changes=changes):
                    with self.assertRaises(compute.LimitError):
                        self.compute_live(changes)
            with self.assertRaises(compute.LimitError):
                compute.offline(self.box, self.path, self.data, {"memory": GIB + 1})
            engine.assert_not_called()

    def test_stopped_generate_spec_uses_bounded_detached_local_transport(self):
        self.setup_compute(stopped=True)
        args = ("generate", "spec", "--compact", "--name=false", "--", CONTAINER)
        limit = 1024 * 1024
        raw = self.engine._run(args, limit)
        binary = Mock()
        environment = {"PATH": "/bin"}
        engine = live._Engine(binary, environment, 42)
        record = live._workspace_record(self.box, WORKSPACE)
        with patch.object(
            live.workspace_podman, "_capture_pinned", return_value=(0, raw)
        ) as capture:
            host, resources = compute._persisted_resources(
                engine, record, CONTAINER, self.engine.container["HostConfig"]
            )
        self.assertEqual(host["CpuQuota"], 400_000)
        self.assertEqual(resources["cpu"]["quota"], 400_000)
        self.assertNotIn("PRIVATE_GENERATED_SPEC", repr((host, resources)))
        capture.assert_called_once_with(
            binary,
            ("--remote=false", *args),
            environment,
            42,
            limit,
            detach_terminal=True,
        )

    def test_compute_offline_plans_and_verifies_using_saved_spec_not_cached_inspect(
        self,
    ):
        self.setup_compute(stopped=True)
        bundle = (
            Path(self.engine.scope()[0]) / "overlay-containers" / CONTAINER / "userdata"
        )
        bundle.mkdir(parents=True)
        generated = bundle / "config.json"
        generated.write_text('{"cached":true}')
        self.engine.container.update(
            StaticDir=str(bundle), OCIConfigPath=str(generated)
        )
        stale = copy.deepcopy(self.engine.container["HostConfig"])
        self.engine.persisted = {**stale, "CpuQuota": 500_000, "Memory": 12 * GIB}
        self.engine.other_resources = {
            "cpu": {"shares": 1024},
            "memory": {"reservation": GIB},
            "unified": {"memory.low": "4096"},
        }
        other_resources = copy.deepcopy(self.engine.other_resources)
        prepare = Mock()
        changes = {"cpu": 4000, "memory": 6 * GIB, "tasks": 4096}
        self.assertEqual(self.compute_offline(changes, prepare=prepare), changes)
        (witness,) = prepare.call_args.args
        self.assertEqual(set(witness), {"container", "binding", "post"})
        self.assertEqual(self.compute_offline(changes, expected=witness), changes)
        self.assertEqual(
            self.engine.calls,
            [
                (
                    CONTAINER,
                    (
                        "--pids-limit=4096",
                        CPU_PERIOD,
                        "--cpu-quota=400000",
                        f"--memory={6 * GIB}",
                        f"--memory-swap={10 * GIB}",
                    ),
                )
            ],
        )
        self.assertEqual(self.engine.container["HostConfig"], stale)
        self.assertEqual(self.engine.other_resources, other_resources)
        self.assertEqual(generated.read_text(), '{"cached":true}')

    def test_compute_offline_detects_unrelated_persisted_resource_change(self):
        self.setup_compute(stopped=True)
        self.engine.other_resources["cpu"] = {"shares": 1024}
        update = self.engine.update

        def mutate_unrelated_resource(ident, flags):
            update(ident, flags)
            self.engine.other_resources["cpu"]["shares"] = 2048

        with patch.object(self.engine, "update", side_effect=mutate_unrelated_resource):
            with self.assertRaises(compute.LimitError) as caught:
                self.compute_offline({"tasks": 4096})
        self.assertEqual(caught.exception.reason, "unverified")
        self.assertEqual(self.engine.calls, [(CONTAINER, ("--pids-limit=4096",))])

    def test_compute_offline_requires_comparable_generated_spec_before_prepare(self):
        self.setup_compute(stopped=True)
        args = ("generate", "spec", "--compact", "--name=false", "--", CONTAINER)
        expected_spec = json.loads(self.engine._run(args, 1024 * 1024))
        cases = (
            b"PRIVATE_GENERATED_SPEC",
            b"{}",
            {**expected_spec, "name": "another-container"},
            {**expected_spec, "labels": {LABEL: "d" * 32}},
            {**expected_spec, "resource_limits": None},
            {**expected_spec, "resource_limits": {"cpu": {"quota": "400000"}}},
            {**expected_spec, "resource_limits": {"unified": {"cpu.max": "max"}}},
            {**expected_spec, "unified": {"memory.max": "4096"}},
            OSError("PRIVATE_GENERATED_SPEC"),
        )
        prepare = Mock()
        for value in cases:
            with self.subTest(case=type(value).__name__):
                reply = (
                    value if not isinstance(value, dict) else json.dumps(value).encode()
                )
                with patch.object(self.engine, "_run", side_effect=[reply]):
                    with self.assertRaises(compute.LimitError) as caught:
                        self.compute_offline({"cpu": 4000}, prepare=prepare)
                self.assertEqual(caught.exception.reason, "podman-limits")
                self.assertNotIn("PRIVATE_GENERATED_SPEC", str(caught.exception))
        prepare.assert_not_called()
        self.assertEqual(self.engine.calls, [])

    def test_compute_offline_rechecks_stopped_generation_across_generated_spec_query(
        self,
    ):
        self.setup_compute(stopped=True)
        run = self.engine._run

        def restart_while_reading(*args):
            self.engine.container["State"]["FinishedAt"] = "2026-01-05T00:00:00Z"
            return run(*args)

        prepare = Mock()
        with patch.object(self.engine, "_run", side_effect=restart_while_reading):
            with self.assertRaises(compute.LimitError) as caught:
                self.compute_offline({"cpu": 4000}, prepare=prepare)
        self.assertEqual(caught.exception.reason, "stale")
        prepare.assert_not_called()
        self.assertEqual(self.engine.calls, [])

from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from oc_box import resource_sampler as sampler
from oc_box import tui_limit_apply


_CONTAINER = "a0" * 32
_STARTED = "2026-04-04T12:15:21.123456789Z"
_PID = 21425
_MEMORY_UNIT = 1024**2


class ResourceSamplerTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        enter = stack.enter_context
        preferred = Path("/tmp/opencode")
        self.root = Path(
            enter(
                tempfile.TemporaryDirectory(
                    dir=preferred if preferred.is_dir() else None
                )
            )
        )
        self.proc = self.root / "proc"
        self.process = self.proc / str(_PID)
        self.observer = self.proc / str(os.getpid())
        self.cgroup = self.root / "cgroup"
        self.parent = self.cgroup / "user.slice"
        self.leaf = self.parent / f"libpod-{_CONTAINER}.scope"
        self.path = "/" + str(self.leaf.relative_to(self.cgroup))
        for directory in (
            self.process,
            self.observer,
            self.leaf,
            self.proc / "sys/kernel",
        ):
            directory.mkdir(parents=True, exist_ok=True)
        (self.proc / "self").symlink_to(self.observer.name)
        self.membership()
        self.process_start(7000)
        self.mountinfo()
        self.put(self.proc, "loadavg", "0.12 0.53 1.59 5/500 21425")
        self.put(self.proc, "sys/kernel/threads-max", "1024")
        self.put(self.proc, "sys/kernel/pid_max", "8192")
        self.meminfo()
        self.put(self.cgroup, "cpuset.cpus.effective", "0-3")
        self.put(self.leaf, "cpu.max", "100000 100000")
        self.put(self.parent, "cpu.max", "200000 100000")
        self.cpu()
        for directory, values in (
            (self.leaf, (75, 100, 80, 100, 0, 0)),
            (self.parent, (170, 240, 400, 512, 16, 512)),
        ):
            for name, value in zip(
                (
                    "pids.current",
                    "pids.max",
                    "memory.current",
                    "memory.max",
                    "memory.swap.current",
                    "memory.swap.max",
                ),
                values,
            ):
                self.put(
                    directory,
                    name,
                    str(value * _MEMORY_UNIT if name.startswith("memory") else value),
                )
        self.put(self.leaf, "pids.events.local", "max 8")
        self.put(self.leaf, "pids.peak", "91")
        self.put(self.leaf, "memory.events.local", "high 7\nmax 20\noom 3")
        self.put(self.leaf, "memory.peak", str(83 * _MEMORY_UNIT))
        self.put(self.leaf, "memory.swap.events", "high 0\nmax 0\nfail 0")

        # Substitute only kernel provenance around this synthetic proc/cgroup
        # tree. Descriptor-relative traversal, file parsing and rechecks run.
        root_fd = os.open(self.root, os.O_PATH | os.O_DIRECTORY)
        stack.callback(os.close, root_fd)
        open_at = sampler.linux._openat2
        try:
            os.close(open_at(root_fd, b"proc", os.O_PATH | os.O_DIRECTORY))
        except sampler.linux.Refused:
            self.skipTest("openat2 is unavailable")

        def fake_open_at(parent, path, flags, *, cross=False):
            if cross:
                # Only the two trusted roots are redirected.
                fixture = {b"proc": b"proc", b"sys/fs/cgroup": b"cgroup"}[path]
                return open_at(root_fd, fixture, flags)
            return open_at(parent, path, flags)

        def mount_id(_observer, directory):
            return 25 if os.fstat(directory).st_ino == self.proc.stat().st_ino else 33

        enter(patch.object(sampler.linux, "_openat2", side_effect=fake_open_at))
        enter(patch.object(sampler.linux, "_procfs", return_value=True))
        self.mount_id = enter(
            patch.object(sampler.linux, "_mount_id", side_effect=mount_id)
        )
        self.clock = 10_000_000_000
        enter(
            patch.object(sampler.time, "monotonic_ns", side_effect=lambda: self.clock)
        )
        enter(patch.object(sampler.time, "time", return_value=777.5))
        enter(patch.object(sampler.os, "sysconf", return_value=100))

    def put(self, directory, name, text):
        (directory / name).write_bytes((text + "\n").encode())

    def membership(self, path=None):
        self.put(self.process, "cgroup", f"0::{self.path if path is None else path}")

    def delegated_subgroup(self):
        child = self.leaf / "container"
        child.mkdir()
        self.put(self.leaf, "cgroup.type", "domain")
        self.put(child, "cgroup.type", "domain")
        self.put(self.leaf, "cgroup.subtree_control", "")
        self.put(child, "cgroup.procs", str(_PID))
        self.membership(self.path + "/container")
        return child

    def process_start(self, ticks):
        self.put(
            self.process, "stat", f"{_PID} (fixture) name) S " + "0 " * 18 + str(ticks)
        )

    def mountinfo(self, *, fs="cgroup2", root="/", options="rw"):
        self.put(
            self.observer,
            "mountinfo",
            "25 10 0:25 / /proc rw - proc proc rw\n"
            f"33 11 0:33 {root} /sys/fs/cgroup rw - {fs} none {options}",
        )

    def meminfo(self, *, available=1024, swap_total=2048, swap_free=1024):
        self.put(
            self.proc,
            "meminfo",
            f"MemTotal: 4194304 kB\nMemAvailable: {available * 1024} kB\n"
            f"SwapTotal: {swap_total * 1024} kB\nSwapFree: {swap_free * 1024} kB",
        )

    def cpu(self, interval=0, *, throttling=True):
        periods = 30 + 10 * interval
        count = 8 + 5 * interval if throttling else 8 + 5 * (interval - 1)
        usec = count * 20000
        self.put(
            self.leaf,
            "cpu.stat",
            f"usage_usec {1000000 + 800000 * interval}\nnr_periods {periods}\n"
            f"nr_throttled {count}\nthrottled_usec {usec}",
        )
        self.put(self.parent, "cpu.stat", f"usage_usec {1900000 + 1400000 * interval}")
        idle = 800 + 250 * interval
        self.put(
            self.proc,
            "stat",
            f"cpu 1 4 9 {idle} 8 0 0 0 0 0\n"
            + "\n".join(f"cpu{n} 0 1 2 3 4 0 0 0 0 0" for n in range(4)),
        )
        if interval:
            self.clock += 1_000_000_000

    def sample(self, previous=None, **target):
        return sampler.sample(
            **{
                "container": _CONTAINER,
                "started_at": _STARTED,
                "pid": _PID,
                "cgroup_path": self.path,
                **target,
            },
            previous=previous,
        )

    def assert_unavailable(self, **target):
        with self.assertRaisesRegex(
            sampler.SampleUnavailable, r"^Live cgroup sample unavailable\.$"
        ):
            self.sample(**target)

    def test_gauges_report_local_limits_shared_headroom_and_no_first_cpu_rate(self):
        sample = self.sample()
        self.assertEqual((sample["version"], sample["observed_at"]), (1, 777.5))
        self.assertEqual(sample["status"], "warning")
        rows = sample["resources"]
        self.assertEqual(
            rows["tasks"],
            {
                "used": 75,
                "limit": 100,
                "limit_kind": "finite",
                "headroom": 25,
                "peak": 91,
                "denials": 8,
                "new_denials": None,
                "denial_scope": "local",
                "level": "warning",
                "increase_room": 35,
                "constrained": False,
            },
        )
        self.assertEqual(rows["memory"]["increase_room"], 56 * _MEMORY_UNIT)
        self.assertEqual(rows["memory"]["peak"], 83 * _MEMORY_UNIT)
        self.assertEqual(rows["swap"]["level"], "healthy")
        self.assertEqual(rows["swap"]["limit"], 0)
        self.assertEqual(rows["swap"]["increase_room"], 248 * _MEMORY_UNIT)
        self.assertIsNone(rows["cpu"]["used"])
        self.assertEqual(rows["cpu"]["limit"], 1000)
        self.assertIsNone(rows["cpu"]["increase_room"])
        self.assertFalse(rows["cpu"]["constrained"])
        wire = json.dumps(sample, allow_nan=False)
        self.assertNotIn(self.path, wire)
        self.assertNotIn("fixture", wire)
        self.assertEqual(json.loads(wire), sample)

    def test_ancestor_pressure_does_not_authorize_an_increase(self):
        self.put(self.parent, "pids.max", "170")
        row = self.sample()["resources"]["tasks"]
        self.assertEqual((row["headroom"], row["increase_room"]), (0, 0))
        self.assertEqual(row["level"], "critical")
        self.assertFalse(row["constrained"])
        self.put(self.leaf, "pids.current", "95")
        row = self.sample()["resources"]["tasks"]
        self.assertTrue(row["constrained"])
        self.assertEqual(row["increase_room"], 0)

    def test_critical_display_does_not_lower_automatic_increase_threshold(self):
        for used, constrained in ((90, False), (94, False), (95, True)):
            with self.subTest(used=used):
                self.put(self.leaf, "pids.current", str(used))
                row = self.sample()["resources"]["tasks"]
                self.assertEqual(row["level"], "critical")
                self.assertIs(row["constrained"], constrained)

    def test_delegated_subgroup_uses_podman_scope_limits_and_bounds_increase(self):
        self.put(self.leaf, "pids.current", "79")
        before = self.sample()
        child = self.delegated_subgroup()
        self.clock += 1_000_000_000
        moved = self.sample(before)
        self.assertEqual(moved["resources"], before["resources"])
        self.assertNotEqual(moved["state"]["identity"], before["state"]["identity"])
        self.put(self.leaf, "cgroup.subtree_control", "pids cpu")
        self.put(child, "pids.max", "100")
        self.put(child, "pids.current", "76")
        self.put(child, "pids.events.local", "max 2")
        self.put(self.leaf, "cpu.max", "126000 100000")
        self.put(child, "cpu.max", "125100 100000")
        self.put(child, "cpu.stat", "usage_usec 2000000")
        sample = self.sample()
        tasks = sample["resources"]["tasks"]
        self.assertEqual((tasks["used"], tasks["limit"]), (79, 100))
        self.assertEqual(
            (tasks["headroom"], tasks["level"], tasks["increase_room"]),
            (21, "warning", 35),
        )
        self.assertFalse(tasks["constrained"])
        self.assertEqual(sample["resources"]["cpu"]["limit"], 1251)

        @contextmanager
        def checked_member(path, uid, *, directory):
            self.assertEqual(path, "/sys/fs/cgroup" + self.path + "/container")
            self.assertTrue(directory)
            fd = os.open(child, os.O_PATH | os.O_DIRECTORY)
            try:
                yield fd, os.fstat(fd)
            finally:
                os.close(fd)

        with patch.object(tui_limit_apply.workspace_podman, "_path_fd", checked_member):
            live = tui_limit_apply._cgroup(_PID, self.path, _CONTAINER, tasks=True)
        identity = sample["state"]["identity"]
        self.assertEqual(
            live.identity, (_PID, identity[1], self.path, tuple(identity[2:]))
        )
        self.assertEqual(
            (live.scope_cpu, live.cpu, live.tasks),
            ((126000, 100000), (125100, 100000), 100),
        )
        self.assertTrue(live.permits_cpu(1251))
        self.assertFalse(live.permits_cpu(9))
        self.clock += 1_000_000_000
        self.put(child, "pids.events.local", "max 3")
        denied = self.sample(sample)["resources"]["tasks"]
        self.assertTrue(denied["constrained"])
        self.assertEqual(denied["new_denials"], 0)  # Only the subgroup counter moved.
        self.put(child, "pids.max", "80")
        tight = self.sample()["resources"]["tasks"]
        self.assertEqual(
            (tight["headroom"], tight["level"], tight["increase_room"]),
            (4, "critical", 0),
        )
        self.assertFalse(tight["constrained"])
        with patch.object(tui_limit_apply.workspace_podman, "_path_fd", checked_member):
            with self.assertRaises(tui_limit_apply.tui_limits.LimitError) as caught:
                tui_limit_apply._cgroup(_PID, self.path, _CONTAINER, tasks=True)
        self.assertEqual(caught.exception.reason, "subgroup-limit")

    def test_delegated_subgroup_refuses_lookalikes_symlinks_and_wrong_cgroup_type(self):
        child = self.delegated_subgroup()
        for suffix in ("-outside/container", "/other", "/container/deeper"):
            self.membership(self.path + suffix)
            self.assert_unavailable()
        self.assert_unavailable(cgroup_path=self.path + "/container/deeper")
        self.membership(self.path + "/container")
        self.put(child, "cgroup.procs", str(_PID + 1))
        self.assert_unavailable()
        self.put(child, "cgroup.procs", str(_PID))
        self.put(self.leaf, "cgroup.subtree_control", "pids")
        self.assert_unavailable()  # A delegated controller cannot disappear.
        self.put(self.leaf, "cgroup.subtree_control", "cpuset")
        self.assert_unavailable()  # No fallback to a wider CPU mask.
        self.put(self.leaf, "cgroup.subtree_control", "")
        self.put(child, "cgroup.type", "threaded")
        self.assert_unavailable()
        self.put(child, "cgroup.type", "domain")
        parked = child.with_name("parked")
        child.rename(parked)
        child.symlink_to(parked.name)
        self.assert_unavailable()

    def test_delegated_subgroup_replacement_invalidates_inflight_sample(self):
        child = self.delegated_subgroup()
        parked = child.with_name("parked")
        gauge = sampler._gauge

        def replace_on_read(*args, **kwargs):
            if not parked.exists():
                child.rename(parked)
                shutil.copytree(parked, child)
            return gauge(*args, **kwargs)

        with patch.object(sampler, "_gauge", side_effect=replace_on_read):
            self.assert_unavailable()

    def test_delegated_cpu_counts_throttling_at_the_node_that_enforces_it(self):
        child = self.delegated_subgroup()
        self.put(self.leaf, "cgroup.subtree_control", "cpu")
        self.put(child, "cpu.max", "100000 100000")
        previous = None
        for interval in range(3):
            self.cpu(interval)
            self.put(
                self.leaf,
                "cpu.stat",
                f"usage_usec {1000000 + 800000 * interval}\nnr_periods {30 + 10 * interval}"
                "\nnr_throttled 0\nthrottled_usec 0",
            )
            self.put(
                child,
                "cpu.stat",
                f"usage_usec {1000000 + 800000 * interval}\nnr_periods {30 + 10 * interval}"
                f"\nnr_throttled {5 * interval}\nthrottled_usec {100000 * interval}",
            )
            previous = self.sample(previous)
            row = previous["resources"]["cpu"]
            self.assertEqual(row["throttle_intervals"], interval)
            self.assertEqual(row["constrained"], interval == 2)
        self.assertEqual(row["increase_room"], 300)
        self.assertEqual(row["new_denials"], 0)  # No scope-local denial was added.

    def test_rounded_cpu_matches_each_cap_to_its_own_usage(self):
        child = self.delegated_subgroup()
        self.put(self.leaf, "cgroup.subtree_control", "cpu")
        self.put(self.leaf, "cpu.max", "126000 100000")
        self.put(child, "cpu.max", "125100 100000")
        self.put(child, "cpu.stat", "usage_usec 900000")
        first = self.sample()
        self.cpu(1)
        self.put(self.leaf, "cpu.stat", "usage_usec 2255000")
        self.put(child, "cpu.stat", "usage_usec 2135000")
        row = self.sample(first)["resources"]["cpu"]
        self.assertEqual((row["used"], row["limit"], row["headroom"]), (1255, 1251, 5))

    def test_unlimited_and_missing_stay_distinct_and_bounds_are_conservative(self):
        self.put(self.leaf, "pids.max", "max")
        self.put(self.parent, "pids.max", "max")
        self.put(self.leaf, "pids.current", "82000")
        self.put(self.parent, "memory.current", "1" * 5000)
        self.put(self.leaf, "memory.swap.current", "-1")
        self.put(self.leaf, "memory.swap.events", "fail 5")
        rows = self.sample()["resources"]
        self.assertEqual(rows["tasks"]["level"], "healthy")
        self.assertEqual(rows["tasks"]["limit_kind"], "unlimited")
        self.assertIsNone(rows["tasks"]["headroom"])
        self.assertIsNone(rows["memory"]["headroom"])
        self.assertIsNone(rows["memory"]["increase_room"])
        self.assertEqual(rows["swap"]["level"], "unavailable")
        self.assertIsNone(rows["swap"]["used"])
        self.assertIsNone(rows["swap"]["denials"])
        self.assertIsNone(rows["swap"]["increase_room"])

    def test_only_recent_local_max_denials_constrain_a_leaf(self):
        self.put(self.leaf, "pids.events", "max 100")
        (self.leaf / "pids.events.local").unlink()
        start = self.sample()
        self.clock += 1_000_000_000
        self.put(self.leaf, "pids.events", "max 105")
        self.put(self.leaf, "memory.events.local", "high 7\nmax 21\noom 3")
        self.put(self.leaf, "memory.swap.events", "high 0\nmax 1\nfail 2")
        self.meminfo(swap_total=0, swap_free=0)
        rows = self.sample(start)["resources"]
        self.assertEqual(rows["tasks"]["new_denials"], 5)
        self.assertEqual(rows["tasks"]["level"], "warning")
        self.assertFalse(rows["tasks"]["constrained"])
        self.assertEqual(rows["memory"]["new_denials"], 1)
        self.assertTrue(rows["memory"]["constrained"])
        self.assertEqual(rows["swap"]["new_denials"], 1)
        self.assertEqual(rows["swap"]["level"], "warning")
        self.assertFalse(rows["swap"]["constrained"])
        self.assertEqual(rows["swap"]["increase_room"], 0)

    def test_pids_localevents_does_not_attribute_fork_failures_to_the_leaf_cap(self):
        self.mountinfo(options="rw,pids_localevents")
        first = self.sample()
        self.clock += 1_000_000_000
        self.put(self.leaf, "pids.events.local", "max 9")
        row = self.sample(first)["resources"]["tasks"]
        self.assertEqual(row["new_denials"], 1)
        self.assertEqual(row["level"], "warning")
        self.assertFalse(row["constrained"])

    def test_positive_swap_near_its_live_cap_has_known_room(self):
        self.put(self.leaf, "memory.swap.max", str(64 * _MEMORY_UNIT))
        self.put(self.leaf, "memory.swap.current", str(63 * _MEMORY_UNIT))
        self.put(self.parent, "memory.swap.current", str(80 * _MEMORY_UNIT))
        row = self.sample()["resources"]["swap"]
        self.assertEqual(row["headroom"], _MEMORY_UNIT)
        self.assertEqual(row["increase_room"], 216 * _MEMORY_UNIT)
        self.assertTrue(row["constrained"])

    def test_cpu_uses_two_qualifying_intervals_and_live_ancestor_budget(self):
        first = self.sample()
        self.cpu(1)
        second = self.sample(first)
        row = second["resources"]["cpu"]
        self.assertEqual(row["used"], 800)
        self.assertEqual(row["headroom"], 200)
        self.assertEqual(row["increase_room"], 300)
        self.assertEqual(row["throttle_intervals"], 1)
        self.assertEqual(row["new_denials"], 5)
        self.assertFalse(row["constrained"])
        self.cpu(2)
        third = self.sample(second)
        self.assertTrue(third["resources"]["cpu"]["constrained"])
        self.assertEqual(third["status"], "critical")
        self.cpu(3, throttling=False)
        row = self.sample(third)["resources"]["cpu"]
        self.assertFalse(row["constrained"])
        self.assertEqual(row["throttle_intervals"], 0)

    def test_cpu_throttle_history_resets_with_quota_or_process_generation(self):
        first = self.sample()
        self.cpu(1)
        second = self.sample(first)
        self.cpu(2)
        self.put(self.leaf, "cpu.max", "110000 100000")
        third = self.sample(second)
        self.assertEqual(third["resources"]["cpu"]["throttle_intervals"], 0)
        self.assertFalse(third["resources"]["cpu"]["constrained"])
        self.cpu(3)
        self.process_start(8000)
        row = self.sample(third)["resources"]["cpu"]
        self.assertIsNone(row["used"])
        self.assertIsNone(row["new_denials"])
        self.assertFalse(row["constrained"])

    def test_cpu_host_idle_outside_leaf_cpuset_is_not_budget(self):
        first = self.sample()
        self.cpu(1)
        self.put(self.leaf, "cpuset.cpus.effective", "2-3")
        self.put(self.parent, "cpu.max", "400000 100000")
        self.assertEqual(self.sample(first)["resources"]["cpu"]["increase_room"], 250)
        self.put(self.leaf, "cpuset.cpus.effective", "3,3")
        self.assertIsNone(self.sample(first)["resources"]["cpu"]["increase_room"])

    def test_cpu_drops_a_stale_interval_or_a_reset_counter(self):
        first = self.sample()
        self.cpu(1)
        second = self.sample(first)
        self.cpu(0)
        self.clock += 1_000_000_000
        row = self.sample(second)["resources"]["cpu"]
        self.assertIsNone(row["used"])
        self.assertIsNone(row["new_denials"])
        self.assertEqual(row["throttle_intervals"], 0)
        self.cpu(2)
        self.clock += 60_000_000_000
        row = self.sample(second)["resources"]["cpu"]
        self.assertIsNone(row["used"])
        self.assertIsNone(row["new_denials"])
        self.assertEqual(row["throttle_intervals"], 0)

    def test_host_spare_memory_and_tasks_bound_room_independently(self):
        self.meminfo(available=4)
        self.put(self.proc, "loadavg", "0.12 0.53 1.59 5/1020 21425")
        rows = self.sample()["resources"]
        self.assertEqual(rows["tasks"]["increase_room"], 2)
        self.assertEqual(rows["memory"]["increase_room"], 2 * _MEMORY_UNIT)

    def test_refuses_unbound_or_noncanonical_inspection(self):
        for target in (
            {"container": _CONTAINER[:16]},
            {"started_at": "private text"},
            {"pid": True},
            {"cgroup_path": self.path + "-alias"},
            {"cgroup_path": "/../" + self.path[1:]},
            {"cgroup_path": "/x/" * 24 + self.path[1:]},
        ):
            with self.subTest(target=target):
                self.assert_unavailable(**target)
        self.membership("/separate")
        self.assert_unavailable()

    def test_refuses_unverified_cgroup_root(self):
        self.mountinfo(fs="cgroup")
        self.assert_unavailable()
        self.mountinfo(root="/user.slice")
        self.assert_unavailable()
        self.mountinfo()
        self.put(self.cgroup, "cgroup.type", "domain")
        self.assert_unavailable()
        (self.cgroup / "cgroup.type").unlink()
        self.mount_id.side_effect = [25, 99]
        self.assert_unavailable()

    def test_refuses_directory_symlink_and_a_replaced_pin(self):
        parked = self.parent / "parked"
        self.leaf.rename(parked)
        self.leaf.symlink_to(parked.name)
        self.assert_unavailable()
        self.leaf.unlink()
        parked.rename(self.leaf)

        original_gauge = sampler._gauge

        def replace_on_read(*args, **kwargs):
            if not parked.exists():
                self.leaf.rename(parked)
                shutil.copytree(parked, self.leaf)
            return original_gauge(*args, **kwargs)

        with patch.object(sampler, "_gauge", side_effect=replace_on_read):
            self.assert_unavailable()

    def test_refuses_moved_live_pid_even_while_cgroup_pin_is_stable(self):
        original_gauge = sampler._gauge

        def move_on_read(*args, **kwargs):
            self.membership("/changed")
            return original_gauge(*args, **kwargs)

        with patch.object(sampler, "_gauge", side_effect=move_on_read):
            self.assert_unavailable()

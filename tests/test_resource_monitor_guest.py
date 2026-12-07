import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from oc_box import (
    installation,
    resource_monitor_guest as guest,
    resource_sampler,
    ui_state,
)


GENERATION = "a" * 32
CONTAINER = "b" * 64


def snapshot(now, *, action=True):
    value = {
        "version": 1,
        "container": CONTAINER,
        "started_at": "2026-12-02T09:10:11.123456789-03:00",
        "observed_at": now,
        "status": "critical",
        "resources": {
            "tasks": {
                **guest._resource(40, 100, peak=100, denials=2, event="critical"),
                "mode": "auto",
                "saved": 80,
            },
        },
    }
    if action:
        value["action"] = {"resource": "tasks", "outcome": "reserve"}
    return value


def frame(value):
    return json.dumps(value).encode() + b"\n"


class GuestResourceTests(unittest.TestCase):
    def test_host_and_guest_use_the_same_default_pressure_boundaries(self):
        for used, expected in (
            (74, "healthy"),
            (75, "warning"),
            (89, "warning"),
            (90, "critical"),
        ):
            with self.subTest(used=used):
                self.assertEqual(resource_sampler._level(used, 100), expected)
                self.assertEqual(guest._resource(used, 100)["level"], expected)

    def test_fragmented_host_frames_expire_and_do_not_leak_dashboard_fields(self):
        source = guest.HostFrames()
        first = frame(snapshot(100))
        source.feed(first[:31], 100)
        self.assertIsNone(source.latest)
        source.feed(first[31:], 101)
        self.assertEqual(source.latest["action"]["outcome"], "reserve")
        self.assertNotIn("saved", source.latest["resources"]["tasks"])
        self.assertNotIn("mode", source.latest["resources"]["tasks"])

        source.feed(frame({**snapshot(102), "container": "c" * 64}), 102)
        source.feed(frame({**snapshot(102), "started_at": "different"}), 102)
        source.feed(frame(snapshot(99)), 102)
        source.feed(frame(snapshot(105)), 102)
        source.feed(frame({**snapshot(102), "version": True}), 102)
        self.assertEqual(source.latest["observed_at"], 100)

        local = guest.CgroupSampler(None)
        live = guest._snapshot(local, source, 104, 0)
        self.assertEqual(live["status"], "critical")
        self.assertEqual(live["resources"]["tasks"]["denials"], 2)
        self.assertEqual(live["resources"]["cpu"]["level"], "unavailable")
        stale = guest._snapshot(local, source, 106, 0)
        self.assertEqual(stale["status"], "unavailable")
        self.assertNotIn("action", stale)
        self.assertEqual(stale["container"], CONTAINER)

    def test_bad_or_overlong_lines_do_not_poison_later_frames(self):
        feed = guest.HostFrames()
        feed.feed(b" " * guest.MAX_FRAME, 100)
        feed.feed(b"discard this remainder\n", 100)
        self.assertIsNone(feed.latest)
        bad = snapshot(100)
        bad["action"]["outcome"] = "arbitrary text"
        feed.feed(frame(bad), 100)
        self.assertIsNone(feed.latest)
        feed.feed(frame({**snapshot(100), "writer": guest._writer_identity()}), 100)
        self.assertIsNone(feed.latest)
        feed.feed(b"invalid \r suffix\n" + frame(snapshot(100)), 100)
        self.assertEqual(feed.latest["status"], "critical")

    def test_local_cgroup_pressure_delta_and_unavailable_metrics(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)

            def write(**values):
                for name, value in values.items():
                    (root / name.replace("_", ".")).write_text(value)

            write(
                pids_current="87\n",
                pids_max="100\n",
                pids_peak="93\n",
                pids_events="max 2\n",
                cpu_max="200000 100000\n",
                cpu_stat="usage_usec 5000000\nnr_throttled 2\n",
                memory_current="90\n",
                memory_max="max\n",
                memory_swap_current="0\n",
                memory_swap_max="0\n",
            )
            os.mkfifo(root / "memory.events")
            directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            self.addCleanup(os.close, directory)
            sampler = guest.CgroupSampler(directory)
            initial = sampler.sample(1_000_000_000)
            self.assertEqual(initial["tasks"], guest._resource(87, 100, 93, 2))
            self.assertIsNone(initial["cpu"]["used"])
            self.assertEqual(initial["cpu"]["limit"], 2000)
            self.assertEqual(initial["swap"]["level"], "healthy")
            self.assertEqual(initial["memory"]["level"], "unavailable")

            write(
                pids_current="15\n",
                pids_events="max 3\n",
                cpu_stat="usage_usec 8250000\nnr_throttled 3\n",
            )
            later = sampler.sample(3_000_000_000)
            self.assertEqual(later["tasks"]["level"], "critical")
            self.assertEqual(later["tasks"]["headroom"], 85)
            self.assertEqual(later["cpu"]["used"], 1625)
            self.assertEqual(later["cpu"]["headroom"], 375)
            self.assertEqual(later["cpu"]["level"], "warning")

    @unittest.skipUnless(Path("/dev/shm").is_dir(), "Linux shared memory required")
    def test_source_worker_cleans_exact_generation_on_eof_and_signal(self):
        source = Path(guest.__file__).read_text()
        for end in ("eof", "signal"):
            with (
                self.subTest(end=end),
                tempfile.TemporaryDirectory(
                    prefix="oc-box-pressure-test-", dir="/dev/shm"
                ) as temp,
            ):
                root = Path(temp)
                program = source.replace(
                    'DIRECTORY = "oc-box-pressure"', f"DIRECTORY = {root.name!r}", 1
                )
                worker = subprocess.Popen(
                    [sys.executable, "-I", "-S", "-B", "-c", program, GENERATION],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                with worker:
                    try:
                        worker.stdin.write(frame(snapshot(time.time())))
                        worker.stdin.flush()
                        deadline = time.monotonic() + 4
                        status = root / guest.STATUS
                        record = {}
                        while time.monotonic() < deadline:
                            self.assertIsNone(worker.poll())
                            try:
                                record = json.loads(status.read_bytes())
                            except FileNotFoundError:
                                pass
                            if "action" in record:
                                break
                            time.sleep(0.01)
                        self.assertEqual(record["generation"], GENERATION)
                        ticks = Path(f"/proc/{worker.pid}/stat").read_bytes()
                        self.assertEqual(
                            record["writer"],
                            {
                                "pid": worker.pid,
                                "start_ticks": int(
                                    ticks.rsplit(b") ", 1)[1].split()[19]
                                ),
                            },
                        )
                        self.assertEqual(
                            record["resources"]["tasks"]["level"], "critical"
                        )
                        self.assertEqual(record["action"]["outcome"], "reserve")
                        self.assertEqual(status.stat().st_mode & 0o777, 0o600)
                        if end == "signal":
                            worker.send_signal(signal.SIGTERM)
                        else:
                            worker.stdin.close()
                        self.assertEqual(worker.wait(timeout=1), 0)
                        self.assertFalse(status.exists())
                        self.assertEqual(list(root.iterdir()), [])
                        self.assertEqual(worker.stdout.read(), b"")
                        self.assertEqual(worker.stderr.read(), b"")
                    finally:
                        if worker.poll() is None:
                            worker.kill()
                            worker.wait(timeout=3)

    @unittest.skipUnless(Path("/dev/shm").is_dir(), "Linux shared memory required")
    def test_future_writer_recovers_a_complete_stage_after_sigkill(self):
        source = Path(guest.__file__).read_text()
        with tempfile.TemporaryDirectory(
            prefix="oc-box-pressure-test-", dir="/dev/shm"
        ) as temp:
            root = Path(temp)
            program = source.replace(
                'DIRECTORY = "oc-box-pressure"', f"DIRECTORY = {root.name!r}", 1
            ).replace(
                'if __name__ == "__main__":',
                "os.replace = lambda *args, **kwargs: os.kill(os.getpid(), signal.SIGKILL)\n"
                'if __name__ == "__main__":',
                1,
            )
            previous_staging = root / ".status-next"
            previous_staging.touch(mode=0o600)
            with subprocess.Popen(
                [sys.executable, "-I", "-S", "-B", "-c", program, GENERATION],
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ) as worker:
                try:
                    self.assertEqual(worker.wait(timeout=3), -signal.SIGKILL)
                finally:
                    if worker.poll() is None:
                        worker.kill()
                        worker.wait(timeout=3)
                stage = root / guest.STAGING
                abandoned = json.loads(stage.read_bytes())
                self.assertEqual(abandoned["generation"], GENERATION)
                self.assertEqual(abandoned["writer"]["pid"], worker.pid)

            next_generation = "c" * 32
            with patch.object(guest, "DIRECTORY", root.name):
                with guest.StatusStore.open(next_generation) as store:
                    self.assertFalse(stage.exists())
                    store.write(
                        guest._snapshot(
                            guest.CgroupSampler(None), guest.HostFrames(), 100, 0
                        )
                    )
                    record = json.loads((root / guest.STATUS).read_bytes())
                    self.assertEqual(record["generation"], next_generation)
                    self.assertEqual(record["writer"]["pid"], os.getpid())
                self.assertEqual(list(root.iterdir()), [previous_staging])

                stage.symlink_to(previous_staging)
                with (
                    self.assertRaises(OSError),
                    guest.StatusStore.open(next_generation),
                ):
                    self.fail("An unrelated staging entry was adopted.")
                self.assertTrue(stage.is_symlink())

    @unittest.skipUnless(Path("/dev/shm").is_dir(), "Linux shared memory required")
    def test_status_directory_and_cleanup_are_pinned_to_exact_inode(self):
        with tempfile.TemporaryDirectory(
            prefix="oc-box-pressure-test-", dir="/dev/shm"
        ) as temp:
            root = Path(temp)
            with patch.object(guest, "DIRECTORY", root.name):
                local = guest.CgroupSampler(None)
                record = guest._snapshot(local, guest.HostFrames(), 100, 0)
                with guest.StatusStore.open(GENERATION) as store:
                    store.write(record)
                    original = root / guest.STATUS
                    replacement = root / "replacement"
                    replacement.write_bytes(original.read_bytes())
                    replacement.chmod(0o600)
                    replacement.replace(original)
                self.assertTrue(original.exists())
                original.unlink()
                original.symlink_to("/dev/null")
                with guest.StatusStore.open(GENERATION) as store:
                    with self.assertRaises(OSError):
                        store.write(record)
                self.assertTrue(original.is_symlink())

    def test_generated_plugin_and_flat_install_inventory(self):
        package = Path(guest.__file__).parent
        assets = ui_state.package_sources(package)
        name = "resource_pressure_tui.js"
        self.assertEqual(assets[name], (package / name).read_bytes())
        self.assertNotIn("resource_monitor_guest.py", assets)
        for filename in (
            name,
            "resource_monitor_guest.py",
            "resource_monitor.py",
            "resource_observer.py",
            "resource_sampler.py",
            "resource_limit_apply.py",
        ):
            self.assertIn(filename, installation.RUNTIME_FILES)


if __name__ == "__main__":
    unittest.main()

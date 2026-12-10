"""Unit and cross-language tests for the right-sidebar History sync indicator."""

import contextlib
import fcntl
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from oc_box import (
    host_archive_service,
    installation,
    live_history_sync as lhs,
    oc_box as box,
    ui_state,
    workspace_control,
)
from tests.test_live_history_sync import _MockLoopbackServer

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKAGE_DIR = Path(ui_state.__file__).resolve().parent


class _RecordingWorkerProxy:
    """Thin proxy around a real LiveExportWorker that records published snapshots."""

    def __init__(self, inner, published):
        self._inner = inner
        self._published = published
        self._lock = threading.Lock()

    @property
    def _failed(self):
        return self._inner._failed

    def start(self):
        return self._inner.start()

    def _alive(self):
        return self._inner._alive()

    def sessions(self, **kwargs):
        return self._inner.sessions(**kwargs)

    def export(self, sid, **kwargs):
        return self._inner.export(sid, **kwargs)

    def activity(self, **kwargs):
        return self._inner.activity(**kwargs)

    def publish_status(self, snapshot, *, timeout=2.0):
        ok = self._inner.publish_status(snapshot, timeout=timeout)
        with self._lock:
            self._published.append((dict(snapshot), ok))
        return ok

    def close(self):
        return self._inner.close()


class HistorySyncSidebarTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "node required")
    def test_node_sidebar_status_suite(self):
        result = subprocess.run(
            ["node", "--test", "tests/opencode_history_sync_sidebar.test.mjs"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_ui_state_bundles_history_sync_resources_and_install_inventory(self):
        assets = ui_state.package_sources(PACKAGE_DIR)
        for name in ui_state.HISTORY_SYNC_RESOURCES:
            self.assertIn(name, assets)
            self.assertEqual(assets[name], (PACKAGE_DIR / name).read_bytes())
            self.assertIn(name, installation.RUNTIME_FILES)
            self.assertIn(name, installation.PROGRAM_FILES)

        # Missing one optional resource omits the pair atomically without breaking base UI state.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in (*ui_state.RESOURCES, ui_state.HISTORY_SYNC_RESOURCES[0]):
                (root / name).write_bytes((PACKAGE_DIR / name).read_bytes())
            partial = ui_state.package_sources(root)
            self.assertIn("ui_state_tui.js", partial)
            for name in ui_state.HISTORY_SYNC_RESOURCES:
                self.assertNotIn(name, partial)

        # ui_state_tui.js gates history_sync_tui.tsx behind container + sidebar env flag + slot capability.
        tui_entry = (PACKAGE_DIR / "ui_state_tui.js").read_text(encoding="utf-8")
        self.assertIn("OC_BOX_LIVE_HISTORY_SYNC_SIDEBAR", tui_entry)
        self.assertIn("history_sync_tui.tsx", tui_entry)
        self.assertIn("stopHistorySync?.()", tui_entry)

    def test_closed_status_schema_and_percent_rounding(self):
        self.assertEqual(lhs._compute_percent(0, 0), 100)
        self.assertEqual(lhs._compute_percent(0, 2), 0)
        self.assertEqual(lhs._compute_percent(1, 2), 50)
        self.assertEqual(lhs._compute_percent(999, 1000), 99)
        self.assertEqual(lhs._compute_percent(1000, 1000), 100)
        self.assertEqual(lhs._compute_percent(12, 10), 100)

        valid = {
            "version": 1,
            "state": "syncing",
            "reason": None,
            "synced": 1,
            "total": 2,
            "pending": 1,
            "busy": 0,
            "percent": 50,
            "updated_at": time.time(),
        }
        cleaned = lhs.validate_status_snapshot(valid)
        self.assertEqual(cleaned["state"], "syncing")

        invalid_cases = (
            {**valid, "version": 2},
            {**valid, "version": True},
            {**valid, "state": "running"},
            {**valid, "reason": "arbitrary"},
            {**valid, "synced": -1},
            {**valid, "total": 100000},
            {**valid, "pending": True},
            {**valid, "busy": 1.5},
            {**valid, "percent": -1},
            {**valid, "percent": 101},
            {**valid, "updated_at": float("nan")},
            {**valid, "updated_at": float("inf")},
            {**valid, "updated_at": 0},
            {**valid, "session_id": "ses_secret"},
            {k: v for k, v in valid.items() if k != "busy"},
        )
        for bad in invalid_cases:
            with self.subTest(bad=bad), self.assertRaises(lhs.LiveWorkerError) as ctx:
                lhs.validate_status_snapshot(bad)
            self.assertEqual(ctx.exception.category, "binding")

    def test_worker_writes_private_status_readable_by_node_and_cleans_up_on_exit(self):
        project_dir = "/tmp/synthetic-status-project"
        srv = _MockLoopbackServer(project_dir)
        self.addCleanup(srv.close)

        with tempfile.TemporaryDirectory(prefix="oc-box-sync-status-dev-") as tmp:
            dev = Path(tmp).resolve()
            shm = dev / "shm"
            shm.mkdir(mode=0o700)
            status_dir = shm / "oc-box-history-sync"
            status_file = status_dir / "status.json"

            worker = lhs.LiveExportWorker(
                srv.endpoint,
                project_dir,
                local=True,
                version="2.5.0",
                status_dir=str(status_dir),
            )
            worker.start()
            try:
                now = time.time()
                snap = {
                    "version": 1,
                    "state": "syncing",
                    "reason": None,
                    "synced": 11,
                    "total": 14,
                    "pending": 3,
                    "busy": 0,
                    "percent": 78,
                    "updated_at": now,
                }
                self.assertTrue(worker.publish_status(snap))
                self.assertTrue(status_file.is_file())
                self.assertEqual(stat.S_IMODE(status_dir.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE(status_file.stat().st_mode), 0o600)

                stored = json.loads(status_file.read_text(encoding="utf-8"))
                self.assertEqual(stored["writer"]["pid"], worker._child.pid)
                self.assertGreater(stored["writer"]["start_ticks"], 0)
                self.assertRegex(stored["generation"], r"^[0-9a-f]{32}$")
                self.assertEqual(stored["percent"], 78)
                self.assertNotIn("ses_", status_file.read_text(encoding="utf-8"))

                # End-to-end cross-language check: Node history_sync_status.mjs reads
                # the exact file written by the live Python worker!
                if shutil.which("node"):
                    probe = (
                        "import { formatSidebarStatus, readStatus } from "
                        + json.dumps((PACKAGE_DIR / "history_sync_status.mjs").as_uri())
                        + ";\n"
                        "const raw = readStatus(Date.now() / 1000, process.argv[1], process.argv[2]);\n"
                        "const view = formatSidebarStatus(raw);\n"
                        "console.log(JSON.stringify({ raw, view }));\n"
                    )
                    res = subprocess.run(
                        [
                            "node",
                            "--input-type=module",
                            "-e",
                            probe,
                            str(dev),
                            "oc-box-history-sync",
                        ],
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    self.assertEqual(res.returncode, 0, res.stderr)
                    parsed = json.loads(res.stdout)
                    self.assertEqual(parsed["raw"]["state"], "syncing")
                    self.assertEqual(parsed["raw"]["writer"]["pid"], worker._child.pid)
                    self.assertEqual(
                        parsed["view"],
                        {
                            "icon": "◐",
                            "label": "Syncing",
                            "detail": "78% (11/14)",
                            "tone": "info",
                            "percent": 78,
                        },
                    )

                # Symlink at status.json must be refused quietly without breaking sync.
                status_file.unlink()
                status_file.symlink_to("/dev/null")
                self.assertFalse(worker.publish_status(snap))
                self.assertTrue(status_file.is_symlink())
                # Worker is STILL healthy and serves normal requests!
                self.assertEqual(worker.activity()["active"], {"data": {}})

                # Restore clean status file so we verify normal unlink on worker exit.
                status_file.unlink()
                self.assertTrue(worker.publish_status(snap))
                self.assertTrue(status_file.is_file())
            finally:
                worker.close()

            # Worker exit cleans up its exact published status.json!
            self.assertFalse(status_file.exists())

        # Local worker without status_dir does not touch /dev/shm and returns False.
        with lhs.LiveExportWorker(
            srv.endpoint, project_dir, local=True, version="2.5.0"
        ) as disabled_worker:
            self.assertFalse(
                disabled_worker.publish_status(
                    {
                        "version": 1,
                        "state": "synced",
                        "reason": None,
                        "synced": 0,
                        "total": 0,
                        "pending": 0,
                        "busy": 0,
                        "percent": 100,
                        "updated_at": time.time(),
                    }
                )
            )

    @unittest.skipUnless(Path("/dev/shm").is_dir(), "Linux /dev/shm required")
    def test_worker_writes_on_real_dev_shm_tmpfs_and_node_verifies_tmpfs_magic(self):
        project_dir = "/tmp/synthetic-shm-project"
        srv = _MockLoopbackServer(project_dir)
        self.addCleanup(srv.close)

        with tempfile.TemporaryDirectory(
            prefix="oc-box-history-sync-py-", dir="/dev/shm"
        ) as tmp:
            status_dir = Path(tmp)
            os.chmod(status_dir, 0o700)
            status_file = status_dir / "status.json"
            with lhs.LiveExportWorker(
                srv.endpoint,
                project_dir,
                local=True,
                version="2.5.0",
                status_dir=str(status_dir),
            ) as worker:
                ok = worker.publish_status(
                    {
                        "version": 1,
                        "state": "synced",
                        "reason": None,
                        "synced": 3,
                        "total": 3,
                        "pending": 0,
                        "busy": 0,
                        "percent": 100,
                        "updated_at": time.time(),
                    }
                )
                self.assertTrue(ok)
                self.assertTrue(status_file.is_file())
                if shutil.which("node"):
                    probe = (
                        "import { readStatus } from "
                        + json.dumps((PACKAGE_DIR / "history_sync_status.mjs").as_uri())
                        + ";\n"
                        "const raw = readStatus(Date.now() / 1000, '/dev', process.argv[1]);\n"
                        "console.log(JSON.stringify(raw ?? null));\n"
                    )
                    res = subprocess.run(
                        ["node", "--input-type=module", "-e", probe, status_dir.name],
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    self.assertEqual(res.returncode, 0, res.stderr)
                    parsed = json.loads(res.stdout)
                    self.assertIsNotNone(parsed)
                    self.assertEqual(parsed["state"], "synced")
                    self.assertEqual(parsed["percent"], 100)
            self.assertFalse(status_file.exists())


class LiveBackgroundSyncStatusTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(
            self.stack.enter_context(tempfile.TemporaryDirectory())
        ).resolve()
        self.state_root = self.root / "state-root"
        self.ws_id = "d" * 32
        self.ws_dir = self.state_root / "workspaces" / self.ws_id
        self.ws_dir.mkdir(parents=True, mode=0o700)
        (self.ws_dir / "controller").mkdir(mode=0o700)
        (self.ws_dir / "history").mkdir(mode=0o700)
        self.ws_path = self.ws_dir / "workspace.json"
        self.project_dir = self.root / "project"
        self.project_dir.mkdir(mode=0o700)
        self.data = {
            "id": self.ws_id,
            "project": str(self.project_dir),
            "opencode_version": "2.5.0",
        }
        self.ws_path.write_text(json.dumps(self.data), encoding="utf-8")
        self.xdg_state = self.root / "xdg-state"
        self.xdg_state.mkdir(mode=0o700)
        self.host_env = {
            "HOME": str(self.root / "home"),
            "XDG_STATE_HOME": str(self.xdg_state),
            "XDG_DATA_HOME": str(self.root / "xdg-data"),
            "PATH": "/usr/bin:/bin",
            "LANG": "C.UTF-8",
        }
        for key in ("HOME", "XDG_DATA_HOME"):
            Path(self.host_env[key]).mkdir(mode=0o700)
        self.stack.enter_context(
            patch.dict(os.environ, {"XDG_STATE_HOME": str(self.xdg_state)})
        )
        self.dev_dir = self.root / "dev"
        (self.dev_dir / "shm").mkdir(parents=True, mode=0o700)
        self.status_dir = self.dev_dir / "shm" / "oc-box-history-sync"
        self.srv = _MockLoopbackServer(str(self.project_dir))
        self.addCleanup(self.srv.close)
        self.stop_token = workspace_control.capture(self.ws_path)
        self.published = []

    def _fake_archive_direct(
        self,
        executable,
        env,
        cwd,
        archive_id,
        payload_bytes,
        *,
        replace=False,
        expected_version=None,
        gate=contextlib.nullcontext,
        deadline=None,
    ):
        with gate():
            parsed = json.loads(payload_bytes.decode("utf-8"))
            info = json.loads(json.dumps(parsed["info"]))
            info["location"] = {"directory": str(cwd)}
            return {"info": info, "messages": parsed["messages"]}

    def _make_sync(self, **kwargs):
        def factory(abort_event):
            inner = lhs.LiveExportWorker(
                self.srv.endpoint,
                str(self.project_dir),
                local=True,
                worker_timeout=None,
                abort_event=abort_event,
                version="2.5.0",
                status_dir=str(self.status_dir),
            )
            return _RecordingWorkerProxy(inner, self.published)

        defaults = dict(
            stop_token=self.stop_token,
            poll_interval=0.03,
            cooldown_polls=1,
            max_sessions_per_cycle=2,
            executable="/usr/bin/true",
            host_env=self.host_env,
            state_root=self.state_root,
            worker_factory=factory,
        )
        defaults.update(kwargs)
        return lhs.LiveBackgroundSync(
            box, self.ws_path, self.data, self.srv.endpoint, **defaults
        )

    def _wait_for(self, predicate, timeout=4.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return True
            time.sleep(0.02)
        return False

    def test_progress_starting_syncing_50_to_synced_100_and_zero_stdio(self):
        self.srv.add_session("ses_alpha", title="Alpha", updated=200)
        self.srv.add_session("ses_beta", title="Beta", updated=100)

        out_buf, err_buf = io.StringIO(), io.StringIO()
        with (
            patch.object(
                host_archive_service,
                "archive_session_direct",
                side_effect=self._fake_archive_direct,
            ),
            contextlib.redirect_stdout(out_buf),
            contextlib.redirect_stderr(err_buf),
        ):
            sync = self._make_sync(cooldown_polls=1, max_sessions_per_cycle=2)
            sync.start()
            self.assertTrue(
                self._wait_for(
                    lambda: (sync.last_status() or {}).get("state") == "synced"
                )
            )
            disk_status = json.loads(
                (self.status_dir / "status.json").read_text(encoding="utf-8")
            )
            metrics = sync.stop(timeout=5.0)

        self.assertTrue(metrics["clean_stop"])
        self.assertEqual(out_buf.getvalue(), "")
        self.assertEqual(err_buf.getvalue(), "")
        self.assertEqual(disk_status["state"], "synced")
        self.assertEqual(disk_status["percent"], 100)
        self.assertEqual(disk_status["synced"], 2)
        self.assertEqual(disk_status["total"], 2)
        self.assertFalse((self.status_dir / "status.json").exists())

        snapshots = [snap for snap, ok in self.published if ok]
        self.assertGreaterEqual(len(snapshots), 4)
        self.assertEqual(snapshots[0]["state"], "starting")
        self.assertEqual(snapshots[0]["percent"], 0)

        # Must observe syncing at 0% (0/2), syncing at 50% (1/2), and synced at 100% (2/2).
        tuples = [
            (s["state"], s["synced"], s["total"], s["pending"], s["percent"])
            for s in snapshots
        ]
        self.assertIn(("syncing", 0, 2, 2, 0), tuples)
        self.assertIn(("syncing", 1, 2, 1, 50), tuples)
        self.assertIn(("synced", 2, 2, 0, 100), tuples)

    def test_paused_active_inference_and_busy_background_job_counts(self):
        self.srv.add_session("ses_done", title="Done", updated=100)
        self.srv.add_session("ses_job", title="BusyJob", updated=200)
        self.srv.jobs = [
            {
                "id": "job_bg",
                "sessionID": "ses_job",
                "kind": "subagent",
                "status": "running",
            }
        ]

        with patch.object(
            host_archive_service,
            "archive_session_direct",
            side_effect=self._fake_archive_direct,
        ):
            sync = self._make_sync(cooldown_polls=1)
            sync.start()
            self.assertTrue(
                self._wait_for(
                    lambda: (
                        (sync.last_status() or {}).get("state") == "paused"
                        and (sync.last_status() or {}).get("synced") == 1
                    )
                )
            )
            paused_job = sync.last_status()
            self.assertEqual(paused_job["reason"], "active")
            self.assertEqual(paused_job["synced"], 1)
            self.assertEqual(paused_job["total"], 2)
            self.assertEqual(paused_job["pending"], 0)
            self.assertEqual(paused_job["busy"], 1)
            self.assertEqual(paused_job["percent"], 50)

            # Now set foreground active on ses_done too -> BOTH sessions are busy (0 synced, 2 busy)!
            with self.srv.lock:
                self.srv.active = {"ses_done": {"type": "running"}}
            self.assertTrue(
                self._wait_for(
                    lambda: (
                        (sync.last_status() or {}).get("state") == "paused"
                        and (sync.last_status() or {}).get("busy") == 2
                    )
                )
            )
            paused_fg = sync.last_status()
            self.assertEqual(paused_fg["state"], "paused")
            self.assertEqual(paused_fg["reason"], "active")
            self.assertEqual(paused_fg["synced"], 0)
            self.assertEqual(paused_fg["total"], 2)
            self.assertEqual(paused_fg["pending"], 0)
            self.assertEqual(paused_fg["busy"], 2)
            self.assertEqual(paused_fg["percent"], 0)

            # Adding an unrelated idle session while ses_done is foreground-active and
            # ses_job has a background job STILL syncs the idle session!
            self.srv.add_session("ses_idle_sibling", title="IdleSibling", updated=150)
            self.assertTrue(
                self._wait_for(
                    lambda: (
                        (sync.last_status() or {}).get("state") == "paused"
                        and (sync.last_status() or {}).get("synced") == 1
                        and (sync.last_status() or {}).get("total") == 3
                    )
                )
            )
            paused_mixed = sync.last_status()
            self.assertEqual(paused_mixed["reason"], "active")
            self.assertEqual(paused_mixed["pending"], 0)
            self.assertEqual(paused_mixed["busy"], 2)
            self.assertEqual(paused_mixed["percent"], 33)

            # Clear both -> reaches synced 100% (3/3)!
            with self.srv.lock:
                self.srv.active = {}
                self.srv.jobs = []
            self.assertTrue(
                self._wait_for(
                    lambda: (sync.last_status() or {}).get("state") == "synced"
                )
            )
            final = sync.last_status()
            self.assertEqual(final["synced"], 3)
            self.assertEqual(final["total"], 3)
            self.assertEqual(final["percent"], 100)
            metrics = sync.stop(timeout=5.0)
        self.assertTrue(metrics["clean_stop"])

    def test_deferred_lock_busy_and_host_service_and_transient_error(self):
        self.srv.add_session("ses_defer", title="Defer", updated=100)
        lock_file = self.state_root / ".host-archive.lock"
        lock_file.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(lock_file, os.O_RDWR | os.O_CREAT, 0o600)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX)

        svc_dir = self.xdg_state / "opencode"
        svc_dir.mkdir(mode=0o700)
        svc_file = svc_dir / "service.json"
        svc_file.write_text('{"pid": 12345}\n', encoding="utf-8")

        fail_once = {"armed": True}

        def flaky_direct(*args, **kwargs):
            if fail_once["armed"]:
                fail_once["armed"] = False
                raise host_archive_service.DirectArchiveError("request")
            return self._fake_archive_direct(*args, **kwargs)

        with patch.object(
            host_archive_service, "archive_session_direct", side_effect=flaky_direct
        ):
            sync = self._make_sync(cooldown_polls=1, poll_interval=0.03)
            sync.start()

            # Stage 1: lock held -> deferred (lock-busy)
            self.assertTrue(
                self._wait_for(
                    lambda: (
                        (sync.last_status() or {}).get("state") == "deferred"
                        and (sync.last_status() or {}).get("reason") == "lock-busy"
                    )
                )
            )
            # Stage 2: release lock, service.json still present -> deferred (host-service)
            fcntl.flock(fd, fcntl.LOCK_UN)
            self.assertTrue(
                self._wait_for(
                    lambda: (
                        (sync.last_status() or {}).get("state") == "deferred"
                        and (sync.last_status() or {}).get("reason") == "host-service"
                    )
                )
            )
            # Stage 3: unlink service.json -> first write fails -> error, then next cycle -> synced!
            svc_file.unlink()
            self.assertTrue(
                self._wait_for(
                    lambda: (sync.last_status() or {}).get("state") == "synced"
                )
            )
            metrics = sync.stop(timeout=5.0)

        self.assertTrue(metrics["clean_stop"])
        states_reasons = [(s["state"], s["reason"]) for s, ok in self.published if ok]
        self.assertIn(("deferred", "lock-busy"), states_reasons)
        self.assertIn(("deferred", "host-service"), states_reasons)
        self.assertIn(("error", "error"), states_reasons)
        self.assertIn(("synced", None), states_reasons)

    def test_empty_workspace_publishes_synced_100(self):
        with patch.object(
            host_archive_service,
            "archive_session_direct",
            side_effect=self._fake_archive_direct,
        ):
            sync = self._make_sync(cooldown_polls=1)
            sync.start()
            self.assertTrue(
                self._wait_for(
                    lambda: (sync.last_status() or {}).get("state") == "synced"
                )
            )
            final = sync.last_status()
            self.assertEqual(final["total"], 0)
            self.assertEqual(final["synced"], 0)
            self.assertEqual(final["pending"], 0)
            self.assertEqual(final["busy"], 0)
            self.assertEqual(final["percent"], 100)
            metrics = sync.stop(timeout=5.0)
        self.assertTrue(metrics["clean_stop"])

    def test_publish_status_completes_before_last_status_updates(self):
        self.srv.add_session("ses_ordered", title="Ordered", updated=100)
        entered_synced = threading.Event()
        release_synced = threading.Event()

        class _GatedWorkerProxy(_RecordingWorkerProxy):
            def publish_status(self, snapshot, *, timeout=2.0):
                if snapshot["state"] == "synced":
                    entered_synced.set()
                    release_synced.wait(timeout=3.0)
                return super().publish_status(snapshot, timeout=timeout)

        def factory(abort_event):
            inner = lhs.LiveExportWorker(
                self.srv.endpoint,
                str(self.project_dir),
                local=True,
                worker_timeout=None,
                abort_event=abort_event,
                version="2.5.0",
                status_dir=str(self.status_dir),
            )
            return _GatedWorkerProxy(inner, self.published)

        with patch.object(
            host_archive_service,
            "archive_session_direct",
            side_effect=self._fake_archive_direct,
        ):
            sync = self._make_sync(
                cooldown_polls=1, poll_interval=0.03, worker_factory=factory
            )
            sync.start()
            try:
                self.assertTrue(entered_synced.wait(timeout=4.0))
                # While publisher("synced") is in flight, last_status() MUST NOT yet report "synced"!
                mid = sync.last_status()
                self.assertIsNotNone(mid)
                self.assertNotEqual(mid["state"], "synced")
                release_synced.set()
                self.assertTrue(
                    self._wait_for(
                        lambda: (sync.last_status() or {}).get("state") == "synced"
                    )
                )
                # Once last_status() reports "synced", publisher has ALREADY persisted & recorded it!
                self.assertIn(
                    ("synced", None),
                    [(s["state"], s["reason"]) for s, ok in self.published if ok],
                )
                disk = json.loads(
                    (self.status_dir / "status.json").read_text(encoding="utf-8")
                )
                self.assertEqual(disk["state"], "synced")
            finally:
                release_synced.set()
                metrics = sync.stop(timeout=5.0)
        self.assertTrue(metrics["clean_stop"])


if __name__ == "__main__":
    unittest.main()

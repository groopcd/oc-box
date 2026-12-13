"""Integration checks for deterministic config sync, phase metrics, and fast-path wiring."""

import contextlib
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

from oc_box import (
    activity_log,
    host_archive_service,
    lifecycle_output,
    live_history_sync as lhs,
    oc_box as box,
    sync_config,
    workspace_service,
)


class FutureOpencodePerfIntegrationTests(unittest.TestCase):
    def test_config_archive_is_deterministic_and_hits_sync_config_fast_skip(self):
        with tempfile.TemporaryDirectory(prefix="oc-box-cfg-det-") as tmp:
            root = Path(tmp)
            xdg = root / "xdg"
            host_oc = xdg / "opencode"
            host_oc.mkdir(parents=True, mode=0o700)
            (host_oc / "opencode.jsonc").write_text(
                '{"$schema":"https://opencode.ai/config.json"}\n'
            )
            (host_oc / "AGENTS.md").write_text("# Host notes\n")
            data = {
                "id": "a" * 32,
                "home": "/home/test",
                "project": "/work/proj",
                "opencode_version": "2.5.1",
            }
            with patch.dict(os.environ, {"XDG_CONFIG_HOME": str(xdg)}):
                first = box.config_archive(data)
                time.sleep(0.02)
                second = box.config_archive(data)
            self.assertEqual(first, second)
            self.assertEqual(
                hashlib.sha256(first).hexdigest(),
                hashlib.sha256(second).hexdigest(),
            )

            container_home = root / "container-home"
            container_home.mkdir(mode=0o700)
            sync_config.sync_config(container_home, first, runtime_version="2.5.1")
            cfg = container_home / ".config/opencode"
            stamp = cfg / sync_config.SYNC_STAMP_NAME
            self.assertTrue(stamp.is_file())
            ino_before = (cfg / "AGENTS.md").stat().st_ino
            mtime_before = (cfg / "AGENTS.md").stat().st_mtime_ns

            # Identical archive from a later config_archive() call hits fast-skip.
            sync_config.sync_config(container_home, second, runtime_version="2.5.1")
            self.assertEqual((cfg / "AGENTS.md").stat().st_ino, ino_before)
            self.assertEqual((cfg / "AGENTS.md").stat().st_mtime_ns, mtime_before)

    def test_select_quit_fastpath_hierarchy(self):
        data_v2 = {"id": "b" * 32, "opencode_version": "2.5.1"}
        data_v1 = {"id": "b" * 32, "opencode_version": "1.19.5"}
        live = {"workspace": "b" * 32, "url": "http://127.0.0.1:1", "password": "pw"}

        class FakeWorker:
            def db_session_hashes(self, timeout=60.0):
                return {"ok": True, "available": False, "reason": "unavailable"}

        worker = FakeWorker()
        t_quit = box._QUIT_EXPORT_CONNECTION.set(live)
        try:
            mode, use_d, use_db = box._select_quit_fastpath(
                data_v2,
                worker,
                live,
                force_full_all=False,
                audited=False,
                guarded_purge=None,
            )
            self.assertEqual((mode, use_d, use_db), ("db-hashes", True, True))

            mode2, use_d2, use_db2 = box._select_quit_fastpath(
                data_v2,
                worker,
                live,
                force_full_all=True,
                audited=False,
                guarded_purge=None,
            )
            self.assertEqual((mode2, use_d2, use_db2), ("export-digests", True, False))

            mode3, use_d3, use_db3 = box._select_quit_fastpath(
                data_v2,
                worker,
                live,
                force_full_all=False,
                audited=True,
                guarded_purge=None,
            )
            self.assertEqual((mode3, use_d3, use_db3), ("full", False, False))

            mode4, use_d4, use_db4 = box._select_quit_fastpath(
                data_v1,
                worker,
                live,
                force_full_all=False,
                audited=False,
                guarded_purge=None,
            )
            self.assertEqual((mode4, use_d4, use_db4), ("full", False, False))
        finally:
            box._QUIT_EXPORT_CONNECTION.reset(t_quit)

    def test_sync_sessions_records_valid_history_pass_phase_metrics(self):
        with tempfile.TemporaryDirectory(prefix="oc-box-phase-m-") as tmp:
            root = Path(tmp)
            ws_dir = root / "workspaces" / ("c" * 32)
            ws_dir.mkdir(parents=True, mode=0o700)
            ws_path = ws_dir / "workspace.json"
            data = {
                "id": "c" * 32,
                "project": str(root / "proj"),
                "opencode_version": "2.5.1",
            }
            ws_path.write_text(json.dumps(data))
            recorded = []

            def spy_record(event, **kwargs):
                recorded.append((event, kwargs))

            with (
                patch.object(box, "state_root", return_value=root),
                patch.object(box, "refresh_sessions", return_value={"sessions": []}),
                patch.object(lifecycle_output, "record", side_effect=spy_record),
            ):
                box.sync_sessions(ws_path, data, announce=False)

            passes = [kw for ev, kw in recorded if ev == "history.pass"]
            self.assertEqual(len(passes), 1)
            metrics = passes[0]["metrics"]
            for key in (
                "inventory_ms",
                "db_hash_ms",
                "archive_check_ms",
                "export_ms",
                "archive_ms",
                "destination_ms",
                "db_fastpath_hits",
            ):
                self.assertIn(key, metrics)
                self.assertIs(type(metrics[key]), int)
                self.assertGreaterEqual(metrics[key], 0)
            # Confirm activity_log accepts the exact emitted metrics dict!
            rec = activity_log.make_record(
                "history.pass",
                command="sync",
                workspace=data["id"],
                stage="standalone",
                outcome="success",
                metrics=metrics,
            )
            self.assertEqual(rec["metrics"]["inventory_ms"], metrics["inventory_ms"])

    def test_archive_host_session_direct_uses_archive_dict_without_payload_dumps(self):
        with tempfile.TemporaryDirectory(prefix="oc-box-direct-dict-") as tmp:
            root = Path(tmp)
            ws_dir = root / "workspaces" / ("d" * 32)
            (ws_dir / "controller").mkdir(parents=True, mode=0o700)
            ws_path = ws_dir / "workspace.json"
            target = ws_dir / "archive.json"
            aid = "ses_" + "d" * 12 + "_test"
            archived = {
                "info": {
                    "id": aid,
                    "title": "Direct Dict",
                    "location": {"directory": str(ws_dir / "controller")},
                    "time": {"created": 1000, "updated": 1001, "idle": 1001},
                },
                "messages": [],
            }
            target.write_text(json.dumps(archived))
            data = {
                "id": "d" * 32,
                "project": str(root / "proj"),
                "opencode_version": "2.5.1",
            }
            seen_bodies = []

            def fake_write(*args, **kwargs):
                seen_bodies.append(bytes(args[7]))

            def fake_readback(*args, **kwargs):
                return archived

            # Patch internals of host_archive_service while leaving archive_session_direct
            # as the real function so _archive_host_session_direct takes use_dict_fastpath!
            with (
                patch.object(box, "state_root", return_value=root),
                patch.object(box, "host_command", return_value=["/usr/bin/true"]),
                patch.object(
                    box,
                    "private_host_env",
                    return_value={"HOME": str(root), "PATH": "/usr/bin:/bin"},
                ),
                patch.object(
                    host_archive_service,
                    "_validate_common",
                    return_value=(
                        Path("/usr/bin/true"),
                        "sig",
                        False,
                        None,
                        {"HOME": str(root)},
                        str(ws_dir / "controller"),
                        time.monotonic() + 30.0,
                    ),
                ),
                patch.object(
                    host_archive_service, "_run_write", side_effect=fake_write
                ),
                patch.object(
                    host_archive_service, "_run_readback", side_effect=fake_readback
                ),
                patch.object(
                    host_archive_service,
                    "_prepare_import_body",
                    side_effect=AssertionError(
                        "should use _prepare_import_body_from_dict"
                    ),
                ),
            ):
                handled = box._archive_host_session_direct(
                    ws_path,
                    data,
                    archived,
                    replace=False,
                    target=target,
                )
            self.assertTrue(handled)
            self.assertEqual(len(seen_bodies), 1)
            decoded = json.loads(seen_bodies[0].decode("utf-8"))
            self.assertEqual(decoded["info"]["id"], aid)
            self.assertEqual(
                decoded["location"], {"directory": str(ws_dir / "controller")}
            )


if __name__ == "__main__":
    unittest.main()

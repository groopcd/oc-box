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

    def test_prefetch_small_exports_cleanup_propagation_byte_cap_and_context_binding(
        self,
    ):
        from oc_box import live_history_sync

        data = {"id": "e" * 32, "project": "/proj", "opencode_version": "2.5.1"}
        live = {"url": "http://127.0.0.1:9999", "password": "pw"}
        items = [(f"ses_{i}", None) for i in range(6)]

        # 1. Cleanup failure when aux.start() raises MUST propagate as BoxError with
        #    history_source_cleanup_failed=True (never swallowed!).
        class _FailStartAndCloseWorker:
            def __init__(self, *args, **kwargs):
                pass

            def start(self):
                raise RuntimeError("start boom")

            def close(self):
                raise live_history_sync.LiveWorkerError(
                    "transport", history_source_cleanup_failed=True
                )

        with patch.object(
            live_history_sync, "LiveExportWorker", _FailStartAndCloseWorker
        ):
            with self.assertRaises(box.BoxError) as ctx:
                box._prefetch_small_exports(data, live, items)
        self.assertTrue(getattr(ctx.exception, "history_source_cleanup_failed", False))

        # 2. Cumulative byte budget caps buffered payloads AND ContextVar state is copied.
        seen_context_values = []
        payload_text = "x" * 2048

        class _BudgetWorker:
            def __init__(self, *args, **kwargs):
                self._abort = kwargs.get("abort_event")

            def start(self):
                seen_context_values.append(box._QUIET_SYNC_BINDING.get())

            def export_checked(self, ident, **_kwargs):
                doc = {
                    "data": {
                        "info": {
                            "id": ident,
                            "location": {"directory": "/proj"},
                            "time": {"created": 1, "updated": 2, "idle": 2},
                        },
                        "messages": [{"text": payload_text}],
                    }
                }
                raw = json.dumps(doc).encode("utf-8")
                return raw, "a" * 64, False, False

            def close(self):
                pass

        token = box._QUIET_SYNC_BINDING.set({"sentinel": "copied"})
        try:
            with (
                patch.object(live_history_sync, "LiveExportWorker", _BudgetWorker),
                patch.object(box, "_PREFETCH_MAX_TOTAL_BYTES", 5000),
                patch.object(box, "validate_session_export", return_value=None),
            ):
                prefetched = box._prefetch_small_exports(data, live, items)
        finally:
            box._QUIET_SYNC_BINDING.reset(token)

        # Each payload is ~2.2 KB; 5000-byte total cap allows at most 2 buffered sessions!
        self.assertGreaterEqual(len(prefetched), 1)
        self.assertLessEqual(len(prefetched), 2)
        self.assertTrue(seen_context_values)
        self.assertTrue(all(v == {"sentinel": "copied"} for v in seen_context_values))

    def test_post_stop_recovery_db_hash_direct_archive_and_audited_fences(self):
        from types import SimpleNamespace
        import subprocess
        from oc_box import (
            history_reader,
            history_recovery,
            host_archive_service,
            live_history_sync,
            workspace_service,
        )

        ws_id = "f" * 32
        data = {
            "id": ws_id,
            "project": "/proj",
            "home": "/home/test",
            "container": "c" * 64,
            "opencode_version": "2.5.1",
        }
        live = {"workspace": ws_id, "url": "http://127.0.0.1:41234", "password": "pw"}

        class _AliveChild(subprocess.Popen):
            def __init__(self):
                pass

            def poll(self):
                return None

        reader = history_reader.Reader(
            box, data, remaining=lambda: 120.0, audited_host=None
        )
        reader.child = _AliveChild()
        reader.connection = {"url": live["url"], "password": live["password"]}

        audited_reader = history_reader.Reader(
            box, data, remaining=lambda: 120.0, audited_host=object()
        )
        audited_reader.child = _AliveChild()
        audited_reader.connection = {"url": live["url"], "password": live["password"]}

        # 1. Reader.command allows exact WORKER_SCRIPT ONLY when audited_host is None.
        allowed_cmd = reader.command(
            ["python3", "-I", "-S", "-B", "-c", live_history_sync.WORKER_SCRIPT]
        )
        self.assertIn(live_history_sync.STDIN_BOOTSTRAP, list(allowed_cmd))
        self.assertNotIn(live_history_sync.WORKER_SCRIPT, list(allowed_cmd))
        self.assertTrue(
            allowed_cmd.stdin_prefix.endswith(live_history_sync._WORKER_STDIN)
        )
        with self.assertRaises(box.BoxError):
            audited_reader.command(
                ["python3", "-I", "-S", "-B", "-c", live_history_sync.WORKER_SCRIPT]
            )
        with self.assertRaises(box.BoxError):
            reader.command(["python3", "-I", "-S", "-B", "-c", "print(1)"])

        # 2. _select_quit_fastpath + _direct_host_archive_eligible enable fast paths for
        #    non-audited post-stop Reader, and stay disabled for audited_host or dummy fences.
        real_source = history_recovery.Source(
            container_id=data["container"],
            stop_token="tok_1",
            mount_signature=(),
        )
        t_live = workspace_service.CONNECTION.set(live)
        t_fence = history_recovery.FENCE.set((Path("/tmp/ws.json"), real_source))
        t_reader = history_reader.CURRENT.set(reader)
        try:
            # Regression: patching subprocess.Popen with a callable wrapper (as in
            # smoke_history_recovery_v2.py) must never raise TypeError inside isinstance().
            with patch.object(subprocess, "Popen", new=lambda *a, **kw: None):
                self.assertTrue(
                    box._recovery_reader_eligible(
                        data, reader, live, audited=False, guarded_purge=None
                    )
                )
            self.assertEqual(
                box._select_quit_fastpath(
                    data,
                    None,
                    live,
                    force_full_all=False,
                    audited=False,
                    guarded_purge=None,
                ),
                ("db-hashes", False, True),
            )
            with patch.object(
                host_archive_service, "_can_pin_child", return_value=True
            ):
                self.assertTrue(box._direct_host_archive_eligible(data))
            # audited_host stays strictly full verification!
            t_aud = history_reader.CURRENT.set(audited_reader)
            try:
                self.assertEqual(
                    box._select_quit_fastpath(
                        data,
                        None,
                        live,
                        force_full_all=False,
                        audited=True,
                        guarded_purge=None,
                    ),
                    ("full", False, False),
                )
                with patch.object(
                    host_archive_service, "_can_pin_child", return_value=True
                ):
                    self.assertFalse(box._direct_host_archive_eligible(data))
            finally:
                history_reader.CURRENT.reset(t_aud)
            # Dummy object in CURRENT fails closed!
            t_dummy = history_reader.CURRENT.set(object())
            try:
                self.assertEqual(
                    box._select_quit_fastpath(
                        data,
                        None,
                        live,
                        force_full_all=False,
                        audited=False,
                        guarded_purge=None,
                    ),
                    ("full", False, False),
                )
                with patch.object(
                    host_archive_service, "_can_pin_child", return_value=True
                ):
                    self.assertFalse(box._direct_host_archive_eligible(data))
            finally:
                history_reader.CURRENT.reset(t_dummy)
        finally:
            history_reader.CURRENT.reset(t_reader)
            history_recovery.FENCE.reset(t_fence)
            workspace_service.CONNECTION.reset(t_live)

        # 3. _archive_host_session_direct inside history_recovery.FENCE passes gate=admit
        #    and clamps deadline to history_recovery.remaining().
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws_dir = root / "ws"
            (ws_dir / "controller").mkdir(parents=True)
            ws_path = ws_dir / "workspace.json"
            ws_path.write_text("{}")
            target = ws_dir / "arch.json"
            aid = "ses_rec_direct_1"
            archived = {
                "info": {
                    "id": aid,
                    "title": "Recovered",
                    "location": {"directory": str(ws_dir / "controller")},
                    "time": {"created": 1, "updated": 2, "idle": 2},
                },
                "messages": [],
            }
            target.write_text(json.dumps(archived))
            captured = {}

            def fake_direct(*args, **kwargs):
                captured.update(kwargs)
                return archived

            t_fence2 = history_recovery.FENCE.set(
                SimpleNamespace(admit=contextlib.nullcontext)
            )
            try:
                with (
                    patch.object(box, "state_root", return_value=root),
                    patch.object(box, "host_command", return_value=["/usr/bin/true"]),
                    patch.object(
                        box, "private_host_env", return_value={"HOME": str(root)}
                    ),
                    patch.object(history_recovery, "remaining", return_value=12.0),
                    patch.object(
                        host_archive_service,
                        "archive_session_direct",
                        side_effect=fake_direct,
                    ),
                ):
                    started = time.monotonic()
                    ok = box._archive_host_session_direct(
                        ws_path, data, archived, replace=False, target=target
                    )
                self.assertTrue(ok)
                self.assertTrue(callable(captured.get("gate")))
                self.assertTrue(callable(captured.get("before_readback")))
                self.assertLessEqual(captured["deadline"], started + 15.0)

                # CB-1 regression: if before_readback() raises BoxError after S_write
                # committed, host_sessions[ident] MUST still be persisted to sessions.json!
                cb_state = {
                    "sessions": ["ses_src_cb1"],
                    "synced": {},
                    "host_sessions": {},
                }
                box.atomic_json(box.session_file(ws_path), cb_state)
                env_calls = [0]

                def _fail_on_second_env(*_a, **_kw):
                    env_calls[0] += 1
                    if env_calls[0] == 2:
                        raise box.BoxError("host-service-state-changed")
                    return {"HOME": str(root)}

                def _run_write_then_before_readback(*_a, **kwargs):
                    kwargs["before_readback"]()
                    return archived

                with (
                    patch.object(box, "state_root", return_value=root),
                    patch.object(box, "host_command", return_value=["/usr/bin/true"]),
                    patch.object(
                        box, "private_host_env", side_effect=_fail_on_second_env
                    ),
                    patch.object(history_recovery, "remaining", return_value=12.0),
                    patch.object(
                        history_recovery, "admit", side_effect=contextlib.nullcontext
                    ),
                    patch.object(
                        host_archive_service,
                        "archive_session_direct",
                        side_effect=_run_write_then_before_readback,
                    ),
                    self.assertRaisesRegex(box.BoxError, "host-service-state-changed"),
                ):
                    box._archive_host_session_direct(
                        ws_path,
                        data,
                        archived,
                        replace=False,
                        state=cb_state,
                        ident="ses_src_cb1",
                        target=target,
                    )
                self.assertEqual(
                    box.session_state(ws_path)["host_sessions"],
                    {"ses_src_cb1": aid},
                )
            finally:
                history_recovery.FENCE.reset(t_fence2)

        # M-1 & M-2 regressions: non-callable before_readback fails pre-mutation;
        # non-finite deadline raises ValueError in host_archive_lock.
        with self.assertRaises(host_archive_service.DirectArchiveError) as bad_br:
            host_archive_service.archive_session_direct(
                "/usr/bin/true",
                {"HOME": "/tmp"},
                "/tmp",
                "ses_bad_br",
                b"{}",
                before_readback="not-callable",
            )
        self.assertEqual(bad_br.exception.category, "binding")
        self.assertFalse(bad_br.exception.mutated)
        with tempfile.TemporaryDirectory() as tmp_lk:
            with self.assertRaises(ValueError):
                with live_history_sync.host_archive_lock(
                    tmp_lk, blocking=True, deadline=float("nan")
                ):
                    pass

        # 4. Verified quiet oc-box sync enables db-hashes, while unverified or dummy binding refuses.
        class _FakeWorker:
            def db_session_hashes(self, **_kw):
                return {"ok": True, "available": False, "reason": "missing-db"}

        class _LiveProc(subprocess.Popen):
            def __init__(self):
                pass

            def poll(self):
                return None

        quiet_binding = box._QuietSyncBinding(data["container"], (), {})
        quiet_binding.start_verified = True
        lock_sentinel = object()
        quiet_source = workspace_service.HistorySource(box, data, stopped_source=True)
        quiet_source.exact = True
        quiet_source.child = _LiveProc()
        quiet_source.connection = live
        quiet_source._lifecycle_lock = lock_sentinel
        t_live2 = workspace_service.CONNECTION.set(live)
        t_lock = workspace_service.LIFECYCLE_LOCK.set(lock_sentinel)
        t_bind = box._QUIET_SYNC_BINDING.set(quiet_binding)
        t_qs = workspace_service._QUIET_HISTORY_SOURCE.set(quiet_source)
        try:
            self.assertEqual(
                box._select_quit_fastpath(
                    data,
                    _FakeWorker(),
                    live,
                    force_full_all=False,
                    audited=False,
                    guarded_purge=None,
                ),
                ("db-hashes", True, True),
            )
            quiet_binding.start_verified = False
            self.assertEqual(
                box._select_quit_fastpath(
                    data,
                    _FakeWorker(),
                    live,
                    force_full_all=False,
                    audited=False,
                    guarded_purge=None,
                ),
                ("export-digests", True, False),
            )
            # Dummy SimpleNamespace in _QUIET_HISTORY_SOURCE must fail closed!
            quiet_binding.start_verified = True
            t_qs_dummy = workspace_service._QUIET_HISTORY_SOURCE.set(
                SimpleNamespace(exact=True, child=_LiveProc(), connection=live)
            )
            try:
                self.assertEqual(
                    box._select_quit_fastpath(
                        data,
                        _FakeWorker(),
                        live,
                        force_full_all=False,
                        audited=False,
                        guarded_purge=None,
                    ),
                    ("export-digests", True, False),
                )
            finally:
                workspace_service._QUIET_HISTORY_SOURCE.reset(t_qs_dummy)
        finally:
            workspace_service._QUIET_HISTORY_SOURCE.reset(t_qs)
            box._QUIET_SYNC_BINDING.reset(t_bind)
            workspace_service.LIFECYCLE_LOCK.reset(t_lock)
            workspace_service.CONNECTION.reset(t_live2)

    def test_live_background_sync_seed_cancels_archive_jobs_immediately_on_stop(self):
        from oc_box import live_history_sync

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws_dir = root / "ws"
            (ws_dir / "history").mkdir(parents=True)
            ws_path = ws_dir / "workspace.json"
            ws_path.write_text("{}")
            data = {
                "id": "b" * 32,
                "project": "/proj",
                "opencode_version": "2.5.1",
            }
            sync = live_history_sync.LiveBackgroundSync(
                box,
                ws_path,
                data,
                {"url": "http://127.0.0.1:41234", "password": "pw"},
                stop_token=None,
                poll_interval=0.1,
                cooldown_polls=1,
                executable="/usr/bin/true",
                host_env={"HOME": str(root)},
                state_root=root,
                expected_version="2.5.1",
            )
            matched_calls = []

            def slow_matcher(target, checkpoint, size):
                matched_calls.append(target.name)
                time.sleep(0.05)
                return True

            class _AbortingWorker:
                def db_session_hashes(self, *, timeout=30.0):
                    sync._stop_event.set()
                    raise live_history_sync.LiveWorkerError("aborted")

            sessions = [
                {"id": f"ses_c_{i:04d}", "time": {"updated": 100}} for i in range(40)
            ]
            state = {
                "synced": {s["id"]: "a" * 64 for s in sessions},
                "host_sessions": {s["id"]: s["id"] for s in sessions},
                "db_hashes": {
                    s["id"]: {"sha256": "b" * 64, "ctx": "c" * 64, "size": 10}
                    for s in sessions
                },
            }
            started = time.monotonic()
            with (
                patch.object(
                    box, "_archive_matches_checkpoint", side_effect=slow_matcher
                ),
                self.assertRaises(live_history_sync.LiveWorkerError),
            ):
                sync._seed_watermarks_from_db_hashes(
                    _AbortingWorker(), sessions, set(), state
                )
            elapsed = time.monotonic() - started
            # Pending archive jobs must be cancelled instead of hashing all 40 serially!
            self.assertLess(len(matched_calls), 40)
            self.assertLess(elapsed, 1.0)

    def test_post_stop_reader_sync_sessions_skips_unchanged_and_propagates_cleanup_failure(
        self,
    ):
        from types import SimpleNamespace
        from oc_box import (
            history_reader,
            history_recovery,
            live_history_sync,
            workspace_service,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws_dir = root / "ws"
            archives = ws_dir / "history"
            archives.mkdir(parents=True)
            (ws_dir / "controller").mkdir()
            ws_path = ws_dir / "workspace.json"
            ws_path.write_text("{}")

            ws_id = "c" * 32
            data = {
                "id": ws_id,
                "project": "/proj",
                "home": "/home/test",
                "container": "d" * 64,
                "opencode_version": "2.5.1",
            }
            live = {
                "workspace": ws_id,
                "url": "http://127.0.0.1:41235",
                "password": "pw",
            }

            schema_sha = "1" * 64
            unchanged_sid = "ses_rec_unchanged_001"
            changed_sid = "ses_rec_changed_002"
            inv_items = [
                {
                    "id": unchanged_sid,
                    "title": "Old",
                    "location": {"directory": "/proj"},
                    "time": {"created": 1, "updated": 10},
                },
                {
                    "id": changed_sid,
                    "title": "New",
                    "location": {"directory": "/proj"},
                    "time": {"created": 1, "updated": 20},
                },
            ]
            # Write a valid private archive matching state["synced"] for unchanged_sid.
            arch_bytes = json.dumps(
                {"info": {"id": unchanged_sid, "title": "Old"}, "messages": []}
            ).encode("utf-8")
            arch_file = archives / f"{unchanged_sid}.json"
            arch_file.write_bytes(arch_bytes)
            arch_file.chmod(0o600)
            arch_digest = hashlib.sha256(arch_bytes).hexdigest()
            inv_sha = box._inventory_item_sha256(inv_items[0])
            db_hash_unchanged = "2" * 64
            db_hash_changed_old = "3" * 64
            db_hash_changed_new = "4" * 64
            state = {
                "sessions": [unchanged_sid, changed_sid],
                "synced": {unchanged_sid: arch_digest},
                "host_sessions": {unchanged_sid: unchanged_sid},
                "db_hashes": {
                    unchanged_sid: box._db_hash_entry(
                        data,
                        unchanged_sid,
                        unchanged_sid,
                        arch_digest,
                        db_hash_unchanged,
                        schema_sha,
                        inv_sha,
                        arch_file,
                    ),
                    changed_sid: {
                        "sha256": db_hash_changed_old,
                        "ctx": "5" * 64,
                        "size": 10,
                    },
                },
            }
            box.atomic_json(box.session_file(ws_path), state)

            import subprocess

            class _AliveChild(subprocess.Popen):
                def __init__(self):
                    pass

                def poll(self):
                    return None

            reader = history_reader.Reader(
                box, data, remaining=lambda: 120.0, audited_host=None
            )
            reader.child = _AliveChild()
            reader.connection = {"url": live["url"], "password": live["password"]}

            exported_calls = []

            def fake_run_v2(d, action, **kw):
                if action == "sessions":
                    return SimpleNamespace(
                        returncode=0, stdout=json.dumps(inv_items), stderr=""
                    )
                if action == "export":
                    sid = kw["session"]
                    exported_calls.append(sid)
                    return SimpleNamespace(
                        returncode=0,
                        stdout=json.dumps(
                            {
                                "info": {
                                    "id": sid,
                                    "title": "New",
                                    "location": {"directory": "/proj"},
                                    "time": {"created": 1, "updated": 20, "idle": 20},
                                },
                                "messages": [],
                            }
                        ),
                        stderr="",
                    )
                raise AssertionError(f"unexpected action {action}")

            worker_events = []

            class _FakeReaderDbWorker:
                def __init__(self, *args, **kwargs):
                    worker_events.append(("init", kwargs.get("gate")))

                def start(self):
                    worker_events.append(("start", None))

                def db_session_hashes(self, *, timeout=60.0):
                    worker_events.append(("db_hashes", timeout))
                    return {
                        "ok": True,
                        "available": True,
                        "schema_sha256": schema_sha,
                        "hashes": {
                            unchanged_sid: db_hash_unchanged,
                            changed_sid: db_hash_changed_new,
                        },
                        "ineligible": [],
                    }

                def close(self):
                    worker_events.append(("close", None))

            real_source = history_recovery.Source(
                container_id=data["container"],
                stop_token=history_recovery.workspace_control.capture(ws_path),
                mount_signature=(),
            )
            t_live = workspace_service.CONNECTION.set(live)
            t_fence = history_recovery.FENCE.set((ws_path, real_source))
            t_reader = history_reader.CURRENT.set(reader)
            try:
                timings = {}
                counts = {
                    "sessions": 0,
                    "exported": 0,
                    "unchanged": 0,
                    "updated": 0,
                    "pending": 0,
                    "interrupted": 0,
                }
                with (
                    history_recovery.budget(120),
                    patch.object(history_recovery, "_unchanged"),
                    patch.object(box, "run_v2_history", side_effect=fake_run_v2),
                    patch.object(
                        live_history_sync, "LiveExportWorker", _FakeReaderDbWorker
                    ),
                    patch.object(
                        box, "_direct_host_archive_eligible", return_value=True
                    ),
                    patch.object(
                        box, "_archive_host_session_direct", return_value=True
                    ),
                ):
                    box._sync_sessions(
                        ws_path,
                        data,
                        time.monotonic(),
                        "post-stop-reader",
                        counts,
                        timings=timings,
                    )
                # Only changed_sid was exported; unchanged_sid skipped via db_fastpath!
                self.assertEqual(exported_calls, [changed_sid])
                self.assertEqual(timings["db_fastpath_hits"], 1)
                self.assertEqual(counts["unchanged"], 1)
                self.assertEqual(counts["updated"], 1)
                self.assertEqual(worker_events[0], ("init", history_recovery.admit))
                self.assertEqual(worker_events[-1], ("close", None))

                # Cleanup failure on reader_worker.close() MUST propagate fail-closed!
                class _CleanupFailWorker(_FakeReaderDbWorker):
                    def close(self):
                        raise live_history_sync.LiveWorkerError(
                            "cleanup", history_source_cleanup_failed=True
                        )

                with (
                    history_recovery.budget(120),
                    patch.object(history_recovery, "_unchanged"),
                    patch.object(box, "run_v2_history", side_effect=fake_run_v2),
                    patch.object(
                        live_history_sync, "LiveExportWorker", _CleanupFailWorker
                    ),
                    self.assertRaises(box.BoxError) as raised,
                ):
                    box._sync_sessions(
                        ws_path,
                        data,
                        time.monotonic(),
                        "post-stop-reader",
                        {
                            "sessions": 0,
                            "exported": 0,
                            "unchanged": 0,
                            "updated": 0,
                            "pending": 0,
                            "interrupted": 0,
                        },
                    )
                self.assertTrue(
                    getattr(raised.exception, "history_source_cleanup_failed", False)
                )
            finally:
                history_reader.CURRENT.reset(t_reader)
                history_recovery.FENCE.reset(t_fence)
                workspace_service.CONNECTION.reset(t_live)

    def test_db_session_hashes_scoped_textbytes_matches_unscoped_bit_for_bit_and_rejects_orphans(
        self,
    ):
        import sqlite3
        from oc_box import live_history_sync

        ns = {}
        exec(compile(live_history_sync.WORKER_SCRIPT, "<worker>", "exec"), ns)
        fn = ns["_db_session_hashes"]

        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "test-v2.db"
            con = sqlite3.connect(str(db))
            con.executescript(
                """
                CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT, title TEXT, cost REAL, blob_col BLOB);
                CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT, seq INTEGER, data TEXT);
                CREATE UNIQUE INDEX session_message_session_seq_idx ON session_message (session_id, seq);
                CREATE TABLE session_part (message_id TEXT, session_id TEXT, ordinal INTEGER, data TEXT, raw BLOB);
                CREATE INDEX session_part_session_message_idx ON session_part (session_id, message_id, ordinal);
                CREATE TABLE session_inbox (session_id TEXT);
                """
            )
            # 12 sessions in /proj-a + 6 sessions in /proj-b (triggers balanced 4-thread scoped path!)
            for i in range(12):
                sid = f"ses_proj_a_{i:03d}"
                con.execute(
                    "INSERT INTO session_v2 VALUES (?, ?, ?, ?, ?)",
                    (
                        sid,
                        "/proj-a",
                        f"Títle café 🚀 {i}",
                        float(i) * 0.25,
                        b"\x00\xffraw" + bytes([i]),
                    ),
                )
                for m in range(3):
                    mid = f"msg_a_{i:03d}_{m}"
                    con.execute(
                        "INSERT INTO session_message VALUES (?, ?, ?, ?)",
                        (mid, sid, m, f"message 日本語 {i}-{m}" * 20),
                    )
                    for p in range(2):
                        con.execute(
                            "INSERT INTO session_part VALUES (?, ?, ?, ?, ?)",
                            (
                                mid,
                                sid,
                                p,
                                f"part naïve αβγ {i}-{m}-{p}" * 30,
                                b"\xde\xad" if p else None,
                            ),
                        )
            for i in range(6):
                sid = f"ses_proj_b_{i:03d}"
                con.execute(
                    "INSERT INTO session_v2 VALUES (?, ?, ?, ?, ?)",
                    (sid, "/proj-b", f"Other {i}", 0.0, None),
                )
                mid = f"msg_b_{i:03d}_0"
                con.execute(
                    "INSERT INTO session_message VALUES (?, ?, ?, ?)",
                    (mid, sid, 0, "other dir data" * 100),
                )
                con.execute(
                    "INSERT INTO session_part VALUES (?, ?, ?, ?, ?)",
                    (mid, sid, 0, "other part data" * 100, b"\x01"),
                )
            con.execute("INSERT INTO session_inbox VALUES ('ses_proj_a_000')")
            con.commit()
            con.close()

            dl = time.monotonic() + 30.0
            unscoped = fn(str(db), dl, directory=None)
            scoped = fn(str(db), dl, directory="/proj-a")
            self.assertTrue(unscoped["available"])
            self.assertTrue(scoped["available"])
            self.assertEqual(scoped["schema_sha256"], unscoped["schema_sha256"])
            self.assertIn("ses_proj_a_000", scoped["ineligible"])
            for i in range(1, 12):
                sid = f"ses_proj_a_{i:03d}"
                self.assertEqual(
                    scoped["hashes"][sid],
                    unscoped["hashes"][sid],
                    f"Digest mismatch for {sid}",
                )
            # Cross-session orphan part (psid in /proj-b pointing at msg in /proj-a)
            # MUST still mark /proj-a session ineligible via covering-index validation!
            con = sqlite3.connect(str(db))
            con.execute(
                "INSERT INTO session_part VALUES ('msg_a_002_0', 'ses_proj_b_000', 9, 'orphan', NULL)"
            )
            con.commit()
            con.close()
            scoped_orphan = fn(str(db), time.monotonic() + 30.0, directory="/proj-a")
            self.assertTrue(scoped_orphan["available"])
            self.assertIn("ses_proj_a_002", scoped_orphan["ineligible"])
            self.assertNotIn("ses_proj_a_002", scoped_orphan["hashes"])

            # Bug 3 regression: COLLATE NOCASE column/index with case-colliding session IDs
            # MUST still match unscoped bit-for-bit without duplicating rows!
            db_nc = Path(tmp) / "nocase-v2.db"
            con = sqlite3.connect(str(db_nc))
            con.executescript(
                """
                CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT);
                CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT COLLATE NOCASE, seq INTEGER, data TEXT);
                CREATE INDEX session_message_sid_nc_idx ON session_message (session_id COLLATE NOCASE, seq);
                CREATE TABLE session_part (message_id TEXT, session_id TEXT COLLATE NOCASE, ordinal INTEGER, data TEXT);
                CREATE INDEX session_part_sid_nc_idx ON session_part (session_id COLLATE NOCASE, message_id, ordinal);
                """
            )
            for sid, dname in (
                ("ses_CaseDup", "/proj-a"),
                ("ses_casedup", "/proj-a"),
                ("ses_Other", "/proj-b"),
            ):
                con.execute("INSERT INTO session_v2 VALUES (?, ?)", (sid, dname))
                con.execute(
                    "INSERT INTO session_message VALUES (?, ?, 0, ?)",
                    ("msg_" + sid, sid, "body-" + sid),
                )
                con.execute(
                    "INSERT INTO session_part VALUES (?, ?, 0, ?)",
                    ("msg_" + sid, sid, "part-" + sid),
                )
            con.commit()
            con.close()
            nc_unscoped = fn(str(db_nc), time.monotonic() + 30.0, directory=None)
            nc_scoped = fn(str(db_nc), time.monotonic() + 30.0, directory="/proj-a")
            self.assertTrue(nc_unscoped["available"] and nc_scoped["available"])
            self.assertEqual(
                nc_scoped["hashes"]["ses_CaseDup"], nc_unscoped["hashes"]["ses_CaseDup"]
            )
            self.assertEqual(
                nc_scoped["hashes"]["ses_casedup"], nc_unscoped["hashes"]["ses_casedup"]
            )

    def test_post_stop_reader_live_export_pass_reuses_one_worker_and_if_not_match(self):
        import subprocess
        from types import SimpleNamespace
        from oc_box import (
            history_reader,
            history_recovery,
            live_history_sync,
            workspace_service,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws_dir = root / "ws"
            archives = ws_dir / "history"
            archives.mkdir(parents=True)
            (ws_dir / "controller").mkdir()
            ws_path = ws_dir / "workspace.json"
            ws_path.write_text("{}")

            ws_id = "e" * 32
            data = {
                "id": ws_id,
                "project": "/proj",
                "home": "/home/test",
                "container": "f" * 64,
                "opencode_version": "2.5.1",
            }
            live = {
                "workspace": ws_id,
                "url": "http://127.0.0.1:41236",
                "password": "pw",
            }

            class _AliveChild(subprocess.Popen):
                def __init__(self):
                    pass

                def poll(self):
                    return None

            reader = history_reader.Reader(
                box, data, remaining=lambda: 120.0, audited_host=None
            )
            reader.child = _AliveChild()
            reader.connection = {"url": live["url"], "password": live["password"]}

            inbox_sid = "ses_inbox_unchanged_01"
            aid = box.archive_id(ws_id, inbox_sid, "ses_")
            target = archives / (aid + ".json")
            arch_bytes = json.dumps(
                {
                    "info": {
                        "id": aid,
                        "title": "Inbox",
                        "location": {"directory": "/proj"},
                        "time": {"created": 1, "updated": 10},
                    },
                    "messages": [],
                },
                separators=(",", ":"),
            ).encode("utf-8")
            target.write_bytes(arch_bytes)
            target.chmod(0o600)
            checkpoint = hashlib.sha256(arch_bytes).hexdigest()
            exp_sha = "7" * 64
            state = {
                "sessions": [inbox_sid],
                "synced": {inbox_sid: checkpoint},
                "host_sessions": {inbox_sid: aid},
                "export_digests": {
                    inbox_sid: box._export_digest_entry(
                        data, inbox_sid, aid, checkpoint, exp_sha, target
                    )
                },
                "db_hashes": {},
            }
            box.atomic_json(box.session_file(ws_path), state)

            events = []

            class _OnePersistentRecoveryWorker:
                def __init__(self, *args, **kwargs):
                    events.append(("init", kwargs.get("gate")))

                def start(self):
                    events.append(("start", None))

                def db_session_hashes(self, *, timeout=60.0):
                    events.append(("db_hashes", None))
                    # inbox_sid is ineligible for db_hashes (e.g. session_inbox row!)
                    return {
                        "ok": True,
                        "available": True,
                        "schema_sha256": "3" * 64,
                        "hashes": {},
                        "ineligible": [inbox_sid],
                    }

                def run(self, action, **kwargs):
                    events.append(("run", action, kwargs.get("if_not_match")))
                    if action == "sessions":
                        return SimpleNamespace(
                            returncode=0,
                            stdout=json.dumps(
                                [
                                    {
                                        "id": inbox_sid,
                                        "title": "Inbox",
                                        "location": {"directory": "/proj"},
                                        "time": {"created": 1, "updated": 10},
                                    }
                                ]
                            ),
                            stderr="",
                        )
                    if action == "export":
                        self.assert_inm = kwargs.get("if_not_match")
                        res = SimpleNamespace(
                            returncode=0,
                            stdout="",
                            stderr="",
                            export_unchanged=True,
                            export_sha256=exp_sha,
                            export_interrupted=False,
                        )
                        return res
                    raise AssertionError(action)

                def close(self):
                    events.append(("close", None))

            real_source = history_recovery.Source(
                container_id=data["container"],
                stop_token=history_recovery.workspace_control.capture(ws_path),
                mount_signature=(),
            )
            t_live = workspace_service.CONNECTION.set(live)
            t_fence = history_recovery.FENCE.set((ws_path, real_source))
            t_reader = history_reader.CURRENT.set(reader)
            try:
                with (
                    history_recovery.budget(120),
                    patch.object(history_recovery, "_unchanged"),
                    patch.object(
                        live_history_sync,
                        "LiveExportWorker",
                        _OnePersistentRecoveryWorker,
                    ),
                ):
                    with box._live_export_pass(data):
                        counts = {
                            "sessions": 0,
                            "exported": 0,
                            "unchanged": 0,
                            "updated": 0,
                            "pending": 0,
                            "interrupted": 0,
                        }
                        box._sync_sessions(
                            ws_path, data, time.monotonic(), "post-stop-reader", counts
                        )
                # Exactly ONE persistent LiveExportWorker handled sessions + db_hashes + if_not_match export!
                self.assertEqual(
                    [e for e in events if e[0] == "init"],
                    [("init", history_recovery.admit)],
                )
                self.assertIn(("run", "sessions", None), events)
                self.assertIn(("db_hashes", None), events)
                self.assertIn(("run", "export", exp_sha), events)
                self.assertEqual(events[-1], ("close", None))
                self.assertEqual(counts["unchanged"], 1)
                self.assertEqual(counts["updated"], 0)

                # Bug 2 & Bug 5 regressions:
                # 1) cleanup_failed on LiveWorkerError MUST NOT be masked by reader.remaining() raising deadline!
                # 2) SystemExit(0) + cleanup failure in _live_export_pass MUST normalize exit code to 1!
                def _expired_remaining():
                    raise history_recovery.RecoveryError("deadline")

                class _FailStartCleanupWorker:
                    def __init__(self, *args, **kwargs):
                        pass

                    def start(self):
                        raise live_history_sync.LiveWorkerError(
                            "cleanup", history_source_cleanup_failed=True
                        )

                    def close(self):
                        pass

                reader.remaining = lambda: 10.0
                calls_rem = [0]

                def _rem_then_expire():
                    calls_rem[0] += 1
                    if calls_rem[0] >= 2:
                        raise history_recovery.RecoveryError("deadline")
                    return 10.0

                reader.remaining = _rem_then_expire
                with (
                    patch.object(
                        live_history_sync, "LiveExportWorker", _FailStartCleanupWorker
                    ),
                    self.assertRaises(box.BoxError) as c_exc,
                ):
                    with box._live_export_pass(data):
                        pass
                self.assertTrue(
                    getattr(c_exc.exception, "history_source_cleanup_failed", False)
                )

                class _FailCloseWorker:
                    def __init__(self, *args, **kwargs):
                        pass

                    def start(self):
                        pass

                    def close(self):
                        raise live_history_sync.LiveWorkerError(
                            "cleanup", history_source_cleanup_failed=True
                        )

                reader.remaining = lambda: 120.0
                with (
                    patch.object(
                        live_history_sync, "LiveExportWorker", _FailCloseWorker
                    ),
                    self.assertRaises(SystemExit) as sysexit_exc,
                ):
                    with box._live_export_pass(data):
                        raise SystemExit(0)
                self.assertEqual(sysexit_exc.exception.code, 1)
                self.assertTrue(
                    getattr(
                        sysexit_exc.exception, "history_source_cleanup_failed", False
                    )
                )
            finally:
                history_reader.CURRENT.reset(t_reader)
                history_recovery.FENCE.reset(t_fence)
                workspace_service.CONNECTION.reset(t_live)

    def test_db_session_hashes_whole_db_disk_state_short_circuit_and_write_invalidation(
        self,
    ):
        import sqlite3
        from oc_box import live_history_sync

        ns = {}
        exec(compile(live_history_sync.WORKER_SCRIPT, "<worker>", "exec"), ns)
        fn = ns["_db_session_hashes"]

        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "disk-fp.db"
            con = sqlite3.connect(str(db))
            con.execute("PRAGMA journal_mode=WAL")
            con.executescript(
                """
                CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT, title TEXT);
                CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT, seq INTEGER, data TEXT);
                CREATE UNIQUE INDEX session_message_session_seq_idx ON session_message (session_id, seq);
                CREATE TABLE session_part (message_id TEXT, session_id TEXT, ordinal INTEGER, data TEXT);
                CREATE INDEX session_part_session_message_idx ON session_part (session_id, message_id, ordinal);
                """
            )
            con.execute("INSERT INTO session_v2 VALUES ('ses_fp_001', '/proj', 'A')")
            con.execute(
                "INSERT INTO session_message VALUES ('m1', 'ses_fp_001', 0, 'hello')"
            )
            con.execute(
                "INSERT INTO session_part VALUES ('m1', 'ses_fp_001', 0, 'part')"
            )
            con.commit()
            try:
                # 1. Full scan emits valid 64-hex disk_state_sha256.
                full = fn(str(db), time.monotonic() + 20.0, directory="/proj")
                self.assertTrue(full["available"])
                disk_sha = full.get("disk_state_sha256")
                self.assertIsInstance(disk_sha, str)
                self.assertEqual(len(disk_sha), 64)

                # 2. Zero writes -> passing if_unchanged_disk_state short-circuits cleanly!
                short = fn(
                    str(db),
                    time.monotonic() + 20.0,
                    directory="/proj",
                    if_unchanged_disk_state=disk_sha,
                )
                self.assertEqual(
                    short,
                    {
                        "ok": True,
                        "available": True,
                        "disk_unchanged": True,
                        "disk_state_sha256": disk_sha,
                    },
                )

                # 3. Single byte write to SQLite MUST invalidate disk_state_sha256 and force full re-hash!
                con.execute(
                    "UPDATE session_part SET data = 'part2' WHERE message_id = 'm1'"
                )
                con.commit()
                after = fn(
                    str(db),
                    time.monotonic() + 20.0,
                    directory="/proj",
                    if_unchanged_disk_state=disk_sha,
                )
                self.assertTrue(after["available"])
                self.assertNotIn("disk_unchanged", after)
                self.assertNotEqual(after["disk_state_sha256"], disk_sha)
                self.assertNotEqual(
                    after["hashes"]["ses_fp_001"], full["hashes"]["ses_fp_001"]
                )

                # 4. Presence of on-disk blobs/ directory disables disk_state_sha256 short-circuit!
                (Path(tmp) / "blobs").mkdir()
                with_blobs = fn(
                    str(db),
                    time.monotonic() + 20.0,
                    directory="/proj",
                    if_unchanged_disk_state=after["disk_state_sha256"],
                )
                self.assertTrue(with_blobs["available"])
                self.assertNotIn("disk_unchanged", with_blobs)
                self.assertNotIn("disk_state_sha256", with_blobs)
            finally:
                con.close()

    def test_direct_archive_allows_indent2_target_up_to_1_5x_direct_cap_and_retained_job_not_forced(
        self,
    ):
        from oc_box import host_archive_service, live_history_sync

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws_dir = root / "ws"
            (ws_dir / "history").mkdir(parents=True)
            (ws_dir / "controller").mkdir(parents=True)
            ws_path = ws_dir / "workspace.json"
            ws_path.write_text("{}")
            data = {
                "id": "a" * 32,
                "project": "/proj",
                "home": "/home/test",
                "container": "b" * 64,
                "opencode_version": "2.5.1",
            }
            aid = box.archive_id("a" * 32, "ses_big_indent", "ses_")
            archived = {
                "info": {
                    "id": aid,
                    "title": "Big",
                    "location": {"directory": str(ws_dir / "controller")},
                    "time": {"created": 1, "updated": 2, "idle": 2},
                },
                "messages": [],
            }
            target = ws_dir / "history" / (aid + ".json")
            target.write_bytes(b" " * (120 * 1024))
            called = []

            def fake_direct(*args, **kwargs):
                called.append(True)
                return archived

            fake_direct.__module__ = host_archive_service.__name__
            with (
                patch.object(box, "state_root", return_value=root),
                patch.object(box, "host_command", return_value=["/usr/bin/true"]),
                patch.object(box, "private_host_env", return_value={"HOME": str(root)}),
                patch.object(
                    host_archive_service,
                    "direct_archive_limit",
                    return_value=100 * 1024,
                ),
                patch.object(
                    host_archive_service, "archive_session_direct", fake_direct
                ),
            ):
                ok = box._archive_host_session_direct(
                    ws_path, data, archived, replace=False, target=target
                )
            self.assertTrue(ok)
            self.assertEqual(called, [True])

            target.write_bytes(b" " * (160 * 1024))
            called.clear()
            with (
                patch.object(box, "state_root", return_value=root),
                patch.object(box, "host_command", return_value=["/usr/bin/true"]),
                patch.object(box, "private_host_env", return_value={"HOME": str(root)}),
                patch.object(
                    host_archive_service,
                    "direct_archive_limit",
                    return_value=100 * 1024,
                ),
                patch.object(
                    host_archive_service, "archive_session_direct", fake_direct
                ),
            ):
                ok2 = box._archive_host_session_direct(
                    ws_path, data, archived, replace=False, target=target
                )
            self.assertFalse(ok2)
            self.assertEqual(called, [])

        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp) / "ws"
            ws_dir.mkdir()
            ws_path = ws_dir / "workspace.json"
            ws_path.write_text("{}")
            data = {
                "id": "a" * 32,
                "project": "/proj",
                "home": "/home/test",
                "container": "b" * 64,
                "opencode_version": "2.5.1",
            }
            box.atomic_json(
                box.session_file(ws_path),
                {
                    "sessions": ["ses_retained_parent"],
                    "synced": {"ses_retained_parent": "1" * 64},
                    "host_sessions": {"ses_retained_parent": "ses_h1"},
                },
            )

            class _StubWorker:
                def start(self):
                    pass

                def close(self):
                    pass

                def activity(self, *, timeout=10.0):
                    return {
                        "active": {"data": {}},
                        "jobs": {
                            "data": [
                                {
                                    "id": "job_stale_1",
                                    "sessionID": "ses_retained_parent",
                                    "kind": "subagent",
                                    "status": "running",
                                }
                            ]
                        },
                    }

                def sessions(self, *, timeout=15.0):
                    return [
                        {"id": "ses_retained_parent", "time": {"updated": 100}},
                        {"id": "ses_candidate_other", "time": {"updated": 200}},
                    ]

                def export_checked(
                    self, sid, *, wire=False, if_not_match=None, timeout=30.0
                ):
                    return None, "2" * 64, True, False

            box.atomic_json(
                box.session_file(ws_path),
                {
                    "sessions": ["ses_retained_parent", "ses_candidate_other"],
                    "synced": {
                        "ses_retained_parent": "1" * 64,
                        "ses_candidate_other": "2" * 64,
                    },
                    "host_sessions": {
                        "ses_retained_parent": "ses_h1",
                        "ses_candidate_other": "ses_h2",
                    },
                },
            )
            sync = live_history_sync.LiveBackgroundSync(
                box,
                ws_path,
                data,
                {
                    "url": "http://127.0.0.1:41234",
                    "password": "pw",
                    "workspace": "a" * 32,
                },
                cooldown_polls=1,
                worker_factory=lambda _ev: _StubWorker(),
            )
            # Candidate ses_candidate_other executes inner busy_now check; static
            # retained-job parent MUST still stay absent from touched_sessions()!
            with patch.object(box, "_eligible_export_digest", return_value="2" * 64):
                sync._cycle()
            self.assertNotIn("ses_retained_parent", sync.touched_sessions())

        # 3. Finding #2 regression: _eligible_db_snapshot_stamp cryptographically binds
        #    disk_state_sha256, ineligible, and full db_hashes entries (rejecting tampering
        #    or partial migration).
        sids = ["ses_stamp_a", "ses_stamp_b"]
        db_hashes = {
            "ses_stamp_a": {"sha256": "a" * 64, "ctx": "b" * 64, "size": 123},
        }
        inelig = ["ses_stamp_b"]
        disk_sha = "d" * 64
        schema_sha = "e" * 64
        commit = box._db_hashes_commitment(db_hashes, sids, set(inelig))
        self.assertIsNotNone(commit)
        valid_stamp = {
            "disk_state_sha256": disk_sha,
            "schema_sha256": schema_sha,
            "ctx": box._db_snapshot_stamp_context(
                data,
                disk_sha,
                schema_sha,
                box._inventory_sids_sha256(sids),
                inelig,
                commit,
            ),
            "ineligible": inelig,
        }
        good_state = {"db_hashes": db_hashes, "db_snapshot_stamp": valid_stamp}
        self.assertIsNotNone(box._eligible_db_snapshot_stamp(data, good_state, sids))
        # Tampering with db_hashes[sid]["sha256"], disk_state_sha256, or partial entry rejects!
        tampered_h = {
            "db_hashes": {
                "ses_stamp_a": {"sha256": "f" * 64, "ctx": "b" * 64, "size": 123}
            },
            "db_snapshot_stamp": valid_stamp,
        }
        self.assertIsNone(box._eligible_db_snapshot_stamp(data, tampered_h, sids))
        partial_h = {
            "db_hashes": {"ses_stamp_a": {"sha256": "a" * 64}},
            "db_snapshot_stamp": valid_stamp,
        }
        self.assertIsNone(box._eligible_db_snapshot_stamp(data, partial_h, sids))
        tampered_disk = {
            "db_hashes": db_hashes,
            "db_snapshot_stamp": {**valid_stamp, "disk_state_sha256": "9" * 64},
        }
        self.assertIsNone(box._eligible_db_snapshot_stamp(data, tampered_disk, sids))
        self.assertIsNone(box._eligible_db_snapshot_stamp(data, good_state, [123]))


if __name__ == "__main__":
    unittest.main()

import contextlib
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from oc_box import status_report


V2_SCHEMA = """
CREATE TABLE session_v2 (
    id TEXT PRIMARY KEY,
    directory TEXT NOT NULL,
    title TEXT
);
CREATE TABLE session_part (
    message_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    ordinal INTEGER NOT NULL,
    data TEXT NOT NULL,
    PRIMARY KEY (message_id, ordinal)
);
CREATE TABLE message (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    data TEXT NOT NULL
);
CREATE TABLE part (
    id TEXT PRIMARY KEY,
    message_id TEXT NOT NULL,
    data TEXT NOT NULL
);
CREATE TABLE scratch_bloat (
    id INTEGER PRIMARY KEY,
    payload TEXT NOT NULL
);
"""


def _snapshot_dir(directory: Path) -> dict[str, tuple[int, int, bytes]]:
    snap = {}
    for entry in sorted(directory.iterdir()):
        if entry.is_file() and not entry.is_symlink():
            st = entry.lstat()
            snap[entry.name] = (st.st_size, st.st_mtime_ns, entry.read_bytes())
    return snap


def _run_probe(
    db_path: Path, workspace_dir: Path, extra_args=()
) -> subprocess.CompletedProcess:
    return subprocess.run(
        [
            sys.executable,
            "-I",
            "-S",
            "-B",
            "-c",
            status_report.V2_DB_BLOAT_PROBE,
            str(db_path),
            str(workspace_dir),
            *extra_args,
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )


class StatusDbBloatTests(unittest.TestCase):
    def _populate_fixture_db(
        self,
        db_path: Path,
        workspace_dir: Path,
        foreign_dir: Path,
        deleted_dir_a: Path,
        deleted_dir_b: Path,
        *,
        keep_wal_open: bool = False,
    ):
        conn = sqlite3.connect(str(db_path))
        conn.execute("PRAGMA page_size=4096")
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA wal_autocheckpoint=0")
        conn.executescript(V2_SCHEMA)

        # Create real freelist pages by inserting and deleting bulky rows, then checkpointing.
        for i in range(40):
            conn.execute("INSERT INTO scratch_bloat VALUES (?, ?)", (i, "F" * 3000))
        conn.commit()
        conn.execute("DELETE FROM scratch_bloat")
        conn.commit()
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")

        ws_part_1 = "ws-part-one-" + ("é" * 20)  # 2-byte UTF-8 chars
        ws_part_2 = "ws-part-two"
        foreign_part = "foreign-secret-payload-" + ("x" * 300)
        deleted_part_a1 = "deleted-a1-" + ("y" * 200)
        deleted_part_a2 = "deleted-a2-" + ("z" * 150)
        deleted_part_b1 = "deleted-b1-" + ("w" * 100)
        v1_msg_1 = "legacy-msg-1-" + ("m" * 50)
        v1_msg_2 = "legacy-msg-2-" + ("n" * 60)
        v1_part_1 = "legacy-part-1-" + ("p" * 90)

        conn.executemany(
            "INSERT INTO session_v2 VALUES (?, ?, ?)",
            [
                ("ses_ws_1", str(workspace_dir), "SECRET_WS_TITLE"),
                ("ses_ws_2_empty", str(workspace_dir), "SECRET_WS_EMPTY"),
                ("ses_foreign_1", str(foreign_dir), "SECRET_FOREIGN_TITLE"),
                ("ses_del_a1", str(deleted_dir_a), "SECRET_DELETED_A1"),
                ("ses_del_a2", str(deleted_dir_a), "SECRET_DELETED_A2"),
                ("ses_del_b1", str(deleted_dir_b), "SECRET_DELETED_B1"),
            ],
        )
        conn.executemany(
            "INSERT INTO session_part VALUES (?, ?, ?, ?)",
            [
                ("msg_1", "ses_ws_1", 0, ws_part_1),
                ("msg_1", "ses_ws_1", 1, ws_part_2),
                ("msg_2", "ses_foreign_1", 0, foreign_part),
                ("msg_3", "ses_del_a1", 0, deleted_part_a1),
                ("msg_4", "ses_del_a2", 0, deleted_part_a2),
                ("msg_5", "ses_del_b1", 0, deleted_part_b1),
            ],
        )
        conn.executemany(
            "INSERT INTO message VALUES (?, ?, ?)",
            [
                ("v1_m1", "old_s1", v1_msg_1),
                ("v1_m2", "old_s1", v1_msg_2),
            ],
        )
        conn.execute("INSERT INTO part VALUES (?, ?, ?)", ("v1_p1", "v1_m1", v1_part_1))
        conn.commit()
        if keep_wal_open:
            # Checkpoint base rows to the main DB (since immutable=1 strictly reads
            # main DB without mutating -shm), then write a live uncheckpointed WAL
            # transaction so -wal (>0 bytes) and -shm are actively present on disk.
            conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
            conn.execute("INSERT INTO scratch_bloat VALUES (9999, ?)", ("W" * 8192,))
            conn.commit()

        expected_counts = {
            "workspace_sessions": 2,
            "workspace_part_bytes": len(ws_part_1.encode("utf-8"))
            + len(ws_part_2.encode("utf-8")),
            "other_existing_sessions": 1,
            "other_existing_part_bytes": len(foreign_part.encode("utf-8")),
            "deleted_dir_count": 2,
            "deleted_dir_sessions": 3,
            "deleted_dir_part_bytes": len(deleted_part_a1.encode("utf-8"))
            + len(deleted_part_a2.encode("utf-8"))
            + len(deleted_part_b1.encode("utf-8")),
            "legacy_v1_rows": 3,
            "legacy_v1_bytes": len(v1_msg_1.encode("utf-8"))
            + len(v1_msg_2.encode("utf-8"))
            + len(v1_part_1.encode("utf-8")),
        }

        if keep_wal_open:
            return conn, expected_counts
        conn.close()
        return None, expected_counts

    def test_inspect_and_probe_full_v2_db_with_wal_freelist_and_readonly_guarantee(
        self,
    ):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db_dir = root / "store"
            db_dir.mkdir()
            db_path = db_dir / "oc-box-v2.db"
            workspace_dir = root / "my-workspace"
            foreign_dir = root / "existing-foreign-secret-path"
            deleted_dir_a = root / "deleted-project-alpha"
            deleted_dir_b = root / "deleted-project-beta"
            workspace_dir.mkdir()
            foreign_dir.mkdir()

            # Part 1: Active open WAL DB (non-zero -wal + -shm present on disk).
            writer, expected = self._populate_fixture_db(
                db_path,
                workspace_dir,
                foreign_dir,
                deleted_dir_a,
                deleted_dir_b,
                keep_wal_open=True,
            )
            try:
                wal_path = db_dir / "oc-box-v2.db-wal"
                shm_path = db_dir / "oc-box-v2.db-shm"
                self.assertTrue(wal_path.is_file())
                self.assertGreater(wal_path.stat().st_size, 0)
                self.assertTrue(shm_path.is_file())

                before_db = (
                    db_path.lstat().st_size,
                    db_path.lstat().st_mtime_ns,
                    db_path.read_bytes(),
                )
                before_wal = (
                    wal_path.lstat().st_size,
                    wal_path.lstat().st_mtime_ns,
                    wal_path.read_bytes(),
                )
                before_shm = (
                    shm_path.lstat().st_size,
                    shm_path.lstat().st_mtime_ns,
                    shm_path.read_bytes(),
                )
                before_names = sorted(p.name for p in db_dir.iterdir())

                # Even with read-only 0o444 -shm, immutable=1 succeeds without touching -shm!
                shm_path.chmod(0o444)
                try:
                    direct = status_report.inspect_v2_db_bloat(db_path, workspace_dir)
                    self.assertIsNotNone(direct)
                    self.assertEqual(set(direct), set(status_report.V2_DB_BLOAT_KEYS))
                    self.assertEqual(direct["db_bytes"], db_path.stat().st_size)
                    self.assertEqual(direct["wal_bytes"], wal_path.stat().st_size)
                    self.assertGreater(direct["wal_bytes"], 0)
                    self.assertGreater(direct["freelist_bytes"], 0)
                    for key, value in expected.items():
                        self.assertEqual(direct[key], value, key)

                    # Subprocess probe under python3 -I -S -B must match identically.
                    proc = _run_probe(db_path, workspace_dir)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertEqual(proc.stderr, "")
                    parsed = status_report.parse_db_bloat_report(proc.stdout)
                    self.assertEqual(parsed, direct)
                finally:
                    shm_path.chmod(0o600)

                # Strictly read-only: DB, WAL, AND -shm mtime, size, bytes, and dir entries untouched!
                self.assertEqual(sorted(p.name for p in db_dir.iterdir()), before_names)
                self.assertEqual(
                    (
                        db_path.lstat().st_size,
                        db_path.lstat().st_mtime_ns,
                        db_path.read_bytes(),
                    ),
                    before_db,
                )
                self.assertEqual(
                    (
                        wal_path.lstat().st_size,
                        wal_path.lstat().st_mtime_ns,
                        wal_path.read_bytes(),
                    ),
                    before_wal,
                )
                self.assertEqual(
                    (
                        shm_path.lstat().st_size,
                        shm_path.lstat().st_mtime_ns,
                        shm_path.read_bytes(),
                    ),
                    before_shm,
                )

                # Never leaks raw foreign paths, titles, or session IDs.
                lines = status_report.format_db_bloat_lines(parsed)
                self.assertEqual(len(lines), 3)
                combined = proc.stdout + "\n" + "\n".join(lines)
                for forbidden in (
                    "existing-foreign-secret-path",
                    "deleted-project-alpha",
                    "deleted-project-beta",
                    "SECRET_WS_TITLE",
                    "SECRET_FOREIGN_TITLE",
                    "SECRET_DELETED_A1",
                    "ses_ws_1",
                    "ses_foreign_1",
                    "ses_del_a1",
                ):
                    self.assertNotIn(forbidden, combined)

                self.assertIn("V2 database:", lines[0])
                self.assertIn("WAL", lines[0])
                self.assertIn("freelist", lines[0])
                self.assertIn("workspace: 2 sessions", lines[0])
                self.assertIn("other directories: 1 session", lines[1])
                self.assertIn("deleted directories: 2 dirs, 3 sessions", lines[1])
                self.assertIn("legacy V1 tables: 3 rows", lines[2])
            finally:
                writer.close()

            # Part 2: Closed WAL DB (no -wal/-shm on disk) must NOT create -wal/-shm,
            # and must succeed even with 0o444 file / 0o555 directory permissions!
            self.assertEqual(sorted(p.name for p in db_dir.iterdir()), ["oc-box-v2.db"])
            before_closed = _snapshot_dir(db_dir)
            db_path.chmod(0o444)
            db_dir.chmod(0o555)
            try:
                closed_direct = status_report.inspect_v2_db_bloat(
                    db_path, workspace_dir
                )
                self.assertIsNotNone(closed_direct)
                self.assertEqual(closed_direct["wal_bytes"], 0)
                self.assertGreater(closed_direct["freelist_bytes"], 0)
                for key, value in expected.items():
                    self.assertEqual(closed_direct[key], value, key)

                proc_closed = _run_probe(db_path, workspace_dir)
                self.assertEqual(proc_closed.returncode, 0, proc_closed.stderr)
                self.assertEqual(
                    status_report.parse_db_bloat_report(proc_closed.stdout),
                    closed_direct,
                )
            finally:
                db_dir.chmod(0o700)
                db_path.chmod(0o600)
            self.assertEqual(_snapshot_dir(db_dir), before_closed)
            self.assertEqual(sorted(p.name for p in db_dir.iterdir()), ["oc-box-v2.db"])

    def test_format_db_bloat_lines_thresholds_and_print_report_integration(self):
        clean_small = {
            "db_bytes": 65536,
            "wal_bytes": 0,
            "freelist_bytes": 0,
            "workspace_sessions": 3,
            "workspace_part_bytes": 8192,
            "other_existing_sessions": 0,
            "other_existing_part_bytes": 0,
            "deleted_dir_count": 0,
            "deleted_dir_sessions": 0,
            "deleted_dir_part_bytes": 0,
            "legacy_v1_rows": 0,
            "legacy_v1_bytes": 0,
        }
        self.assertEqual(status_report.format_db_bloat_lines(clean_small), [])
        self.assertEqual(status_report.format_db_bloat_lines(None), [])
        self.assertEqual(status_report.format_db_bloat_lines({"bad": 1}), [])

        large_clean = {**clean_small, "db_bytes": 80 * 1024 * 1024}
        large_lines = status_report.format_db_bloat_lines(large_clean)
        self.assertEqual(len(large_lines), 1)
        self.assertIn("80.0 MiB", large_lines[0])
        self.assertIn("workspace: 3 sessions", large_lines[0])

        high_freelist = {
            **clean_small,
            "db_bytes": 2 * 1024 * 1024,
            "freelist_bytes": 1024 * 1024,
        }
        fl_lines = status_report.format_db_bloat_lines(high_freelist)
        self.assertEqual(len(fl_lines), 1)
        self.assertIn("1.0 MiB freelist", fl_lines[0])

        # Verify print_report renders db_bloat lines when attached to a workspace item.
        bloated = {
            **clean_small,
            "wal_bytes": 20 * 1024 * 1024,
            "deleted_dir_count": 1,
            "deleted_dir_sessions": 4,
            "deleted_dir_part_bytes": 512 * 1024,
            "legacy_v1_rows": 10,
            "legacy_v1_bytes": 4096,
        }
        sample_item = {
            "workspace_id": "a" * 32,
            "distro": "debian",
            "state": "stopped",
            "project": "/example/project",
            "container_project": "/example/project",
            "project_status": "present",
            "container_name": "oc-box-" + "a" * 32,
            "container_id": None,
            "image": "debian:stable",
            "storage_driver": "overlay",
            "devices": [],
            "podman_args": [],
            "created_at": None,
            "started_at": None,
            "uptime_seconds": None,
            "exit_code": None,
            "oom_killed": None,
            "health": None,
            "restarts": None,
            "limits": {"cpu_cores": 4, "memory_bytes": 8 * 1024**3, "pids": 2048},
            "metrics": None,
            "storage": {
                "writable_layer_bytes": None,
                "rootfs_bytes": None,
                "private_home_bytes": None,
                "private_home_state": "missing",
                "project_bytes": None,
                "project_filesystem": None,
                "home_filesystem": None,
            },
            "session_id": None,
            "recorded_sessions": 0,
            "host_archive_id": None,
            "notes": [],
            "db_bloat": bloated,
        }
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status_report.print_report(
                {"sampled_at": "2026-12-13T00:00:00Z", "workspaces": [sample_item]}
            )
        rendered = out.getvalue()
        self.assertIn("  V2 database:", rendered)
        self.assertIn("20.0 MiB WAL", rendered)
        self.assertIn("deleted directories: 1 dir, 4 sessions", rendered)
        self.assertIn("legacy V1 tables: 10 rows", rendered)

    def test_missing_symlink_non_v2_corrupt_and_unsafe_dbs_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws = root / "ws"
            ws.mkdir()

            # 1. Missing DB
            missing = root / "missing.db"
            self.assertIsNone(status_report.inspect_v2_db_bloat(missing, ws))
            proc = _run_probe(missing, ws)
            self.assertEqual(proc.returncode, 0)
            self.assertIsNone(status_report.parse_db_bloat_report(proc.stdout))

            # 2. Symlink DB pointing to valid V2 DB
            real_db = root / "real.db"
            c = sqlite3.connect(str(real_db))
            c.execute(
                "CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT NOT NULL)"
            )
            c.commit()
            c.close()
            link_db = root / "link.db"
            link_db.symlink_to(real_db)
            self.assertIsNotNone(status_report.inspect_v2_db_bloat(real_db, ws))
            self.assertIsNone(status_report.inspect_v2_db_bloat(link_db, ws))
            proc_link = _run_probe(link_db, ws)
            self.assertEqual(proc_link.returncode, 0)
            self.assertIsNone(status_report.parse_db_bloat_report(proc_link.stdout))

            # 3. Symlinked -wal sidecar fails closed
            wal_target = root / "outside-wal"
            wal_target.write_bytes(b"fake")
            (root / "real.db-wal").symlink_to(wal_target)
            self.assertIsNone(status_report.inspect_v2_db_bloat(real_db, ws))
            proc_wal_link = _run_probe(real_db, ws)
            self.assertIsNone(status_report.parse_db_bloat_report(proc_wal_link.stdout))
            (root / "real.db-wal").unlink()

            # 4. Directory and FIFO fail closed
            dir_db = root / "dir.db"
            dir_db.mkdir()
            self.assertIsNone(status_report.inspect_v2_db_bloat(dir_db, ws))
            fifo_db = root / "fifo.db"
            os.mkfifo(fifo_db)
            self.assertIsNone(status_report.inspect_v2_db_bloat(fifo_db, ws))

            # 5. Non-V2 DB (only V1 tables, session_v2 absent) fails closed
            v1_db = root / "v1.db"
            c = sqlite3.connect(str(v1_db))
            c.execute("CREATE TABLE message (id TEXT PRIMARY KEY, data TEXT)")
            c.execute("CREATE TABLE part (id TEXT PRIMARY KEY, data TEXT)")
            c.commit()
            c.close()
            self.assertIsNone(status_report.inspect_v2_db_bloat(v1_db, ws))
            proc_v1 = _run_probe(v1_db, ws)
            self.assertEqual(proc_v1.returncode, 0)
            self.assertIsNone(status_report.parse_db_bloat_report(proc_v1.stdout))

            # 6. session_v2 as a VIEW (not a TABLE) fails closed
            view_db = root / "view.db"
            c = sqlite3.connect(str(view_db))
            c.execute("CREATE VIEW session_v2 AS SELECT 'id' AS id, '/x' AS directory")
            c.commit()
            c.close()
            self.assertIsNone(status_report.inspect_v2_db_bloat(view_db, ws))

            # 7. Corrupt DB and empty file fail closed
            corrupt_db = root / "corrupt.db"
            corrupt_db.write_bytes(b"not a valid sqlite database" * 100)
            self.assertIsNone(status_report.inspect_v2_db_bloat(corrupt_db, ws))
            proc_corrupt = _run_probe(corrupt_db, ws)
            self.assertEqual(proc_corrupt.returncode, 0)
            self.assertIsNone(status_report.parse_db_bloat_report(proc_corrupt.stdout))

            empty_db = root / "empty.db"
            empty_db.write_bytes(b"")
            self.assertIsNone(status_report.inspect_v2_db_bloat(empty_db, ws))

            # 8. Invalid timeout values fail closed
            for bad_timeout in (0, -1.0, True, float("nan"), float("inf"), "5"):
                with self.subTest(timeout=bad_timeout):
                    self.assertIsNone(
                        status_report.inspect_v2_db_bloat(
                            real_db, ws, timeout=bad_timeout
                        )
                    )

    def test_parse_db_bloat_report_strict_schema_validation(self):
        valid = {key: 0 for key in status_report.V2_DB_BLOAT_KEYS}
        valid["db_bytes"] = 4096
        self.assertEqual(
            status_report.parse_db_bloat_report(json.dumps(valid)),
            valid,
        )
        self.assertEqual(
            status_report.parse_db_bloat_report(json.dumps(valid).encode("utf-8")),
            valid,
        )

        invalid_inputs = [
            "",
            "   ",
            "null",
            "[]",
            "{not json",
            b"\xff\xfe",
            None,
            123,
            json.dumps({**valid, "extra_key": 1}),
            json.dumps({k: v for k, v in valid.items() if k != "wal_bytes"}),
            json.dumps({**valid, "db_bytes": -1}),
            json.dumps({**valid, "db_bytes": True}),
            json.dumps({**valid, "db_bytes": 12.5}),
            json.dumps({**valid, "db_bytes": "4096"}),
            json.dumps({**valid, "db_bytes": None}),
            json.dumps({**valid, "db_bytes": 1 << 63}),
            " " * 20000 + json.dumps(valid),
        ]
        for raw in invalid_inputs:
            with self.subTest(raw=repr(raw)[:40]):
                self.assertIsNone(status_report.parse_db_bloat_report(raw))

    def test_minimal_v2_schema_special_path_chars_and_trailing_slash_workspace(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            special_dir = root / "dir with spaces ? #1"
            special_dir.mkdir()
            db_path = special_dir / "oc-box-v2.db"
            ws_dir = root / "ws-project"
            ws_dir.mkdir()

            conn = sqlite3.connect(str(db_path))
            conn.execute(
                "CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT NOT NULL)"
            )
            conn.execute("INSERT INTO session_v2 VALUES (?, ?)", ("ses_1", str(ws_dir)))
            # Legacy table without a data column counts rows with 0 bytes.
            conn.execute("CREATE TABLE message (id TEXT PRIMARY KEY)")
            conn.execute("INSERT INTO message VALUES ('m1')")
            conn.commit()
            conn.close()

            ws_with_slash = str(ws_dir) + "/"
            direct = status_report.inspect_v2_db_bloat(db_path, ws_with_slash)
            self.assertIsNotNone(direct)
            self.assertEqual(direct["workspace_sessions"], 1)
            self.assertEqual(direct["workspace_part_bytes"], 0)
            self.assertEqual(direct["other_existing_sessions"], 0)
            self.assertEqual(direct["deleted_dir_count"], 0)
            self.assertEqual(direct["legacy_v1_rows"], 1)
            self.assertEqual(direct["legacy_v1_bytes"], 0)

            proc = _run_probe(db_path, Path(ws_with_slash))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(status_report.parse_db_bloat_report(proc.stdout), direct)

    def test_ancestor_symlink_hardlink_null_empty_and_symlink_session_dirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real_dir = root / "real"
            real_dir.mkdir()
            ws_dir = root / "ws"
            ws_dir.mkdir()
            symlink_target = root / "sym-target"
            symlink_target.mkdir()
            symlink_dir = root / "sym-dir"
            symlink_dir.symlink_to(symlink_target)
            db_path = real_dir / "oc-box-v2.db"

            conn = sqlite3.connect(str(db_path))
            conn.execute(
                "CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT)"
            )
            conn.executemany(
                "INSERT INTO session_v2 VALUES (?, ?)",
                [
                    ("ses_ws", str(ws_dir)),
                    ("ses_null", None),
                    ("ses_empty", ""),
                    ("ses_rel", "relative/path"),
                    ("ses_sym", str(symlink_dir)),
                    ("ses_gone", str(root / "definitely-gone")),
                ],
            )
            conn.commit()
            conn.close()

            # Ancestor symlink fails closed on both direct helper and subprocess probe.
            parent_link = root / "parent-link"
            parent_link.symlink_to(real_dir)
            self.assertIsNone(
                status_report.inspect_v2_db_bloat(parent_link / "oc-box-v2.db", ws_dir)
            )
            proc_link = _run_probe(parent_link / "oc-box-v2.db", ws_dir)
            self.assertEqual(proc_link.returncode, 0)
            self.assertIsNone(status_report.parse_db_bloat_report(proc_link.stdout))

            # NULL/""/relative dirs do NOT inflate deleted_dir_count; symlinked dir is
            # rejected by lstat (not S_ISDIR) and counted as deleted rather than existing.
            direct = status_report.inspect_v2_db_bloat(db_path, ws_dir)
            self.assertIsNotNone(direct)
            self.assertEqual(direct["workspace_sessions"], 1)
            self.assertEqual(direct["other_existing_sessions"], 0)
            self.assertEqual(
                direct["deleted_dir_count"], 2
            )  # sym-dir + definitely-gone
            self.assertEqual(direct["deleted_dir_sessions"], 5)
            proc = _run_probe(db_path, ws_dir)
            self.assertEqual(status_report.parse_db_bloat_report(proc.stdout), direct)

            # Hard-linked DB (st_nlink > 1) fails closed.
            hard = real_dir / "hardlink.db"
            os.link(db_path, hard)
            self.assertIsNone(status_report.inspect_v2_db_bloat(db_path, ws_dir))
            proc_hard = _run_probe(db_path, ws_dir)
            self.assertIsNone(status_report.parse_db_bloat_report(proc_hard.stdout))

            # Leading double-slash (//localhost/...) URI authority path fails closed.
            dbl = "//localhost" + str(db_path)
            self.assertIsNone(status_report.inspect_v2_db_bloat(dbl, ws_dir))
            proc_dbl = _run_probe(Path(dbl), ws_dir)
            self.assertIsNone(status_report.parse_db_bloat_report(proc_dbl.stdout))

    def test_history_archives_inspection_formatting_and_symlink_safety(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            hist = ws / "history"
            hist.mkdir(parents=True)
            # Empty history directory -> None
            self.assertIsNone(status_report.inspect_history_archives(ws))

            # Regular archives + symlinked/hardlinked files (must be ignored!)
            a1 = hist / "ses_small_1.json"
            a1.write_bytes(b"{" + b" " * 100 + b"}")
            outside = Path(tmp) / "outside.json"
            outside.write_bytes(b"x" * 2048)
            os.symlink(outside, hist / "ses_sym.json")
            hard = hist / "ses_hard.json"
            os.link(outside, hard)

            rep = status_report.inspect_history_archives(ws)
            self.assertEqual(
                rep,
                {
                    "archive_count": 1,
                    "total_bytes": 102,
                    "largest_bytes": 102,
                    "large_count": 0,
                },
            )
            # Below threshold -> no hygiene warning lines
            self.assertEqual(status_report.format_history_archive_lines(rep), [])

            # Large single session >= 64 MiB triggers concise privacy-safe hygiene advice
            large_rep = {
                "archive_count": 1050,
                "total_bytes": 2 * 1024**3,
                "largest_bytes": 424 * 1024**2,
                "large_count": 2,
            }
            lines = status_report.format_history_archive_lines(large_rep)
            self.assertEqual(len(lines), 1)
            self.assertIn("1050 files", lines[0])
            self.assertIn("2 large sessions >= 64 MiB", lines[0])
            self.assertIn("424.0 MiB", lines[0])
            self.assertNotIn("ses_", lines[0])

            # Malformed reports rejected fail-closed
            self.assertEqual(status_report.format_history_archive_lines(None), [])
            self.assertEqual(
                status_report.format_history_archive_lines(
                    {
                        "archive_count": 1,
                        "total_bytes": 10,
                        "largest_bytes": 999,
                        "large_count": 0,
                    }
                ),
                [],
            )

            # Symlinked history/ directory and ancestor symlink both fail closed!
            ws_sym = Path(tmp) / "ws_sym"
            ws_sym.mkdir()
            os.symlink(hist, ws_sym / "history")
            self.assertIsNone(status_report.inspect_history_archives(ws_sym))
            anc_sym = Path(tmp) / "anc_sym"
            os.symlink(ws, anc_sym)
            self.assertIsNone(status_report.inspect_history_archives(anc_sym))
            # NUL byte path returns None without raising ValueError!
            self.assertIsNone(
                status_report.inspect_history_archives(str(ws) + "\x00bad")
            )
            # Logically inconsistent archive reports fail closed!
            for bad_rep in (
                {
                    "archive_count": 0,
                    "total_bytes": 2 * 1024**3,
                    "largest_bytes": 0,
                    "large_count": 0,
                },
                {
                    "archive_count": 5,
                    "total_bytes": 5000,
                    "largest_bytes": 1000,
                    "large_count": 2,
                },
                {
                    "archive_count": 5,
                    "total_bytes": 100 * 1024**2,
                    "largest_bytes": 80 * 1024**2,
                    "large_count": 0,
                },
            ):
                self.assertEqual(
                    status_report.format_history_archive_lines(bad_rep), []
                )


if __name__ == "__main__":
    unittest.main()

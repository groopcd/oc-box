import contextlib
from io import StringIO
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from oc_box import (
    installation,
    interrupted_repair as repair,
    interrupted_repair_jobs as jobs,
    interrupted_repair_observer as observer,
    oc_box as box,
)


_CONTAINER_ID = "a" * 64
_WORKSPACE_ID = "88e91d73d2dd4361bfad1e3cb219f30c"
_UNSET = object()


def _make_full_schema(db, *, include_job=True, minimal_job=False, include_parts=True):
    db.execute(
        "CREATE TABLE session_v2 ("
        "id TEXT PRIMARY KEY, project_id TEXT, workspace_id TEXT, parent_id TEXT, "
        "directory TEXT, title TEXT, agent TEXT, revert TEXT, "
        "time_archived INTEGER, time_compacting INTEGER, "
        "time_suspended INTEGER, time_busy INTEGER, time_idle INTEGER)"
    )
    db.execute(
        "CREATE TABLE session_message ("
        "id TEXT PRIMARY KEY, session_id TEXT, type TEXT, seq INTEGER, "
        "time_created INTEGER, data TEXT)"
    )
    if include_parts:
        db.execute(
            "CREATE TABLE session_part ("
            "id TEXT PRIMARY KEY, session_id TEXT, message_id TEXT, data TEXT)"
        )
    if include_job:
        if minimal_job:
            db.execute(
                "CREATE TABLE job ("
                "notification_id TEXT PRIMARY KEY, id TEXT NOT NULL, "
                "session_id TEXT NOT NULL, kind TEXT NOT NULL, "
                "status TEXT NOT NULL, time_created INTEGER NOT NULL)"
            )
        else:
            db.execute(
                "CREATE TABLE job ("
                "notification_id TEXT PRIMARY KEY, id TEXT NOT NULL, "
                "session_id TEXT NOT NULL, child_session_id TEXT, "
                "kind TEXT NOT NULL, title TEXT, status TEXT NOT NULL, "
                "output TEXT, error TEXT, recovery TEXT NOT NULL, "
                "time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL)"
            )


def _create_volume_db(root, *, wal=False, **schema_kwargs):
    db_dir = Path(root) / ".local" / "share" / "opencode"
    db_dir.mkdir(parents=True, exist_ok=True)
    db_path = db_dir / "oc-box-v2.db"
    conn = sqlite3.connect(db_path)
    if wal:
        conn.execute("PRAGMA journal_mode=WAL")
    _make_full_schema(conn, **schema_kwargs)
    conn.commit()
    return db_path, conn


def _run_worker(payload):
    script = (box.PACKAGE / "interrupted_repair_jobs.py").read_text(encoding="utf-8")
    return subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", script],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        timeout=15,
    )


def _stopped_info(mountpoint, *, container_id=_CONTAINER_ID, running=False):
    return {
        "Id": container_id,
        "State": {
            "Running": running,
            "Paused": False,
            "Restarting": False,
            "Pid": 4242 if running else 0,
            "ConmonPid": 4241 if running else 0,
            "Status": "running" if running else "exited",
            "StartedAt": "2026-12-01T00:00:00Z",
        },
        "HostConfig": {},
        "Mounts": [
            {"Type": "bind", "Source": "/demo", "Destination": "/demo"},
            {
                "Type": "volume",
                "Source": str(mountpoint),
                "Destination": "/home/demo",
                "Name": "home-demo",
            },
        ],
    }


def _volume_inspect_result(
    mountpoint,
    *,
    label_id=_WORKSPACE_ID,
    name="home-demo",
    driver="local",
    options=None,
    returncode=0,
):
    payload = [
        {
            "Name": name,
            "Driver": driver,
            "Mountpoint": str(mountpoint),
            "Labels": {box.LABEL: label_id} if label_id is not None else {},
            "Options": {} if options is None else options,
        }
    ]
    return subprocess.CompletedProcess(
        args=["podman"],
        returncode=returncode,
        stdout=json.dumps(payload) if returncode == 0 else "",
        stderr="" if returncode == 0 else "error",
    )


def _base_workspace_data(**extra):
    return {
        "id": _WORKSPACE_ID,
        "project": "/demo",
        "home": "/home/demo",
        "home_volume": "home-demo",
        "container": _CONTAINER_ID,
        "opencode_version": "2.5.1",
        "ready": True,
        **extra,
    }


class InterruptedRepairJobsWorkerTests(unittest.TestCase):
    def test_registered_in_runtime_files_and_fits_linux_arg_limit(self):
        self.assertIn("interrupted_repair_jobs.py", installation.RUNTIME_FILES)
        source = (box.PACKAGE / "interrupted_repair_jobs.py").read_bytes()
        self.assertLessEqual(len(source) + 1, 124 * 1024)

    def test_missing_job_table_returns_unsupported_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, conn = _create_volume_db(tmp, include_job=False)
            conn.close()
            res = _run_worker(
                {"action": "inspect", "mountpoint": tmp, "directory": "/demo"}
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(
                json.loads(res.stdout),
                {"supported": False, "rows": [], "unfinished_subagents": 0},
            )

    def test_classification_matrix_shell_settled_missing_vs_unfinished_and_minimal_schema(
        self,
    ):
        now_ms = 1_750_000_000_000
        with tempfile.TemporaryDirectory() as tmp:
            _, conn = _create_volume_db(tmp)
            # Parent sessions (one in workspace, one in another worktree).
            conn.execute(
                "INSERT INTO session_v2 (id, project_id, directory, title) "
                "VALUES ('ses_parent_main', 'p', '/demo', 'Main task')"
            )
            conn.execute(
                "INSERT INTO session_v2 (id, project_id, directory, title) "
                "VALUES ('ses_parent_other', 'p', '/tmp/other-wt', 'Other worktree')"
            )
            # 1. Settled subagent (assistant with completed time).
            conn.execute(
                "INSERT INTO session_v2 (id, project_id, parent_id, directory) "
                "VALUES ('ses_child_settled_asst', 'p', 'ses_parent_main', '/demo')"
            )
            conn.execute(
                "INSERT INTO session_message (id, session_id, type, seq, time_created, data) "
                "VALUES ('msg_s1', 'ses_child_settled_asst', 'assistant', 1, ?, ?)",
                (
                    now_ms,
                    json.dumps({"time": {"created": now_ms, "completed": now_ms + 5}}),
                ),
            )
            # 2. Settled subagent (tail is idle message).
            conn.execute(
                "INSERT INTO session_v2 (id, project_id, parent_id, directory) "
                "VALUES ('ses_child_settled_idle', 'p', 'ses_parent_main', '/demo')"
            )
            conn.execute(
                "INSERT INTO session_message (id, session_id, type, seq, time_created, data) "
                "VALUES ('msg_s2', 'ses_child_settled_idle', 'idle', 2, ?, '{}')",
                (now_ms,),
            )
            # 3. Unfinished subagent (assistant without completed time) -> MUST be excluded!
            conn.execute(
                "INSERT INTO session_v2 (id, project_id, parent_id, directory) "
                "VALUES ('ses_child_unfinished', 'p', 'ses_parent_main', '/demo')"
            )
            conn.execute(
                "INSERT INTO session_message (id, session_id, type, seq, time_created, data) "
                "VALUES ('msg_u1', 'ses_child_unfinished', 'assistant', 1, ?, ?)",
                (now_ms, json.dumps({"time": {"created": now_ms}})),
            )
            # 4. Ambiguous subagent where child_session_id disagrees with recovery.childSessionID -> excluded!
            conn.execute(
                "INSERT INTO session_v2 (id, project_id, parent_id, directory) "
                "VALUES ('ses_child_mismatch', 'p', 'ses_parent_main', '/demo')"
            )

            job_rows = [
                # Running shell in workspace -> stopped.
                (
                    "msg_j_shell_1",
                    "sh_1",
                    "ses_parent_main",
                    None,
                    "shell",
                    "build",
                    "running",
                    '{"kind":"shell","command":"secret-cmd"}',
                    now_ms - 600_000,
                    now_ms,
                ),
                # Running shell in other worktree -> stopped (other_worktree=True).
                (
                    "msg_j_shell_2",
                    "sh_2",
                    "ses_parent_other",
                    None,
                    "shell",
                    "test",
                    "running",
                    '{"kind":"shell"}',
                    now_ms - 500_000,
                    now_ms,
                ),
                # Running subagent with missing child -> missing-child.
                (
                    "msg_j_sub_missing",
                    "ses_child_gone",
                    "ses_parent_main",
                    "ses_child_gone",
                    "subagent",
                    "gone",
                    "running",
                    '{"kind":"subagent","childSessionID":"ses_child_gone"}',
                    now_ms - 400_000,
                    now_ms,
                ),
                # Running subagent with settled assistant child (resolved via recovery when child_session_id is NULL).
                (
                    "msg_j_sub_settled_asst",
                    "sub_ref_1",
                    "ses_parent_main",
                    None,
                    "subagent",
                    "done1",
                    "running",
                    '{"kind":"subagent","childSessionID":"ses_child_settled_asst"}',
                    now_ms - 300_000,
                    now_ms,
                ),
                # Running subagent with settled idle child.
                (
                    "msg_j_sub_settled_idle",
                    "ses_child_settled_idle",
                    "ses_parent_main",
                    "ses_child_settled_idle",
                    "subagent",
                    "done2",
                    "running",
                    '{"kind":"subagent","childSessionID":"ses_child_settled_idle"}',
                    now_ms - 200_000,
                    now_ms,
                ),
                # Running subagent with unfinished assistant tail -> NOT offered; counted in unfinished_subagents!
                (
                    "msg_j_sub_unfinished",
                    "ses_child_unfinished",
                    "ses_parent_main",
                    "ses_child_unfinished",
                    "subagent",
                    "still-open",
                    "running",
                    '{"kind":"subagent","childSessionID":"ses_child_unfinished"}',
                    now_ms - 100_000,
                    now_ms,
                ),
                # Mismatched child_session_id vs recovery.childSessionID -> NOT offered; counted in unfinished_subagents!
                (
                    "msg_j_sub_mismatch",
                    "ses_child_mismatch",
                    "ses_parent_main",
                    "ses_child_mismatch",
                    "subagent",
                    "mismatch",
                    "running",
                    '{"kind":"subagent","childSessionID":"ses_child_other"}',
                    now_ms - 50_000,
                    now_ms,
                ),
                # Completed shell and unknown kind -> ignored completely.
                (
                    "msg_j_completed",
                    "sh_done",
                    "ses_parent_main",
                    None,
                    "shell",
                    "done",
                    "completed",
                    '{"kind":"shell"}',
                    now_ms - 700_000,
                    now_ms,
                ),
                (
                    "msg_j_unknown",
                    "img_1",
                    "ses_parent_main",
                    None,
                    "image",
                    "img",
                    "running",
                    '{"kind":"image"}',
                    now_ms - 650_000,
                    now_ms,
                ),
            ]
            conn.executemany(
                "INSERT INTO job (notification_id, id, session_id, child_session_id, "
                "kind, title, status, recovery, time_created, time_updated) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                job_rows,
            )
            conn.commit()
            conn.close()

            res = _run_worker(
                {"action": "inspect", "mountpoint": tmp, "directory": "/demo"}
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            reply = json.loads(res.stdout)
            self.assertTrue(reply["supported"])
            self.assertEqual(reply["unfinished_subagents"], 2)
            # Never leaks recovery/command payload.
            self.assertNotIn("secret-cmd", res.stdout)
            by_nid = {row["notification_id"]: row for row in reply["rows"]}
            self.assertEqual(
                set(by_nid),
                {
                    "msg_j_shell_1",
                    "msg_j_shell_2",
                    "msg_j_sub_missing",
                    "msg_j_sub_settled_asst",
                    "msg_j_sub_settled_idle",
                },
            )
            self.assertEqual(by_nid["msg_j_shell_1"]["state"], "stopped")
            self.assertFalse(by_nid["msg_j_shell_1"]["other_worktree"])
            self.assertEqual(by_nid["msg_j_shell_2"]["state"], "stopped")
            self.assertTrue(by_nid["msg_j_shell_2"]["other_worktree"])
            self.assertEqual(by_nid["msg_j_sub_missing"]["state"], "missing-child")
            self.assertEqual(by_nid["msg_j_sub_settled_asst"]["state"], "settled")
            self.assertEqual(
                by_nid["msg_j_sub_settled_asst"]["child_session_id"],
                "ses_child_settled_asst",
            )
            self.assertEqual(by_nid["msg_j_sub_settled_idle"]["state"], "settled")

        # Minimal required-only job schema (without optional child_session_id/title/recovery) also works.
        with tempfile.TemporaryDirectory() as tmp:
            _, conn = _create_volume_db(tmp, minimal_job=True)
            conn.execute(
                "INSERT INTO job (notification_id, id, session_id, kind, status, time_created) "
                "VALUES ('msg_min_1', 'sh_min_1', 'ses_p1', 'shell', 'running', 1000)"
            )
            conn.execute(
                "INSERT INTO job (notification_id, id, session_id, kind, status, time_created) "
                "VALUES ('msg_min_2', 'ses_gone_min', 'ses_p1', 'subagent', 'running', 1001)"
            )
            conn.commit()
            conn.close()
            res = _run_worker(
                {"action": "inspect", "mountpoint": tmp, "directory": "/demo"}
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            reply = json.loads(res.stdout)
            self.assertTrue(reply["supported"])
            self.assertEqual(
                [(r["notification_id"], r["state"]) for r in reply["rows"]],
                [("msg_min_1", "stopped"), ("msg_min_2", "missing-child")],
            )

    def test_wal_uncheckpointed_db_inspects_cleanly_readonly(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path, conn = _create_volume_db(tmp, wal=True)
            conn.execute(
                "INSERT INTO job (notification_id, id, session_id, kind, status, recovery, time_created, time_updated) "
                "VALUES ('msg_wal_1', 'sh_wal_1', 'ses_wal', 'shell', 'running', '{}', 100, 100)"
            )
            conn.commit()
            # Copy db + wal + shm into a fresh volume dir before closing so WAL remains uncheckpointed.
            with tempfile.TemporaryDirectory() as stopped_vol:
                target_dir = Path(stopped_vol) / ".local" / "share" / "opencode"
                target_dir.mkdir(parents=True)
                for suffix in ("", "-wal", "-shm"):
                    src = Path(str(db_path) + suffix)
                    if src.exists():
                        (target_dir / ("oc-box-v2.db" + suffix)).write_bytes(
                            src.read_bytes()
                        )
                conn.close()
                res = _run_worker(
                    {
                        "action": "inspect",
                        "mountpoint": stopped_vol,
                        "directory": "/demo",
                    }
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                reply = json.loads(res.stdout)
                self.assertEqual(len(reply["rows"]), 1)
                self.assertEqual(reply["rows"][0]["id"], "sh_wal_1")

    def test_symlink_hardlink_missing_and_schema_refusals(self):
        # 1. Symlink at directory step, DB file, and WAL sidecar.
        for kind in ("dir-link", "db-link", "wal-link", "hardlink"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                if kind == "dir-link":
                    real_dir = base / "real"
                    real_dir.mkdir()
                    (base / ".local").symlink_to(real_dir)
                else:
                    db_path, conn = _create_volume_db(tmp)
                    conn.close()
                    if kind == "db-link":
                        other = base / "other.db"
                        db_path.rename(other)
                        db_path.symlink_to(other)
                    elif kind == "wal-link":
                        other = base / "other-wal"
                        other.write_bytes(b"")
                        Path(str(db_path) + "-wal").symlink_to(other)
                    elif kind == "hardlink":
                        os.link(db_path, base / "second-link.db")
                res = _run_worker(
                    {"action": "inspect", "mountpoint": tmp, "directory": "/demo"}
                )
                self.assertEqual(res.returncode, 1)
                self.assertEqual(json.loads(res.stdout), {"refused": "unsafe-path"})

        # 2. Missing DB file.
        with tempfile.TemporaryDirectory() as tmp:
            res = _run_worker(
                {"action": "inspect", "mountpoint": tmp, "directory": "/demo"}
            )
            self.assertEqual(res.returncode, 1)
            self.assertEqual(json.loads(res.stdout), {"refused": "db-missing"})

        # 3. Incompatible job schemas.
        bad_ddls = (
            (
                "missing-required-col",
                "CREATE TABLE job (notification_id TEXT PRIMARY KEY, id TEXT, session_id TEXT, kind TEXT, status TEXT)",
            ),
            (
                "wrong-col-type",
                "CREATE TABLE job (notification_id TEXT PRIMARY KEY, id TEXT, session_id TEXT, kind TEXT, status TEXT, time_created TEXT)",
            ),
            (
                "wrong-pk",
                "CREATE TABLE job (notification_id TEXT, id TEXT PRIMARY KEY, session_id TEXT, kind TEXT, status TEXT, time_created INTEGER)",
            ),
            (
                "composite-pk",
                "CREATE TABLE job (notification_id TEXT, id TEXT, session_id TEXT, kind TEXT, status TEXT, time_created INTEGER, PRIMARY KEY (notification_id, id))",
            ),
            (
                "job-as-view",
                "CREATE VIEW job AS SELECT 'n' AS notification_id, 'i' AS id, 's' AS session_id, 'shell' AS kind, 'running' AS status, 1 AS time_created",
            ),
        )
        for label, ddl in bad_ddls:
            with self.subTest(schema=label), tempfile.TemporaryDirectory() as tmp:
                _, conn = _create_volume_db(tmp, include_job=False)
                conn.execute(ddl)
                conn.commit()
                conn.close()
                res = _run_worker(
                    {"action": "inspect", "mountpoint": tmp, "directory": "/demo"}
                )
                self.assertEqual(res.returncode, 1)
                self.assertEqual(json.loads(res.stdout), {"refused": "job-schema"})

        # 4. Trigger on job is refused before delete.
        with tempfile.TemporaryDirectory() as tmp:
            _, conn = _create_volume_db(tmp)
            conn.execute(
                "INSERT INTO job (notification_id, id, session_id, kind, status, recovery, time_created, time_updated) "
                "VALUES ('msg_t1', 'sh_t1', 'ses_p1', 'shell', 'running', '{}', 1, 1)"
            )
            conn.execute(
                "CREATE TRIGGER tr_job_del AFTER DELETE ON job BEGIN SELECT 1; END"
            )
            conn.commit()
            conn.close()
            res = _run_worker(
                {
                    "action": "delete",
                    "mountpoint": tmp,
                    "directory": "/demo",
                    "targets": [
                        {"notification_id": "msg_t1", "id": "sh_t1", "kind": "shell"}
                    ],
                }
            )
            self.assertEqual(res.returncode, 1)
            self.assertEqual(json.loads(res.stdout), {"refused": "job-schema"})

        # 5. Exceeding _MAX_ROWS (256) refuses with job-limit.
        with tempfile.TemporaryDirectory() as tmp:
            _, conn = _create_volume_db(tmp, minimal_job=True)
            conn.executemany(
                "INSERT INTO job (notification_id, id, session_id, kind, status, time_created) "
                "VALUES (?, ?, 'ses_p1', 'shell', 'running', ?)",
                [(f"msg_lim_{i}", f"sh_lim_{i}", i) for i in range(jobs._MAX_ROWS + 1)],
            )
            conn.commit()
            conn.close()
            res = _run_worker(
                {"action": "inspect", "mountpoint": tmp, "directory": "/demo"}
            )
            self.assertEqual(res.returncode, 1)
            self.assertEqual(json.loads(res.stdout), {"refused": "job-limit"})

    def test_atomic_delete_preserves_all_conversations_and_rolls_back_on_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path, conn = _create_volume_db(tmp)
            conn.execute(
                "INSERT INTO session_v2 (id, project_id, directory, title) "
                "VALUES ('ses_root', 'p', '/demo', 'Keep me')"
            )
            conn.execute(
                "INSERT INTO session_v2 (id, project_id, parent_id, directory, title) "
                "VALUES ('ses_sub_done', 'p', 'ses_root', '/demo', 'Done subagent')"
            )
            conn.execute(
                "INSERT INTO session_v2 (id, project_id, parent_id, directory, title) "
                "VALUES ('ses_sub_live', 'p', 'ses_root', '/demo', 'Unfinished subagent')"
            )
            conn.execute(
                "INSERT INTO session_message (id, session_id, type, seq, time_created, data) "
                "VALUES ('msg_root_1', 'ses_root', 'user', 1, 10, '{\"text\":\"hello\"}')"
            )
            conn.execute(
                "INSERT INTO session_message (id, session_id, type, seq, time_created, data) "
                "VALUES ('msg_done_1', 'ses_sub_done', 'assistant', 1, 20, "
                '\'{"time":{"created":20,"completed":30}}\')'
            )
            conn.execute(
                "INSERT INTO session_message (id, session_id, type, seq, time_created, data) "
                "VALUES ('msg_live_1', 'ses_sub_live', 'assistant', 1, 40, "
                '\'{"time":{"created":40}}\')'
            )
            conn.execute(
                "INSERT INTO session_part (id, session_id, message_id, data) "
                "VALUES ('prt_1', 'ses_root', 'msg_root_1', '{\"type\":\"text\",\"text\":\"hello\"}')"
            )
            conn.execute(
                "INSERT INTO session_part (id, session_id, message_id, data) "
                "VALUES ('prt_2', 'ses_sub_done', 'msg_done_1', '{\"type\":\"text\",\"text\":\"answer\"}')"
            )
            conn.executemany(
                "INSERT INTO job (notification_id, id, session_id, child_session_id, "
                "kind, status, recovery, time_created, time_updated) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        "msg_j1",
                        "sh_1",
                        "ses_root",
                        None,
                        "shell",
                        "running",
                        "{}",
                        1,
                        1,
                    ),
                    (
                        "msg_j2",
                        "ses_sub_done",
                        "ses_root",
                        "ses_sub_done",
                        "subagent",
                        "running",
                        '{"childSessionID":"ses_sub_done"}',
                        2,
                        2,
                    ),
                    (
                        "msg_j3",
                        "sh_3",
                        "ses_root",
                        None,
                        "shell",
                        "running",
                        "{}",
                        3,
                        3,
                    ),
                    (
                        "msg_j4",
                        "ses_sub_live",
                        "ses_root",
                        "ses_sub_live",
                        "subagent",
                        "running",
                        '{"childSessionID":"ses_sub_live"}',
                        4,
                        4,
                    ),
                    (
                        "msg_j5",
                        "sh_done",
                        "ses_root",
                        None,
                        "shell",
                        "completed",
                        "{}",
                        5,
                        5,
                    ),
                ],
            )
            conn.commit()
            before_sessions = conn.execute(
                "SELECT * FROM session_v2 ORDER BY id"
            ).fetchall()
            before_messages = conn.execute(
                "SELECT * FROM session_message ORDER BY id"
            ).fetchall()
            before_parts = conn.execute(
                "SELECT * FROM session_part ORDER BY id"
            ).fetchall()
            conn.close()

            # 1. Attempting to include an unfinished subagent or completed job rolls back ALL targets!
            bad_res = _run_worker(
                {
                    "action": "delete",
                    "mountpoint": tmp,
                    "directory": "/demo",
                    "targets": [
                        {"notification_id": "msg_j1", "id": "sh_1", "kind": "shell"},
                        {
                            "notification_id": "msg_j4",
                            "id": "ses_sub_live",
                            "kind": "subagent",
                        },
                    ],
                }
            )
            self.assertEqual(bad_res.returncode, 1)
            self.assertEqual(json.loads(bad_res.stdout), {"refused": "targets-changed"})

            with contextlib.closing(sqlite3.connect(db_path)) as check:
                self.assertEqual(
                    check.execute("SELECT count(*) FROM job").fetchone()[0], 5
                )

            # 2. Valid delete removes ONLY msg_j1 and msg_j2; preserves msg_j3, msg_j4, msg_j5 and ALL conversations!
            ok_res = _run_worker(
                {
                    "action": "delete",
                    "mountpoint": tmp,
                    "directory": "/demo",
                    "targets": [
                        {"notification_id": "msg_j1", "id": "sh_1", "kind": "shell"},
                        {
                            "notification_id": "msg_j2",
                            "id": "ses_sub_done",
                            "kind": "subagent",
                        },
                    ],
                }
            )
            self.assertEqual(ok_res.returncode, 0, ok_res.stderr)
            self.assertEqual(
                json.loads(ok_res.stdout),
                {
                    "deleted": [
                        {"notification_id": "msg_j1", "id": "sh_1"},
                        {"notification_id": "msg_j2", "id": "ses_sub_done"},
                    ],
                    "deleted_count": 2,
                },
            )
            with contextlib.closing(sqlite3.connect(db_path)) as check:
                remaining_jobs = [
                    r[0]
                    for r in check.execute(
                        "SELECT notification_id FROM job ORDER BY notification_id"
                    ).fetchall()
                ]
                self.assertEqual(remaining_jobs, ["msg_j3", "msg_j4", "msg_j5"])
                self.assertEqual(
                    check.execute("SELECT * FROM session_v2 ORDER BY id").fetchall(),
                    before_sessions,
                )
                self.assertEqual(
                    check.execute(
                        "SELECT * FROM session_message ORDER BY id"
                    ).fetchall(),
                    before_messages,
                )
                self.assertEqual(
                    check.execute("SELECT * FROM session_part ORDER BY id").fetchall(),
                    before_parts,
                )

    def test_worker_reply_bounds_stdout_and_stderr(self):
        for stream in ("stdout", "stderr"):
            with self.subTest(stream=stream):
                command = [
                    sys.executable,
                    "-I",
                    "-S",
                    "-B",
                    "-c",
                    f"import sys; sys.stdin.read(); sys.{stream}.write('x' * {jobs.WORKER_LIMIT + 1})",
                ]
                with self.assertRaisesRegex(jobs.JobsError, "too large"):
                    jobs._worker_reply(command, {}, {})


class InterruptedRepairJobsHostTests(unittest.TestCase):
    def _patch_host_stopped(
        self,
        stack,
        ws_path,
        data,
        mountpoint,
        *,
        info=_UNSET,
        vol_result=_UNSET,
        controller_running=False,
        stop_token="0" * 32,
        uncertain=False,
        unchanged=True,
        fallback_env=None,
    ):
        env = fallback_env or {"PATH": "/usr/bin:/bin", "HOME": "/home/tester"}
        stack.enter_context(
            patch.object(box, "find_workspace", return_value=(ws_path, data))
        )
        stack.enter_context(
            patch.object(box, "_stop_guard_binding", return_value=((), None))
        )
        stack.enter_context(
            patch.object(box, "maintenance_host_env", return_value=dict(env))
        )
        stack.enter_context(
            patch.object(
                box,
                "inspect_owned",
                return_value=_stopped_info(mountpoint) if info is _UNSET else info,
            )
        )
        stack.enter_context(
            patch.object(
                box,
                "podman",
                return_value=_volume_inspect_result(mountpoint)
                if vol_result is _UNSET
                else vol_result,
            )
        )
        stack.enter_context(
            patch.object(box, "workspace_lock", return_value=contextlib.nullcontext())
        )
        stack.enter_context(
            patch.object(
                repair.workspace_service,
                "controller_running",
                return_value=controller_running,
            )
        )
        stack.enter_context(
            patch.object(
                repair.workspace_control,
                "disposal_observation",
                return_value=(stop_token, uncertain),
            )
        )
        stack.enter_context(
            patch.object(repair.workspace_control, "unchanged", return_value=unchanged)
        )
        stack.enter_context(
            patch.object(
                repair.workspace_control,
                "admission",
                return_value=contextlib.nullcontext(),
            )
        )

    def test_verify_stopped_state_refuses_running_missing_bad_mounts_volume_and_token(
        self,
    ):
        data = _base_workspace_data()
        with tempfile.TemporaryDirectory() as tmp:
            ws_path = Path(tmp) / "workspace.json"
            mp = Path(tmp) / "vol"
            mp.mkdir()
            cases = (
                ("missing-container", {"info": None}, "does not exist"),
                (
                    "running-without-controller",
                    {"info": _stopped_info(mp, running=True)},
                    "running without a verified private owner",
                ),
                (
                    "bad-mounts",
                    {"info": {**_stopped_info(mp), "Mounts": []}},
                    "registered mounts",
                ),
                (
                    "volume-label-mismatch",
                    {"vol_result": _volume_inspect_result(mp, label_id="wrong")},
                    "ownership or mountpoint",
                ),
                (
                    "volume-mountpoint-mismatch",
                    {"vol_result": _volume_inspect_result(Path(tmp) / "other")},
                    "ownership or mountpoint",
                ),
                (
                    "volume-inspect-failed",
                    {"vol_result": _volume_inspect_result(mp, returncode=1)},
                    "could not be inspected",
                ),
                (
                    "volume-nonempty-options",
                    {"vol_result": _volume_inspect_result(mp, options={"o": "bind"})},
                    "ownership or mountpoint",
                ),
                (
                    "controller-running",
                    {"controller_running": True},
                    "controller is running",
                ),
                (
                    "uncertain-stop",
                    {"uncertain": True},
                    "shutdown state could not be verified",
                ),
            )
            for label, kwargs, pattern in cases:
                with self.subTest(case=label), contextlib.ExitStack() as stack:
                    self._patch_host_stopped(stack, ws_path, data, mp, **kwargs)
                    with self.assertRaisesRegex(jobs.JobsError, pattern):
                        jobs.inspect_stopped_jobs(box, ws_path, data)

            # Stop token or container ID changing between inspect and delete refuses!
            binding = jobs.StoppedBinding(
                container_id=_CONTAINER_ID,
                mountpoint=str(mp),
                stop_token="0" * 32,
                directory="/demo",
            )
            selected = [{"notification_id": "msg_1", "id": "sh_1", "kind": "shell"}]
            for label, kwargs, pattern in (
                (
                    "stop-token-changed",
                    {"stop_token": "1" * 32},
                    "stop state changed",
                ),
                (
                    "unchanged-false",
                    {"unchanged": False},
                    "stop state changed",
                ),
                (
                    "container-changed",
                    {"info": _stopped_info(mp, container_id="b" * 64)},
                    "container identity changed",
                ),
            ):
                with self.subTest(case=label), contextlib.ExitStack() as stack:
                    self._patch_host_stopped(stack, ws_path, data, mp, **kwargs)
                    with self.assertRaisesRegex(jobs.JobsError, pattern):
                        jobs.delete_stopped_jobs(box, ws_path, data, binding, selected)

    def test_interactive_stopped_flow_clear_subset_cancel_and_clear_all(self):
        now_ms = 1_750_000_000_000
        data = _base_workspace_data()
        with tempfile.TemporaryDirectory() as tmp:
            ws_path = Path(tmp) / "workspace.json"
            mp = Path(tmp) / "vol"
            mp.mkdir()
            db_path, conn = _create_volume_db(mp)
            conn.execute(
                "INSERT INTO session_v2 (id, project_id, directory, title) "
                "VALUES ('ses_parent', 'p', '/demo', 'Main')"
            )
            conn.execute(
                "INSERT INTO session_v2 (id, project_id, parent_id, directory) "
                "VALUES ('ses_done_child', 'p', 'ses_parent', '/demo')"
            )
            conn.execute(
                "INSERT INTO session_message (id, session_id, type, seq, time_created, data) "
                "VALUES ('msg_c1', 'ses_done_child', 'assistant', 1, ?, ?)",
                (
                    now_ms,
                    json.dumps({"time": {"created": now_ms, "completed": now_ms + 1}}),
                ),
            )
            conn.executemany(
                "INSERT INTO job (notification_id, id, session_id, child_session_id, "
                "kind, status, recovery, time_created, time_updated) "
                "VALUES (?, ?, ?, ?, ?, 'running', '{}', ?, ?)",
                [
                    (
                        "msg_j1",
                        "sh_1",
                        "ses_parent",
                        None,
                        "shell",
                        now_ms - 3600_000,
                        now_ms,
                    ),
                    (
                        "msg_j2",
                        "ses_done_child",
                        "ses_parent",
                        "ses_done_child",
                        "subagent",
                        now_ms - 120_000,
                        now_ms,
                    ),
                    (
                        "msg_j3",
                        "sh_3",
                        "ses_parent",
                        None,
                        "shell",
                        now_ms - 5_000,
                        now_ms,
                    ),
                ],
            )
            conn.commit()
            conn.close()

            def fake_unshare(_box, settings, _env):
                res = _run_worker(settings)
                if res.returncode != 0:
                    raise jobs.JobsError("worker failed")
                return json.loads(res.stdout)

            # Sequence: invalid command -> clear 1,2 with wrong confirm -> clear 1,2 with exact 'clear 2' -> clear all + 'clear 1'.
            prompts = [
                "bogus",
                "clear 1,2",
                "clear 1",  # wrong count -> cancels!
                "clear 1,2",
                "clear 2",  # exact confirm -> deletes 2 rows!
                "clear all",
                "clear 1",  # deletes final row!
            ]
            out = StringIO()
            with contextlib.ExitStack() as stack:
                self._patch_host_stopped(stack, ws_path, data, mp)
                stack.enter_context(
                    patch.object(jobs, "_run_unshare_worker", side_effect=fake_unshare)
                )
                stack.enter_context(patch.object(jobs, "_close_on_suspend"))
                stack.enter_context(
                    patch.object(jobs, "_prompt_stopped", side_effect=prompts)
                )
                stack.enter_context(contextlib.redirect_stdout(out))
                rc = jobs.guide_stopped(box, ws_path, data, now_ms=now_ms)

            self.assertEqual(rc, 0)
            text = out.getvalue()
            self.assertIn(
                "Orphaned background job rows in stopped workspace (3):", text
            )
            self.assertIn("'no partial reply': the subagent finished", text)
            self.assertIn("Unknown action.", text)
            self.assertIn("Clear cancelled. No job rows were deleted.", text)
            self.assertIn("Cleared 2 orphaned job row(s).", text)
            self.assertIn("Cleared 1 orphaned job row(s).", text)
            self.assertIn("Cleared 3 orphaned background job row(s).", text)
            self.assertIn(f"oc-box sync --workspace {_WORKSPACE_ID}", text)
            with contextlib.closing(sqlite3.connect(db_path)) as check:
                self.assertEqual(
                    check.execute("SELECT count(*) FROM job").fetchone()[0], 0
                )
                self.assertEqual(
                    check.execute("SELECT count(*) FROM session_v2").fetchone()[0], 2
                )
                self.assertEqual(
                    check.execute("SELECT count(*) FROM session_message").fetchone()[0],
                    1,
                )

    def test_guide_stopped_empty_unsupported_unfinished_and_quit_paths(self):
        data = _base_workspace_data()
        with tempfile.TemporaryDirectory() as tmp:
            ws_path = Path(tmp) / "workspace.json"
            mp = Path(tmp) / "vol"
            mp.mkdir()

            # 1. Unsupported (no job table) -> exit 0.
            out = StringIO()
            with contextlib.ExitStack() as stack:
                self._patch_host_stopped(stack, ws_path, data, mp)
                stack.enter_context(
                    patch.object(
                        jobs,
                        "_run_unshare_worker",
                        return_value={
                            "supported": False,
                            "rows": [],
                            "unfinished_subagents": 0,
                        },
                    )
                )
                stack.enter_context(contextlib.redirect_stdout(out))
                rc = jobs.guide_stopped(box, ws_path, data)
            self.assertEqual(rc, 0)
            self.assertIn("does not use a persistent job table", out.getvalue())

            # 2. No orphans, 0 unfinished -> exit 0.
            out = StringIO()
            with contextlib.ExitStack() as stack:
                self._patch_host_stopped(stack, ws_path, data, mp)
                stack.enter_context(
                    patch.object(
                        jobs,
                        "_run_unshare_worker",
                        return_value={
                            "supported": True,
                            "rows": [],
                            "unfinished_subagents": 0,
                        },
                    )
                )
                stack.enter_context(contextlib.redirect_stdout(out))
                rc = jobs.guide_stopped(box, ws_path, data)
            self.assertEqual(rc, 0)
            self.assertIn(
                "No orphaned background job rows were verified while stopped.",
                out.getvalue(),
            )

            # 3. No orphans, 2 unfinished subagents -> advise guide/discard, exit 0.
            out = StringIO()
            with contextlib.ExitStack() as stack:
                self._patch_host_stopped(stack, ws_path, data, mp)
                stack.enter_context(
                    patch.object(
                        jobs,
                        "_run_unshare_worker",
                        return_value={
                            "supported": True,
                            "rows": [],
                            "unfinished_subagents": 2,
                        },
                    )
                )
                stack.enter_context(contextlib.redirect_stdout(out))
                rc = jobs.guide_stopped(box, ws_path, data)
            self.assertEqual(rc, 0)
            self.assertIn("2 unfinished subagent session(s)", out.getvalue())
            self.assertIn("guide", out.getvalue())
            self.assertIn("discard", out.getvalue())

            # 4. Quit with pending rows -> exit 1, deletes nothing.
            out = StringIO()
            with contextlib.ExitStack() as stack:
                self._patch_host_stopped(stack, ws_path, data, mp)
                stack.enter_context(
                    patch.object(
                        jobs,
                        "_run_unshare_worker",
                        return_value={
                            "supported": True,
                            "rows": [
                                {
                                    "notification_id": "msg_q1",
                                    "id": "sh_q1",
                                    "session_id": "ses_p1",
                                    "child_session_id": None,
                                    "kind": "shell",
                                    "state": "stopped",
                                    "time_created": 1000,
                                    "directory": "/demo",
                                    "other_worktree": False,
                                    "parent_title": None,
                                    "title": None,
                                }
                            ],
                            "unfinished_subagents": 0,
                        },
                    )
                )
                stack.enter_context(patch.object(jobs, "_close_on_suspend"))
                stack.enter_context(
                    patch.object(jobs, "_prompt_stopped", side_effect=["quit"])
                )
                stack.enter_context(contextlib.redirect_stdout(out))
                rc = jobs.guide_stopped(box, ws_path, data)
            self.assertEqual(rc, 1)
            self.assertIn("No job rows were deleted.", out.getvalue())

    def test_guide_dispatches_stopped_with_pinned_device_env_and_running_orphan_hint(
        self,
    ):
        clean_env = {"PATH": "/usr/bin:/bin", "HOME": "/home/tester"}
        pinned_env = {"PATH": "/usr/bin:/bin", "HOME": "/home/tester", "X_DEV": "1"}

        # 1. Stopped workspace with devices dispatches to guide_stopped with pinned engine_env.
        with tempfile.TemporaryDirectory() as tmp:
            ws_path = Path(tmp) / "workspace.json"
            data = _base_workspace_data(devices=["/dev/kvm:rw"])
            args = Mock(project="/demo", workspace=None)
            with contextlib.ExitStack() as stack:
                stack.enter_context(
                    patch.dict(repair.os.environ, clean_env, clear=True)
                )
                stack.enter_context(
                    patch.object(repair.os, "geteuid", return_value=1000)
                )
                stack.enter_context(
                    patch.object(repair.os.path, "lexists", return_value=False)
                )
                stack.enter_context(
                    patch.object(repair.sys.stdin, "isatty", return_value=True)
                )
                stack.enter_context(
                    patch.object(repair.sys.stdout, "isatty", return_value=True)
                )
                stack.enter_context(patch.object(repair, "_require_foreground"))
                stack.enter_context(
                    patch.object(box, "find_workspace", return_value=(ws_path, data))
                )
                stack.enter_context(
                    patch.object(
                        box,
                        "_ordinary_workspace_route",
                        return_value=contextlib.nullcontext(lambda: None),
                    )
                )
                stack.enter_context(
                    patch.object(box, "_stop_guard_binding", return_value=((), None))
                )
                stack.enter_context(
                    patch.object(
                        box.runtime_safeguard,
                        "client_engine",
                        return_value=dict(pinned_env),
                    )
                )
                stack.enter_context(
                    patch.object(
                        repair.workspace_service,
                        "controller_running",
                        return_value=False,
                    )
                )
                guide_stopped = stack.enter_context(
                    patch.object(jobs, "guide_stopped", return_value=0)
                )
                rc = repair.guide(box, args)
            self.assertEqual(rc, 0)
            guide_stopped.assert_called_once_with(
                box, ws_path, data, engine_env=pinned_env
            )

        # 2. Running workspace with orphan_job_count > 0 prints stopped-cleanup hint!
        with tempfile.TemporaryDirectory() as tmp:
            ws_path = Path(tmp) / "workspace.json"
            data = _base_workspace_data()
            args = Mock(project="/demo", workspace=None)
            attached = repair.workspace_service.AttachedControl(
                {"url": "http://127.0.0.1:12345", "password": "synthetic"},
                Mock(fileno=Mock(return_value=99)),
                1234,
            )
            running_info = _stopped_info(Path(tmp) / "vol", running=True)
            out = StringIO()
            with contextlib.ExitStack() as stack:
                stack.enter_context(contextlib.redirect_stdout(out))
                stack.enter_context(
                    patch.dict(repair.os.environ, clean_env, clear=True)
                )
                stack.enter_context(
                    patch.object(repair.os, "geteuid", return_value=1000)
                )
                stack.enter_context(
                    patch.object(repair.os.path, "lexists", return_value=False)
                )
                stack.enter_context(
                    patch.object(repair.sys.stdin, "isatty", return_value=True)
                )
                stack.enter_context(
                    patch.object(repair.sys.stdout, "isatty", return_value=True)
                )
                stack.enter_context(patch.object(repair, "_require_foreground"))
                stack.enter_context(
                    patch.object(box, "find_workspace", return_value=(ws_path, data))
                )
                stack.enter_context(
                    patch.object(
                        box,
                        "_ordinary_workspace_route",
                        return_value=contextlib.nullcontext(lambda: None),
                    )
                )
                stack.enter_context(
                    patch.object(box, "_stop_guard_binding", return_value=((), None))
                )
                stack.enter_context(
                    patch.object(
                        box, "maintenance_host_env", return_value=dict(clean_env)
                    )
                )
                stack.enter_context(
                    patch.object(box, "inspect_owned", return_value=running_info)
                )
                stack.enter_context(
                    patch.object(
                        repair.workspace_control,
                        "disposal_observation",
                        return_value=("0" * 32, False),
                    )
                )
                stack.enter_context(
                    patch.object(
                        repair.workspace_control, "unchanged", return_value=True
                    )
                )
                stack.enter_context(
                    patch.object(
                        repair.workspace_service,
                        "controller_running",
                        return_value=True,
                    )
                )
                stack.enter_context(
                    patch.object(
                        repair.workspace_service,
                        "_attach_control",
                        return_value=contextlib.nullcontext(attached),
                    )
                )
                stack.enter_context(
                    patch.object(repair.Owner, "lease_ok", return_value=None)
                )
                stack.enter_context(
                    patch.object(
                        repair.Owner,
                        "worker",
                        side_effect=[
                            {"pid": 42, "active": [], "check": "verified"},
                            {"rows": [], "orphan_job_count": 4},
                            {"pid": 42, "active": [], "check": "verified"},
                        ],
                    )
                )
                rc = repair.guide(box, args)
            self.assertEqual(rc, 0)
            text = out.getvalue()
            self.assertIn("No eligible interrupted subagent runs", text)
            self.assertIn("4 running shell or settled-subagent job row(s)", text)
            self.assertIn(
                f"oc-box sync --repair-interrupted --workspace {_WORKSPACE_ID}",
                text,
            )

    def test_pinned_device_env_flows_through_inspect_volume_and_unshare(self):
        pinned_env = {"PATH": "/usr/bin:/bin", "HOME": "/home/tester", "X_DEV": "1"}
        data = _base_workspace_data(devices=["/dev/kvm:rw"])
        with tempfile.TemporaryDirectory() as tmp:
            ws_path = Path(tmp) / "workspace.json"
            mp = Path(tmp) / "vol"
            mp.mkdir()
            seen_envs = []

            def capture_inspect(*_args, env=None, **_kwargs):
                seen_envs.append(("inspect", dict(env)))
                return _stopped_info(mp)

            def capture_podman(*_args, env=None, **_kwargs):
                seen_envs.append(("volume", dict(env)))
                return _volume_inspect_result(mp)

            def capture_unshare(_box, settings, env):
                seen_envs.append(("unshare", dict(env)))
                self.assertEqual(settings["action"], "inspect")
                return {"supported": True, "rows": [], "unfinished_subagents": 0}

            with contextlib.ExitStack() as stack:
                self._patch_host_stopped(stack, ws_path, data, mp)
                stack.enter_context(
                    patch.object(box, "inspect_owned", side_effect=capture_inspect)
                )
                stack.enter_context(
                    patch.object(box, "podman", side_effect=capture_podman)
                )
                stack.enter_context(
                    patch.object(
                        jobs, "_run_unshare_worker", side_effect=capture_unshare
                    )
                )
                binding, result = jobs.inspect_stopped_jobs(
                    box, ws_path, data, engine_env=pinned_env
                )
            self.assertEqual(binding.mountpoint, str(mp))
            self.assertTrue(result["supported"])
            self.assertEqual(
                [stage for stage, _ in seen_envs],
                ["inspect", "volume", "unshare", "inspect", "volume"],
            )
            self.assertTrue(all(env == pinned_env for _, env in seen_envs))

    def test_flat_install_imports_interrupted_repair_and_jobs_module(self):
        app = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as root:
            target = Path(root)
            for name in installation.RUNTIME_FILES:
                if name.endswith(".py"):
                    (target / name).write_bytes(
                        installation.source_file(app, name).read_bytes()
                    )
            output = subprocess.run(
                [
                    sys.executable,
                    "-IB",
                    "-c",
                    "import sys; sys.path.insert(0, sys.argv[1]); "
                    "import interrupted_repair, interrupted_repair_jobs; "
                    "assert interrupted_repair.interrupted_repair_jobs is interrupted_repair_jobs; "
                    "assert callable(interrupted_repair_jobs.guide_stopped)",
                    str(target),
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(output.returncode, 0, output.stderr)

    def test_unresolvable_subagent_child_fails_closed_and_mixed_case_trigger_refuses(
        self,
    ):
        with contextlib.closing(sqlite3.connect(":memory:")) as db:
            _make_full_schema(db)
            db.execute(
                "INSERT INTO session_v2 (id, parent_id, directory, title) "
                "VALUES ('ses_root', NULL, '/demo', 'Root')"
            )
            # Subagent row with NULL child_session_id, non-ses job id, and malformed recovery:
            # must fail closed (excluded from stopped deletion AND observer orphan count).
            db.execute(
                "INSERT INTO job (notification_id, id, session_id, child_session_id, "
                "kind, title, status, recovery, time_created, time_updated) VALUES ("
                "'msg_unres', 'job_not_ses', 'ses_root', NULL, 'subagent', "
                "'Unresolvable', 'running', '{not-json', 1700000000000, 1700000000000)"
            )
            db.commit()
            res = jobs._inspect_db_connection(db, "/demo")
            self.assertEqual(res["rows"], [])
            with self.assertRaises(jobs._Refusal) as exc:
                jobs._delete_db_connection(
                    db,
                    [
                        {
                            "notification_id": "msg_unres",
                            "id": "job_not_ses",
                            "kind": "subagent",
                        }
                    ],
                )
            self.assertEqual(str(exc.exception), "targets-changed")

            caps = observer._probe_schema(db)
            db.set_authorizer(observer._authorizer(sqlite3))
            self.assertEqual(observer._orphan_job_count(db, caps), 0)

        # Mixed-case trigger target ON JOB must be rejected by trigger precheck.
        with contextlib.closing(sqlite3.connect(":memory:")) as trig_db:
            _make_full_schema(trig_db)
            trig_db.execute(
                "CREATE TRIGGER trig_mixed AFTER DELETE ON JOB BEGIN SELECT 1; END"
            )
            trig_db.commit()
            with self.assertRaises(jobs._Refusal) as trig_exc:
                jobs._probe_job_schema(trig_db, check_triggers=True)
            self.assertEqual(str(trig_exc.exception), "job-schema")


class ObserverOrphanJobCountTests(unittest.TestCase):
    def test_observer_orphan_job_count_and_absent_job_table(self):
        # 1. Absent job table -> job_table=False, rows=[], orphan_job_count=0.
        with contextlib.closing(sqlite3.connect(":memory:")) as db:
            _make_full_schema(db, include_job=False, include_parts=False)
            caps = observer._probe_schema(db)
            self.assertFalse(caps.job_table)
            db.set_authorizer(observer._authorizer(sqlite3))
            try:
                self.assertEqual(observer._rows(db, Path("/demo"), None, caps), [])
                self.assertEqual(observer._orphan_job_count(db, caps), 0)
            finally:
                db.set_authorizer(lambda *_: sqlite3.SQLITE_OK)

        # 2. Running shell + settled/missing-child subagent counted; unfinished excluded; malformed recovery safe.
        with contextlib.closing(sqlite3.connect(":memory:")) as db:
            _make_full_schema(db, include_job=True, include_parts=False)
            caps = observer._probe_schema(db)
            self.assertTrue(caps.job_table)
            db.execute(
                "INSERT INTO session_v2 (id, project_id, directory) VALUES ('ses_p', 'p', '/demo')"
            )
            db.execute(
                "INSERT INTO session_v2 (id, project_id, parent_id, directory) "
                "VALUES ('ses_settled', 'p', 'ses_p', '/demo')"
            )
            db.execute(
                "INSERT INTO session_message (id, session_id, type, seq, time_created, data) "
                "VALUES ('msg_1', 'ses_settled', 'assistant', 1, 10, "
                '\'{"time":{"created":10,"completed":11}}\')'
            )
            db.execute(
                "INSERT INTO session_v2 (id, project_id, parent_id, directory) "
                "VALUES ('ses_unfinished', 'p', 'ses_p', '/demo')"
            )
            db.execute(
                "INSERT INTO session_message (id, session_id, type, seq, time_created, data) "
                "VALUES ('msg_2', 'ses_unfinished', 'assistant', 1, 10, "
                '\'{"time":{"created":10}}\')'
            )
            db.executemany(
                "INSERT INTO job (notification_id, id, session_id, child_session_id, "
                "kind, status, recovery, time_created, time_updated) "
                "VALUES (?, ?, 'ses_p', ?, ?, ?, ?, 1, 1)",
                [
                    ("msg_sh1", "sh_1", None, "shell", "running", "not-json"),
                    ("msg_sh2", "sh_2", None, "shell", "completed", "{}"),
                    (
                        "msg_sub1",
                        "ses_settled",
                        "ses_settled",
                        "subagent",
                        "running",
                        '{"childSessionID":"ses_settled"}',
                    ),
                    (
                        "msg_sub2",
                        "ses_missing",
                        "ses_missing",
                        "subagent",
                        "running",
                        "{}",
                    ),
                    (
                        "msg_sub3",
                        "ses_unfinished",
                        "ses_unfinished",
                        "subagent",
                        "running",
                        '{"childSessionID":"ses_unfinished"}',
                    ),
                ],
            )
            db.set_authorizer(observer._authorizer(sqlite3))
            try:
                # 1 running shell + 1 settled subagent + 1 missing-child subagent = 3.
                self.assertEqual(observer._orphan_job_count(db, caps), 3)
                shells, children = observer._orphan_job_breakdown(db, caps)
                self.assertEqual(
                    (shells, sorted(children)), (1, ["ses_missing", "ses_settled"])
                )
            finally:
                db.set_authorizer(lambda *_: sqlite3.SQLITE_OK)

        # 3. repair._rows accepts optional orphan_job_count & orphan_shell_count and rejects invalid types.
        counts = {"rows": [], "orphan_job_count": 3, "orphan_shell_count": 1}
        self.assertEqual(
            repair._rows({**counts, "orphan_children": ["ses_a", "ses_b"]}), {}
        )
        for children in (None, "ses_a", ["not a session"], ["ses_a"] * 3):
            with self.subTest(children=children), self.assertRaises(repair.Unverified):
                repair._rows({**counts, "orphan_children": children})
        with self.assertRaises(repair.Unverified):
            repair._rows({"rows": [], "orphan_job_count": 1, "orphan_children": []})
        self.assertEqual(repair._rows({"rows": [], "orphan_job_count": 3}), {})
        self.assertEqual(
            repair._rows({"rows": [], "orphan_job_count": 3, "orphan_shell_count": 1}),
            {},
        )
        self.assertEqual(
            repair._orphan_job_count({"rows": [], "orphan_job_count": 3}), 3
        )
        self.assertEqual(
            repair._orphan_shell_count(
                {"rows": [], "orphan_job_count": 3, "orphan_shell_count": 1}
            ),
            1,
        )
        self.assertEqual(repair._orphan_job_count({"rows": []}), 0)
        for bad in (-1, 10001, "3", True, None):
            with self.subTest(bad=bad), self.assertRaises(repair.Unverified):
                repair._rows({"rows": [], "orphan_job_count": bad})
            with self.subTest(bad_shell=bad), self.assertRaises(repair.Unverified):
                repair._rows(
                    {"rows": [], "orphan_job_count": 3, "orphan_shell_count": bad}
                )
        with self.assertRaises(repair.Unverified):
            repair._rows({"rows": [], "orphan_job_count": 1, "orphan_shell_count": 2})
        with self.assertRaises(repair.Unverified):
            repair._rows({"rows": [], "orphan_shell_count": 1})

    def test_inspect_counts_jobless_unfinished_leaf_subagents_without_double_counting(
        self,
    ):
        with tempfile.TemporaryDirectory() as tmp:
            _, conn = _create_volume_db(tmp)
            now_ms = 1_750_000_000_000
            conn.executemany(
                "INSERT INTO session_v2 (id, project_id, parent_id, directory, agent, time_archived, revert) "
                "VALUES (?, 'p', ?, '/demo', ?, ?, NULL)",
                [
                    ("ses_parent", None, "build", None),
                    ("ses_job_unfin", "ses_parent", "general", None),
                    ("ses_rec_only", "ses_parent", "general", None),
                    ("ses_jobless_1", "ses_parent", "general", None),
                    ("ses_jobless_2", "ses_parent", "explore", None),
                    ("ses_malformed_json", "ses_parent", "general", None),
                    ("ses_scalar_json", "ses_parent", "general", None),
                    ("ses_archived", "ses_parent", "general", now_ms),
                    ("ses_nonleaf", "ses_parent", "general", None),
                    ("ses_grandchild", "ses_nonleaf", "general", None),
                    ("ses_settled", "ses_parent", "general", None),
                ],
            )
            conn.executemany(
                "INSERT INTO session_message (id, session_id, type, seq, time_created, data) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                [
                    (
                        "msg_u0",
                        "ses_job_unfin",
                        "assistant",
                        1,
                        now_ms,
                        '{"time":{"created":1}}',
                    ),
                    (
                        "msg_ur",
                        "ses_rec_only",
                        "assistant",
                        1,
                        now_ms,
                        '{"time":{"created":1}}',
                    ),
                    (
                        "msg_u1",
                        "ses_jobless_1",
                        "assistant",
                        1,
                        now_ms,
                        '{"time":{"created":1}}',
                    ),
                    (
                        "msg_u2",
                        "ses_jobless_2",
                        "assistant",
                        1,
                        now_ms,
                        '{"time":{"created":1}}',
                    ),
                    (
                        "msg_um",
                        "ses_malformed_json",
                        "assistant",
                        1,
                        now_ms,
                        "{not-json",
                    ),
                    ("msg_us", "ses_scalar_json", "assistant", 1, now_ms, "123"),
                    (
                        "msg_ua",
                        "ses_archived",
                        "assistant",
                        1,
                        now_ms,
                        '{"time":{"created":1}}',
                    ),
                    (
                        "msg_un",
                        "ses_nonleaf",
                        "assistant",
                        1,
                        now_ms,
                        '{"time":{"created":1}}',
                    ),
                    (
                        "msg_ug",
                        "ses_grandchild",
                        "assistant",
                        1,
                        now_ms,
                        '{"time":{"created":1}}',
                    ),
                    (
                        "msg_s1",
                        "ses_settled",
                        "assistant",
                        1,
                        now_ms,
                        '{"time":{"created":1,"completed":2}}',
                    ),
                ],
            )
            conn.executemany(
                "INSERT INTO job (notification_id, id, session_id, child_session_id, "
                "kind, title, status, recovery, time_created, time_updated) "
                "VALUES (?, ?, 'ses_parent', ?, 'subagent', 't', 'running', ?, ?, ?)",
                [
                    (
                        "msg_j1",
                        "ses_job_unfin",
                        "ses_job_unfin",
                        '{"childSessionID":"ses_job_unfin"}',
                        now_ms,
                        now_ms,
                    ),
                    (
                        "msg_j2",
                        "job_rec_only",
                        None,
                        '{"childSessionID":"ses_rec_only"}',
                        now_ms,
                        now_ms,
                    ),
                ],
            )
            conn.commit()
            conn.close()

            res = _run_worker(
                {"action": "inspect", "mountpoint": tmp, "directory": "/demo"}
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            reply = json.loads(res.stdout)
            self.assertTrue(reply["supported"])
            self.assertEqual(reply["rows"], [])
            # Two job-backed children and three jobless leaves, including a grandchild.
            self.assertEqual(reply["unfinished_subagents"], 5)

    def test_auto_clear_stopped_orphaned_jobs_clears_only_dead_rows_and_fails_closed(
        self,
    ):
        data = {
            "id": _WORKSPACE_ID,
            "project": "/demo",
            "home": "/home/demo",
            "home_volume": "home-demo",
            "opencode_version": "2.5.1",
            "ready": True,
        }
        ws_path = Path("/tmp/ws/workspace.json")
        binding = jobs.StoppedBinding(_CONTAINER_ID, "/mnt/home", "tok", "/demo")
        dead_rows = [
            {
                "notification_id": "msg_1",
                "id": "sh_1",
                "session_id": "ses_parent",
                "kind": "shell",
                "state": "stopped",
            },
            {
                "notification_id": "msg_2",
                "id": "ses_s1",
                "session_id": "ses_parent",
                "kind": "subagent",
                "state": "settled",
            },
        ]

        # 1. Clears verified dead rows and reports ok=True, remaining_orphans=0.
        with (
            patch.object(jobs, "_auto_clear_host_eligible", return_value=True),
            patch.object(box, "_stop_guard_binding", return_value=((), None)),
            patch.object(
                jobs,
                "inspect_stopped_jobs",
                return_value=(
                    binding,
                    {"supported": True, "rows": dead_rows, "unfinished_subagents": 2},
                ),
            ),
            patch.object(
                jobs,
                "delete_stopped_jobs",
                return_value={"deleted": [], "deleted_count": 2},
            ) as mock_del,
        ):
            res = jobs.auto_clear_stopped_orphaned_jobs(box, ws_path, data)
        self.assertEqual(
            res,
            {
                "attempted": True,
                "cleared": 2,
                "remaining_orphans": 0,
                "unfinished_subagents": 2,
                "ok": True,
            },
        )
        mock_del.assert_called_once()

        # 2. Zero dead rows -> does not call delete_stopped_jobs, reports ok=True.
        with (
            patch.object(jobs, "_auto_clear_host_eligible", return_value=True),
            patch.object(box, "_stop_guard_binding", return_value=((), None)),
            patch.object(
                jobs,
                "inspect_stopped_jobs",
                return_value=(
                    binding,
                    {"supported": True, "rows": [], "unfinished_subagents": 4},
                ),
            ),
            patch.object(jobs, "delete_stopped_jobs") as mock_del,
        ):
            res2 = jobs.auto_clear_stopped_orphaned_jobs(box, ws_path, data)
        self.assertEqual(res2["cleared"], 0)
        self.assertEqual(res2["remaining_orphans"], 0)
        self.assertTrue(res2["ok"])
        mock_del.assert_not_called()

        # 3. Refusal or ineligible host/workspace fails closed and never raises.
        with (
            patch.object(jobs, "_auto_clear_host_eligible", return_value=True),
            patch.object(box, "_stop_guard_binding", return_value=((), None)),
            patch.object(
                jobs, "inspect_stopped_jobs", side_effect=jobs.JobsError("busy")
            ),
        ):
            res3 = jobs.auto_clear_stopped_orphaned_jobs(box, ws_path, data)
        self.assertFalse(res3["ok"])
        self.assertEqual(res3["cleared"], 0)

        with patch.object(jobs, "_auto_clear_host_eligible", return_value=False):
            res4 = jobs.auto_clear_stopped_orphaned_jobs(box, ws_path, data)
        self.assertFalse(res4["attempted"])
        self.assertFalse(res4["ok"])

        for bad_data in (
            {**data, "restore_incomplete": True},
            {**data, "slot_volume": "slot"},
            {**data, "opencode_version": "1.2.3"},
        ):
            with patch.object(jobs, "_auto_clear_host_eligible", return_value=True):
                res_bad = jobs.auto_clear_stopped_orphaned_jobs(box, ws_path, bad_data)
            self.assertFalse(res_bad["attempted"])

        # 4. Real workspace_lock(path) re-entrancy test: lock_held=True MUST succeed while
        #    holding the real fcntl.flock workspace_lock(ws_path), and fail closed if unlocked!
        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp, 0o700)
            real_ws = Path(tmp) / "workspace.json"
            real_ws.write_text("{}", encoding="utf-8")
            os.chmod(real_ws, 0o600)
            repair.workspace_control.capture(real_ws)
            with (
                patch.object(jobs, "_auto_clear_host_eligible", return_value=True),
                patch.object(box, "_stop_guard_binding", return_value=((), None)),
                patch.object(jobs, "_verify_stopped_state", return_value=binding),
                patch.object(
                    jobs,
                    "_run_unshare_worker",
                    side_effect=[
                        {
                            "supported": True,
                            "rows": dead_rows,
                            "unfinished_subagents": 0,
                        },
                        {
                            "deleted": [
                                {"notification_id": "msg_1", "id": "sh_1"},
                                {"notification_id": "msg_2", "id": "ses_s1"},
                            ],
                            "deleted_count": 2,
                        },
                    ],
                ),
            ):
                # Unlocked with lock_held=True MUST refuse fail-closed (never calls worker!).
                res_unlocked = jobs.auto_clear_stopped_orphaned_jobs(
                    box, real_ws, data, lock_held=True
                )
                self.assertFalse(res_unlocked["ok"])
                self.assertEqual(res_unlocked["cleared"], 0)

                # Locked with real box.workspace_lock(real_ws) + lock_held=True MUST succeed!
                with box.workspace_lock(real_ws):
                    res_locked = jobs.auto_clear_stopped_orphaned_jobs(
                        box, real_ws, data, lock_held=True
                    )
                self.assertTrue(res_locked["ok"])
                self.assertEqual(res_locked["cleared"], 2)
                self.assertEqual(res_locked["remaining_orphans"], 0)

    def test_maybe_auto_clear_stopped_orphaned_jobs_gates_and_reporting(self):
        data = {
            "id": _WORKSPACE_ID,
            "project": "/demo",
            "home": "/home/demo",
            "home_volume": "home-demo",
            "opencode_version": "2.5.1",
            "ready": True,
        }
        ws_path = Path("/tmp/ws/workspace.json")

        def _owner(*, clients=0, returncode=0, cancelled=0):
            child = type("Child", (), {"returncode": returncode})()
            return type(
                "Owner",
                (),
                {
                    "clients": clients,
                    "child": child,
                    "_exit_jobs_cancelled": cancelled,
                },
            )()

        # Never runs on unsafe reasons, sync --persisted, active safeguard, live clients,
        # nonzero owner exit, KeyboardInterrupt, bool exit_cancelled, or clean 0-job exit.
        for label, report, owner, safeguard_val, err in (
            (
                "cleanup-unverified",
                box.history_recovery.Report(
                    reason="cleanup-unverified", recovery_attempted=True
                ),
                None,
                None,
                None,
            ),
            (
                "destination-unverified",
                box.history_recovery.Report(
                    reason="destination-unverified", recovery_attempted=True
                ),
                None,
                None,
                None,
            ),
            (
                "schema",
                box.history_recovery.Report(reason="schema", recovery_attempted=True),
                None,
                None,
                None,
            ),
            (
                "unsupported-version",
                box.history_recovery.Report(
                    reason="unsupported-version", recovery_attempted=True
                ),
                None,
                None,
                None,
            ),
            (
                "cancelled",
                box.history_recovery.Report(
                    reason="cancelled", recovery_attempted=True
                ),
                None,
                None,
                None,
            ),
            (
                "stop-requested",
                box.history_recovery.Report(
                    reason="stop-requested", recovery_attempted=True
                ),
                None,
                None,
                None,
            ),
            (
                "keyboard-interrupt",
                box.history_recovery.Report(reason="pending"),
                None,
                None,
                KeyboardInterrupt(),
            ),
            (
                "sync-persisted",
                box.history_recovery.Report(
                    manual=True, recovery_attempted=True, reason="pending"
                ),
                None,
                None,
                None,
            ),
            (
                "runtime-safeguard",
                box.history_recovery.Report(reason="pending"),
                None,
                object(),
                None,
            ),
            (
                "attached-client-still-open",
                box.history_recovery.Report(reason="pending"),
                _owner(clients=1, returncode=0, cancelled=1),
                None,
                None,
            ),
            (
                "owner-nonzero-returncode",
                box.history_recovery.Report(reason="pending"),
                _owner(clients=0, returncode=1, cancelled=1),
                None,
                None,
            ),
            (
                "bool-exit-cancelled",
                box.history_recovery.Report(populated=True),
                _owner(clients=0, returncode=0, cancelled=True),
                None,
                None,
            ),
            (
                "clean-zero-job-exit",
                box.history_recovery.Report(populated=True),
                _owner(clients=0, returncode=0, cancelled=0),
                None,
                None,
            ),
        ):
            with (
                self.subTest(label=label),
                patch.object(
                    box.runtime_safeguard, "current", return_value=safeguard_val
                ),
                patch.object(jobs, "auto_clear_stopped_orphaned_jobs") as mock_auto,
            ):
                box._maybe_auto_clear_stopped_orphaned_jobs(
                    ws_path, data, report, version="2.5.1", owner=owner, error=err
                )
            mock_auto.assert_not_called()

        # Runs on recovery/pending/exit-cancelled exits with lock_held=True and records Report fields.
        for label, report, owner in (
            ("pending", box.history_recovery.Report(reason="pending"), None),
            ("recovery", box.history_recovery.Report(recovery_attempted=True), None),
            (
                "exit-cancelled",
                box.history_recovery.Report(populated=True),
                _owner(clients=0, returncode=0, cancelled=1),
            ),
        ):
            with (
                self.subTest(label=label),
                patch.object(box.runtime_safeguard, "current", return_value=None),
                patch.object(
                    jobs,
                    "auto_clear_stopped_orphaned_jobs",
                    return_value={
                        "attempted": True,
                        "cleared": 2,
                        "remaining_orphans": 0,
                        "unfinished_subagents": 0,
                        "ok": True,
                    },
                ) as mock_auto,
            ):
                box._maybe_auto_clear_stopped_orphaned_jobs(
                    ws_path, data, report, version="2.5.1", owner=owner
                )
            mock_auto.assert_called_once()
            self.assertTrue(mock_auto.call_args.kwargs.get("lock_held"))
            self.assertEqual(report.orphaned_jobs_cleared, 2)
            self.assertTrue(report.orphaned_jobs_checked)

        # Non-pending failure outcomes also surface cleared_note so DB deletions are never silent.
        report_fail = box.history_recovery.Report(
            manual=False,
            recovery_attempted=True,
            reason="timeout",
            orphaned_jobs_cleared=1,
            orphaned_jobs_checked=True,
        )
        with (
            patch.object(box.lifecycle_output, "concise", return_value=True),
            patch.object(box.lifecycle_output, "record"),
            patch.object(box.startup_output, "line") as line,
        ):
            box._report_history_result(report_fail, recovered=False, error=None)
        self.assertIn(
            "Cleared 1 orphaned background job row(s) after shutdown.",
            line.call_args.args[0],
        )


if __name__ == "__main__":
    unittest.main()

import contextlib
from http.server import BaseHTTPRequestHandler, HTTPServer
from io import StringIO
import json
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_box import interrupted_repair as repair, oc_box as box
from oc_box import interrupted_repair_observer as observer


_SCHEMA_242 = {
    "session_v2": {
        "TEXT": (
            "id project_id workspace_id parent_id fork_session_id fork_boundary slug "
            "directory path title version share_url summary_diffs metadata revert "
            "permission agent model idle_outcome"
        ),
        "INTEGER": (
            "summary_additions summary_deletions summary_files tokens_input tokens_output "
            "tokens_reasoning tokens_cache_read tokens_cache_write time_created time_updated "
            "time_compacting time_archived time_suspended resume_attempts time_idle time_viewed time_busy"
        ),
        "REAL": "cost",
    },
    "session_message": {
        "TEXT": "id session_id type data",
        "INTEGER": "seq time_created time_updated",
    },
    "session_inbox": {
        "TEXT": "id session_id type payload delivery",
        "INTEGER": "enqueued_seq time_created",
    },
    "job": {
        "TEXT": "notification_id id session_id child_session_id kind title status output error recovery",
        "INTEGER": "time_created time_updated",
    },
}


def _create_schema(db, schema):
    for table, by_type in schema.items():
        primary = "notification_id" if table == "job" else "id"
        columns = [
            f"{name} {kind}" + (" PRIMARY KEY" if name == primary else "")
            for kind, names in by_type.items()
            for name in names.split()
        ]
        db.execute(f"CREATE TABLE {table} ({', '.join(columns)})")


def candidate(
    *,
    session="ses_child",
    parent="ses_parent",
    agent="general",
    message="msg_original",
    job="msg_job",
    created_at=1_700_000_000_000,
):
    return {
        **dict.fromkeys(repair.FLAGS, False),
        **dict.fromkeys(repair.COUNTS, 0),
        "session": session,
        "parent": parent,
        "agent": agent,
        "message": message,
        "tail_message": message,
        "last_kind": "assistant",
        "created_at": created_at,
        "unfinished": True,
        "claim": True,
        "busy": True,
        "job_count": 1,
        "job": job,
        "job_status": "running",
        "job_kind": "subagent",
    }


@contextlib.contextmanager
def _mock_server(
    directory,
    row,
    *,
    version="2.5.1",
    active_sessions=None,
    child_descendants=None,
    delete_status=204,
    post_delete_get_status=404,
    message_pages=1,
    message_pad_bytes=0,
):
    requests = []
    deleted = set()
    message = {"id": row["message"], "type": "assistant", "time": {}}
    sessions = {
        row["parent"]: {
            "id": row["parent"],
            "location": {"directory": directory},
            "time": {"updated": 1},
        },
        row["session"]: {
            "id": row["session"],
            "parentID": row["parent"],
            "agent": row["agent"],
            "location": {"directory": directory},
            "time": {"updated": 1},
        },
    }
    state = {
        "requests": requests,
        "deleted": deleted,
        "message": message,
        "sessions": sessions,
        "active": {} if active_sessions is None else dict(active_sessions),
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def _send_json(self, status, value):
            wire = json.dumps(value).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(wire)))
            self.end_headers()
            self.wfile.write(wire)

        def do_GET(self):
            requests.append(("GET", self.path))
            if self.path == "/api/info":
                self._send_json(200, {"pid": 42, "version": version, "urls": [url]})
            elif self.path == "/api/session/active":
                self._send_json(200, {"data": state["active"]})
            elif self.path.startswith("/api/session?parentID="):
                if child_descendants is not None:
                    self._send_json(200, child_descendants)
                else:
                    self._send_json(
                        200, {"data": [], "cursor": {"previous": None, "next": None}}
                    )
            elif "/message?" in self.path:
                if message_pages > 1:
                    marker = "cursor=page_"
                    page_idx = (
                        int(self.path.split(marker, 1)[1].split("&", 1)[0])
                        if marker in self.path
                        else 0
                    )
                    if page_idx + 1 < message_pages:
                        filler = {
                            "id": f"msg_fill_{page_idx}",
                            "type": "user",
                            "time": {"created": page_idx + 1},
                        }
                        self._send_json(
                            200,
                            {
                                "data": [filler],
                                "cursor": {"next": f"page_{page_idx + 1}"},
                            },
                        )
                        return
                if message_pad_bytes > 0:
                    padded = {
                        "id": "msg_pad_0",
                        "type": "user",
                        "time": {"created": 1},
                        "content": [{"type": "text", "text": "x" * message_pad_bytes}],
                    }
                    self._send_json(200, {"data": [padded, message], "cursor": {}})
                    return
                self._send_json(200, {"data": [message], "cursor": {}})
            elif self.path.endswith("/export"):
                self._send_json(
                    200,
                    {
                        "data": {
                            "info": sessions[row["session"]],
                            "messages": [message],
                        }
                    },
                )
            else:
                ident = self.path.rsplit("/", 1)[-1]
                if ident in deleted:
                    if post_delete_get_status == 404:
                        self._send_json(404, {"_tag": "SessionNotFoundError"})
                    else:
                        self._send_json(
                            post_delete_get_status, {"data": sessions[ident]}
                        )
                    return
                self._send_json(200, {"data": sessions[ident]})

        def do_DELETE(self):
            requests.append(("DELETE", self.path))
            ident = self.path.rsplit("/", 1)[-1]
            deleted.add(ident)
            if delete_status == 204:
                self.send_response(204)
                self.end_headers()
            else:
                self._send_json(delete_status, {"data": True})

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        url = f"http://127.0.0.1:{server.server_port}"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield url, state
        finally:
            server.shutdown()
            thread.join(3)


def _run_probe(directory, payload):
    source = repair._probe_worker_source(box.PACKAGE)
    return subprocess.run(
        [
            sys.executable,
            "-I",
            "-S",
            "-B",
            "-c",
            source,
            "interrupted-repair-probe",
            "/synthetic/opencode",
        ],
        input=json.dumps(payload),
        cwd=directory,
        text=True,
        capture_output=True,
        timeout=10,
    )


class GuidedRepairTest(unittest.TestCase):
    def test_scoped_metadata_distinguishes_pending_removed_job_and_settled_original(
        self,
    ):
        parent = "ses_" + "1" * 26
        child = "ses_" + "2" * 26
        original = "msg_" + "3" * 26
        job = "msg_" + "4" * 26
        idle = "msg_" + "5" * 26
        with contextlib.closing(sqlite3.connect(":memory:")) as db:
            _create_schema(db, _SCHEMA_242)
            capabilities = observer._probe_schema(db)
            self.assertEqual(
                capabilities,
                observer.Capabilities(True, True, True, True, True, title=True),
            )
            db.execute(
                "INSERT INTO session_v2 (id, project_id, directory) VALUES (?, 'p', '/demo')",
                (parent,),
            )
            db.execute(
                "INSERT INTO session_v2 (id, project_id, directory, parent_id, agent, time_suspended, time_busy) "
                "VALUES (?, 'p', '/demo', ?, 'general', 1, 1)",
                (child, parent),
            )
            db.execute(
                "INSERT INTO session_message (id, session_id, type, seq, data) VALUES (?, ?, 'assistant', 1, ?)",
                (original, child, json.dumps({"time": {"created": 1}})),
            )
            db.execute(
                "INSERT INTO job (notification_id, id, session_id, child_session_id, kind, status, recovery) "
                "VALUES (?, ?, ?, ?, 'subagent', 'running', ?)",
                (
                    job,
                    child,
                    parent,
                    child,
                    json.dumps(
                        {
                            "kind": "subagent",
                            "parentSessionID": parent,
                            "childSessionID": child,
                            "agent": "General",
                        }
                    ),
                ),
            )
            selection = [{"session": child, "message": original}]

            def rows(targets):
                db.set_authorizer(observer._authorizer(sqlite3))
                try:
                    return observer._rows(db, Path("/demo"), targets, capabilities)
                finally:
                    db.set_authorizer(lambda *_: sqlite3.SQLITE_OK)

            first = rows(None)[0]
            self.assertTrue(repair._candidate(first))
            db.execute("UPDATE session_v2 SET title = ?", ("x" * 200,))
            db.set_authorizer(observer._authorizer(sqlite3))
            try:
                # Only top-level conversations are named, and only briefly.
                self.assertEqual(
                    observer._titles(db, [first], capabilities), {parent: "x" * 80}
                )
                db.set_authorizer(lambda *_: sqlite3.SQLITE_OK)
                db.execute("UPDATE session_v2 SET title = CAST(x'6869EDA080' AS TEXT)")
                db.set_authorizer(observer._authorizer(sqlite3))
                self.assertEqual(
                    observer._titles(db, [first], capabilities),
                    {parent: "hi" + "\ufffd" * 3},
                )
                self.assertEqual(
                    observer._titles(db, [first], capabilities._replace(title=False)),
                    {},
                )
            finally:
                db.set_authorizer(lambda *_: sqlite3.SQLITE_OK)
            self.assertEqual(first["created_at"], 1)
            db.execute(
                "UPDATE job SET recovery = json_set(recovery, '$.agent', 'Explore')"
            )
            self.assertFalse(rows(None))
            self.assertEqual(rows(selection)[0]["job_count"], 1)
            self.assertIsNone(rows(selection)[0]["job"])
            db.execute("UPDATE session_v2 SET agent = 'explore' WHERE id = ?", (child,))
            self.assertTrue(repair._candidate(rows(None)[0]))
            db.execute("DELETE FROM job")
            # A jobless quiet unfinished leaf child remains discoverable as an eligible candidate.
            discovered_jobless = rows(None)
            self.assertEqual(len(discovered_jobless), 1)
            self.assertTrue(repair._candidate(discovered_jobless[0]))
            self.assertTrue(repair._no_job(discovered_jobless[0]))
            self.assertTrue(repair._no_job(rows(selection)[0]))
            root = "ses_" + "6" * 26
            db.execute(
                "INSERT INTO session_v2 (id, project_id, directory) VALUES (?, 'p', '/demo')",
                (root,),
            )
            db.execute(
                "UPDATE session_v2 SET parent_id = ? WHERE id = ?", (root, parent)
            )
            nested = rows(None)[0]
            self.assertEqual(nested["root"], root)
            self.assertTrue(repair._candidate(nested))
            db.execute("UPDATE session_v2 SET time_archived = 1 WHERE id = ?", (root,))
            self.assertFalse(rows(None))
            self.assertFalse(repair._quiet_leaf(rows(selection)[0]))
            db.execute(
                "UPDATE session_v2 SET time_archived = NULL WHERE id = ?", (root,)
            )
            db.execute(
                "UPDATE session_message SET data = ? WHERE id = ?",
                (json.dumps({"time": {"created": 1, "completed": 2}}), original),
            )
            db.execute(
                "INSERT INTO session_message (id, session_id, type, seq, data) VALUES (?, ?, 'idle', 2, '{}')",
                (idle, child),
            )
            db.execute(
                "UPDATE session_v2 SET time_suspended = NULL, time_idle = 2 WHERE id = ?",
                (child,),
            )
            self.assertFalse(rows(None))
            after = rows(selection)[0]
            self.assertEqual(
                (after["message"], after["tail_message"]), (original, idle)
            )
            self.assertTrue(after["original_completed"])
            self.assertFalse(after["claim"])

    def test_capability_schema_matrix_across_2x_series(self):
        parent = "ses_" + "a" * 26
        child = "ses_" + "b" * 26
        original = "msg_" + "c" * 26
        job = "msg_" + "d" * 26
        created_ms = 1_750_000_000_000

        schema_25 = {
            **_SCHEMA_242,
            "session_inbox": {
                "TEXT": "id session_id type payload delivery",
                "INTEGER": "wake_on_restart enqueued_seq time_created",
            },
        }
        schema_23 = {
            "session_v2": {
                "TEXT": "id project_id parent_id directory agent revert",
                "INTEGER": "time_archived time_compacting",
            },
            "session_message": {
                "TEXT": "id session_id type data",
                "INTEGER": "seq time_created time_updated",
            },
            "job": {
                "TEXT": "notification_id id session_id child_session_id kind status recovery",
                "INTEGER": "time_created time_updated",
            },
        }
        schema_future = {
            "session_v2": {
                "TEXT": _SCHEMA_242["session_v2"]["TEXT"] + " future_note",
                "INTEGER": _SCHEMA_242["session_v2"]["INTEGER"] + " future_flags",
                "REAL": "cost",
            },
            "session_message": {
                "TEXT": _SCHEMA_242["session_message"]["TEXT"] + " future_meta",
                "INTEGER": _SCHEMA_242["session_message"]["INTEGER"],
            },
            "session_inbox": {
                "TEXT": schema_25["session_inbox"]["TEXT"] + " future_tag",
                "INTEGER": schema_25["session_inbox"]["INTEGER"] + " future_seq",
            },
            "job": {
                "TEXT": _SCHEMA_242["job"]["TEXT"] + " future_trace",
                "INTEGER": _SCHEMA_242["job"]["INTEGER"] + " future_priority",
            },
        }

        variants = (
            (
                "2.4.2",
                _SCHEMA_242,
                observer.Capabilities(True, True, True, True, True, title=True),
                "general",
                "General",
            ),
            (
                "2.5.x",
                schema_25,
                observer.Capabilities(True, True, True, True, True, title=True),
                "explore",
                "Explore",
            ),
            (
                "2.3.x",
                schema_23,
                observer.Capabilities(False, False, False, False, False),
                "code-reviewer",
                "Code-Reviewer",
            ),
            (
                "future-2.x",
                schema_future,
                observer.Capabilities(True, True, True, True, True, title=True),
                "qa_bot.v2",
                "QA_BOT.V2",
            ),
        )

        for label, schema, expected_caps, agent, recovery_agent in variants:
            with (
                self.subTest(variant=label),
                contextlib.closing(sqlite3.connect(":memory:")) as db,
            ):
                _create_schema(db, schema)
                caps = observer._probe_schema(db)
                self.assertEqual(caps, expected_caps)
                db.execute(
                    "INSERT INTO session_v2 (id, project_id, directory) VALUES (?, 'p', '/demo')",
                    (parent,),
                )
                if caps.time_suspended:
                    db.execute(
                        "INSERT INTO session_v2 (id, project_id, directory, parent_id, agent, time_suspended, time_busy) "
                        "VALUES (?, 'p', '/demo', ?, ?, 10, 10)",
                        (child, parent, agent),
                    )
                else:
                    db.execute(
                        "INSERT INTO session_v2 (id, project_id, directory, parent_id, agent) "
                        "VALUES (?, 'p', '/demo', ?, ?)",
                        (child, parent, agent),
                    )
                db.execute(
                    "INSERT INTO session_message (id, session_id, type, seq, time_created, data) "
                    "VALUES (?, ?, 'assistant', 1, ?, ?)",
                    (
                        original,
                        child,
                        created_ms,
                        json.dumps({"time": {"created": created_ms}}),
                    ),
                )
                db.execute(
                    "INSERT INTO job (notification_id, id, session_id, child_session_id, kind, status, recovery) "
                    "VALUES (?, ?, ?, ?, 'subagent', 'running', ?)",
                    (
                        job,
                        child,
                        parent,
                        child,
                        json.dumps(
                            {
                                "kind": "subagent",
                                "parentSessionID": parent,
                                "childSessionID": child,
                                "agent": recovery_agent,
                            }
                        ),
                    ),
                )
                selection = [{"session": child, "message": original}]

                def query(targets):
                    db.set_authorizer(observer._authorizer(sqlite3))
                    try:
                        return observer._rows(db, Path("/demo"), targets, caps)
                    finally:
                        db.set_authorizer(lambda *_: sqlite3.SQLITE_OK)

                discovered = query(None)
                self.assertEqual(len(discovered), 1)
                row = discovered[0]
                self.assertEqual(row["agent"], agent)
                self.assertEqual(row["created_at"], created_ms)
                self.assertEqual(row["inbox_count"], 0)
                self.assertEqual(row["claim"], caps.time_suspended)
                self.assertEqual(row["busy"], caps.time_busy)
                self.assertTrue(repair._candidate(row))
                self.assertEqual(repair._rows({"rows": discovered})[child], row)

                # Deleting the session while leaving an orphaned job still refuses.
                db.execute("DELETE FROM session_message WHERE session_id = ?", (child,))
                db.execute("DELETE FROM session_v2 WHERE id = ?", (child,))
                with self.assertRaises(observer._Refusal) as ctx:
                    query(selection)
                self.assertEqual(ctx.exception.args[0], "target-unavailable")

                # Removing the job as well leaves the target cleanly absent ([]).
                db.execute("DELETE FROM job WHERE child_session_id = ?", (child,))
                self.assertEqual(query(selection), [])

    def test_probe_schema_refuses_missing_columns_wrong_affinity_or_wrong_pk(self):
        def base_db():
            db = sqlite3.connect(":memory:")
            _create_schema(db, _SCHEMA_242)
            return db

        cases = (
            (
                "missing-required-column",
                "DROP TABLE job; CREATE TABLE job (notification_id TEXT PRIMARY KEY, id TEXT, session_id TEXT, child_session_id TEXT, kind TEXT, status TEXT)",
            ),
            (
                "wrong-required-affinity",
                "DROP TABLE session_message; CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT, type TEXT, seq TEXT, time_created INTEGER, data TEXT)",
            ),
            (
                "wrong-pk",
                "DROP TABLE job; CREATE TABLE job (notification_id TEXT, id TEXT PRIMARY KEY, session_id TEXT, child_session_id TEXT, kind TEXT, status TEXT, recovery TEXT)",
            ),
            (
                "composite-pk",
                "DROP TABLE job; CREATE TABLE job (notification_id TEXT, id TEXT, session_id TEXT, child_session_id TEXT, kind TEXT, status TEXT, recovery TEXT, PRIMARY KEY (notification_id, id))",
            ),
            (
                "wrong-optional-column-affinity",
                "DROP TABLE session_v2; CREATE TABLE session_v2 (id TEXT PRIMARY KEY, project_id TEXT, workspace_id INTEGER, parent_id TEXT, directory TEXT, agent TEXT, revert TEXT, time_archived INTEGER, time_compacting INTEGER)",
            ),
            (
                "inbox-as-view",
                "DROP TABLE session_inbox; CREATE VIEW session_inbox AS SELECT '1' AS id, '2' AS session_id",
            ),
            (
                "inbox-wrong-pk",
                "DROP TABLE session_inbox; CREATE TABLE session_inbox (id TEXT, session_id TEXT PRIMARY KEY)",
            ),
        )
        for name, ddl in cases:
            with (
                self.subTest(case=name),
                contextlib.closing(base_db()) as db,
            ):
                db.executescript(ddl)
                with self.assertRaises(observer._Refusal) as ctx:
                    observer._probe_schema(db)
                self.assertEqual(ctx.exception.args[0], "sqlite-schema")

    def test_version_gate_accepts_canonical_2x_and_rejects_others(self):
        for good in ("2.0.0", "2.3.2", "2.4.2", "2.5.1", "2.15.0"):
            with self.subTest(good=good):
                self.assertTrue(repair._supported_version(good))
                payload = json.dumps(
                    {
                        "version": good,
                        "directory": "/demo",
                        "home": "/home/demo",
                        "pid": 999999,
                        "targets": None,
                    }
                ).encode()
                fake_stdin = Mock()
                fake_stdin.buffer = Mock(read=Mock(return_value=payload))
                with patch.object(observer.sys, "stdin", fake_stdin):
                    directory, _db, pid, targets = observer._request()
                self.assertEqual(
                    (directory, pid, targets), (Path("/demo"), 999999, None)
                )

        for bad in ("1.19.5", "3.0.0", "2.4.2-beta.1", "2.04.2", "2.4", "", None):
            with self.subTest(bad=bad):
                self.assertFalse(repair._supported_version(bad))
                payload = json.dumps(
                    {
                        "version": bad,
                        "directory": "/demo",
                        "home": "/home/demo",
                        "pid": 999999,
                        "targets": None,
                    }
                ).encode()
                fake_stdin = Mock()
                fake_stdin.buffer = Mock(read=Mock(return_value=payload))
                with (
                    patch.object(observer.sys, "stdin", fake_stdin),
                    self.assertRaises(observer._Refusal) as ctx,
                ):
                    observer._request()
                self.assertEqual(ctx.exception.args[0], "version")

    def test_metadata_authorizer_stays_read_only_through_transaction_retirement(self):
        with contextlib.closing(
            sqlite3.connect(":memory:", isolation_level=None)
        ) as db:
            db.execute("BEGIN")
            db.set_authorizer(observer._authorizer(sqlite3))
            db.execute("ROLLBACK")
            db.execute("BEGIN")
            for statement in (
                "PRAGMA main.user_version = 1",
                "CREATE TABLE added (value)",
                "SAVEPOINT nested",
                "COMMIT",
            ):
                with (
                    self.subTest(statement=statement),
                    self.assertRaises(sqlite3.DatabaseError),
                ):
                    db.execute(statement)
            db.execute("ROLLBACK")

    def test_snapshot_ignores_other_sessions_and_refuses_changed_subjects(self):
        parent = "ses_" + "1" * 26
        child = "ses_" + "2" * 26
        other = "ses_" + "7" * 26
        original = "msg_" + "3" * 26
        later = "msg_" + "8" * 26
        message = (
            "INSERT INTO session_message (id, session_id, type, seq, data) "
            "VALUES (?, ?, 'assistant', ?, ?)"
        )
        unfinished = json.dumps({"time": {"created": 1}})
        edited = json.dumps({"time": {"created": 1}, "content": ["more"]})
        changes = {
            "other session": ([(message, (later, other, 1, unfinished))], True),
            "new reply": ([(message, (later, child, 2, unfinished))], False),
            "reply edited in place": (
                [("UPDATE session_message SET data = ?", (edited,))],
                False,
            ),
            "descendant added": (
                [
                    (
                        "INSERT INTO session_v2 (id, project_id, directory, parent_id) "
                        "VALUES (?, 'p', '/demo', ?)",
                        (other, child),
                    )
                ],
                False,
            ),
            "removed child": (
                [
                    ("DELETE FROM session_message WHERE session_id = ?", (child,)),
                    ("DELETE FROM session_v2 WHERE id = ?", (child,)),
                ],
                False,
            ),
        }
        targets = [{"session": child, "message": original}]
        reread = observer._require_unchanged
        for name, (writes, unchanged) in changes.items():
            for selection in (None, targets):
                with (
                    self.subTest(change=name, targeted=selection is not None),
                    tempfile.TemporaryDirectory() as directory,
                ):
                    database = Path(directory).resolve() / "history.db"
                    with contextlib.closing(
                        sqlite3.connect(database, isolation_level=None)
                    ) as writer:
                        writer.execute("PRAGMA journal_mode=WAL")
                        _create_schema(writer, _SCHEMA_242)
                        writer.execute(
                            "INSERT INTO session_v2 (id, project_id, directory) "
                            "VALUES (?, 'p', '/demo')",
                            (parent,),
                        )
                        writer.execute(
                            "INSERT INTO session_v2 (id, project_id, directory, parent_id, agent) "
                            "VALUES (?, 'p', '/demo', ?, 'general')",
                            (child, parent),
                        )
                        writer.execute(message, (original, child, 1, unfinished))
                        source = SimpleNamespace(
                            db=database,
                            files=(),
                            recheck=Mock(),
                            sqlite_fds=Mock(return_value={}),
                        )

                        def write_then_reread(*arguments):
                            for statement, values in writes:
                                writer.execute(statement, values)
                            return reread(*arguments)

                        def snapshot():
                            return observer._snapshot(
                                sqlite3,
                                source,
                                Path("/demo"),
                                selection,
                                time.monotonic() + 8,
                            )[0]

                        with patch.object(
                            observer, "_require_unchanged", write_then_reread
                        ):
                            # A list grants nothing, so it is read only once.
                            if unchanged or selection is None:
                                self.assertEqual(
                                    [row["session"] for row in snapshot()], [child]
                                )
                            else:
                                with self.assertRaises(observer._Refusal) as ctx:
                                    snapshot()
                                self.assertEqual(
                                    ctx.exception.args[0], "subject-changed"
                                )

    def test_failed_workers_report_only_fixed_reasons(self):
        def run(code):
            command = [sys.executable, "-I", "-S", "-B", "-c", code]
            with self.assertRaises(repair.Unverified) as ctx:
                repair._worker_reply(command, {}, {})
            return str(ctx.exception)

        refused = "import sys; sys.stdin.read(); print('{}'); sys.exit(1)"
        self.assertEqual(
            run(refused.format('{"refused": "subject-changed"}')),
            repair._OBSERVER_REFUSALS["subject-changed"],
        )
        # The shipped observer's own refusal reaches the host.
        source = (box.PACKAGE / "interrupted_repair_observer.py").read_text()
        self.assertEqual(run(source), repair._OBSERVER_REFUSALS["request"])
        bridge = repair.opencode_v2_io
        self.assertEqual(
            run(
                "import sys; sys.stdin.read(); "
                f"sys.stderr.write({bridge.MARKER + bridge.READINESS!r}); sys.exit(2)"
            ),
            f"{repair._INCOMPLETE} {bridge.READINESS}",
        )
        for message in (bridge.UNSETTLED, bridge.CHANGED):
            with self.subTest(message=message):
                reason = run(
                    "import sys; sys.stdin.read(); "
                    f"sys.stderr.write({bridge.MARKER + message!r}); sys.exit(2)"
                )
                self.assertNotIn("sync", reason)
                self.assertNotEqual(reason, repair._INCOMPLETE)
        for output in (
            '{"refused": "private detail"}',
            "private detail",
            "[]",
            "[" * 100_000,
        ):
            with self.subTest(output=output[:40]):
                self.assertEqual(
                    run(
                        "import sys; sys.stdin.read(); "
                        f"print({output!r}); print('private detail', file=sys.stderr); "
                        "sys.exit(1)"
                    ),
                    repair._INCOMPLETE,
                )

        owner = object.__new__(repair.Owner)
        owner.box, owner.directory = box, "/demo"
        owner.container, owner.environment = "a" * 64, {}
        with (
            patch.object(
                repair, "_worker_reply", side_effect=repair.Unverified("specific")
            ),
            self.assertRaisesRegex(repair.Unverified, "^specific$"),
        ):
            owner.worker("interrupted_repair_observer.py", {})

    def test_discovery_reply_reaches_the_owner_with_cleaned_titles(self):
        parent, child = "ses_parent", "ses_child"
        found = ([], (2, 1, [child, "not a session"]), {parent: "Fix\x1b\u202e it"})
        output = StringIO()
        with (
            patch.object(
                observer,
                "_request",
                return_value=(Path("/demo"), Path("/db"), 2, None),
            ),
            patch.object(observer, "_read", return_value=found),
            contextlib.redirect_stdout(output),
        ):
            self.assertEqual(observer._main(), 0)
        owner = object.__new__(repair.Owner)
        owner.version, owner.directory, owner.pid = "2.6.7", "/demo", 2
        owner.data = {"home": "/home/demo"}
        with patch.object(owner, "worker", return_value=json.loads(output.getvalue())):
            self.assertEqual(owner.observe(), {})
        self.assertEqual(owner.orphan_children, [child])
        self.assertEqual(owner.titles, {parent: "Fix it"})

    def test_discovery_looks_messages_up_per_session_not_by_scanning_them(self):
        # The native indexes; with them SQLite otherwise starts from the messages.
        indexes = (
            "session_message (session_id, seq)",
            "session_message (session_id, type, seq)",
            "session_message (session_id, time_created, id)",
            "session_message (time_created)",
            "session_v2 (parent_id, time_updated)",
            "job (session_id)",
            "job (child_session_id)",
            "job (id)",
        )
        jobs = repair.interrupted_repair_jobs
        with contextlib.closing(sqlite3.connect(":memory:")) as db:
            _create_schema(db, _SCHEMA_242)
            for number, columns in enumerate(indexes):
                db.execute(f"CREATE INDEX index_{number} ON {columns}")
            capabilities = observer._probe_schema(db)
            schema = jobs._probe_job_schema(db)
            statements = []
            db.set_trace_callback(statements.append)
            db.execute(observer._discovery_sql(capabilities), ("/demo", 65))
            jobs._count_jobless_unfinished_subagents(db, schema, "/demo", limit=5)
            db.set_trace_callback(None)
            queries = [text for text in statements if "session_message AS m" in text]
            self.assertEqual(len(queries), 2)
            for query in queries:
                plan = [row[3] for row in db.execute("EXPLAIN QUERY PLAN " + query)]
                self.assertFalse(
                    [s for s in plan if re.match(r"SCAN (TABLE \w+ AS )?m\b", s)], plan
                )

    def test_bad_flag_is_refused_before_journal_or_dispatch(self):
        for command in ("purge", "credentials", "tui"):
            with (
                self.subTest(command=command),
                patch.object(sys, "argv", ["oc-box", command, "--repair-int"]),
                patch.object(box, "main") as main,
                patch.object(box.lifecycle_output, "console_event") as journal,
                contextlib.redirect_stderr(StringIO()),
            ):
                self.assertEqual(box.entrypoint(), 1)
                main.assert_not_called()
                journal.assert_not_called()

    def test_hint_requires_the_original_stopped_container_and_mounts(self):
        ident = "a" * 64
        data = {"project": "/demo", "home": "/home/demo", "home_volume": "home-demo"}
        stopped = {
            "Id": ident,
            "State": {"Running": False, "Pid": 0, "Status": "exited"},
            "HostConfig": {},
            "Mounts": [
                {"Type": "bind", "Source": "/demo", "Destination": "/demo"},
                {
                    "Type": "volume",
                    "Source": "/private",
                    "Destination": "/home/demo",
                    "Name": "home-demo",
                },
            ],
        }
        cases = (
            (stopped, True),
            (None, False),
            ({**stopped, "Id": "b" * 64}, False),
            (
                {**stopped, "State": {"Running": True, "Pid": 42, "Status": "running"}},
                False,
            ),
            ({**stopped, "Mounts": []}, False),
        )
        for info, expected in cases:
            with (
                self.subTest(info=info),
                patch.object(box, "_inspect_sync_container", return_value=info),
            ):
                self.assertEqual(
                    box._interrupted_repair_hint_stopped(data, {"Id": ident}), expected
                )
        with patch.object(
            box, "_inspect_sync_container", side_effect=box.BoxError("private")
        ):
            self.assertFalse(box._interrupted_repair_hint_stopped(data, {"Id": ident}))

    def test_worker_bounds_private_outputs(self):
        for stream in ("stdout", "stderr"):
            with self.subTest(stream=stream):
                command = [
                    sys.executable,
                    "-I",
                    "-S",
                    "-B",
                    "-c",
                    f"import sys; sys.stdin.read(); sys.{stream}.write('x' * {repair.WORKER_LIMIT + 1})",
                ]
                with self.assertRaisesRegex(repair.Unverified, "too large"):
                    repair._worker_reply(command, {}, {})

    def test_isolated_bridge_checks_pending_and_settled_transcripts(self):
        row = candidate()
        with (
            tempfile.TemporaryDirectory() as directory,
            _mock_server(directory, row, version="2.5.1") as (url, state),
        ):
            for expect, version_opt in (
                ("tail", None),
                ("tail", "2.5.1"),
                ("settled", "2.5.1"),
            ):
                if expect == "settled":
                    state["message"]["time"]["completed"] = 2
                payload = {
                    "endpoint": {"url": url, "password": "synthetic"},
                    "directory": directory,
                    "expect": expect,
                    "target": {
                        key: row[key]
                        for key in ("session", "parent", "agent", "message")
                    },
                }
                if version_opt is not None:
                    payload["version"] = version_opt
                result = _run_probe(directory, payload)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(
                    json.loads(result.stdout),
                    {"pid": 42, "active": [], "check": "verified"},
                )
            # Mismatched expected version is refused.
            mismatch = _run_probe(
                directory,
                {
                    "endpoint": {"url": url, "password": "synthetic"},
                    "directory": directory,
                    "version": "2.4.2",
                    "expect": None,
                    "target": None,
                },
            )
            self.assertNotEqual(mismatch.returncode, 0)
            self.assertEqual(
                sum(route.endswith("/export") for _, route in state["requests"]), 1
            )
            self.assertEqual(
                sum(method == "DELETE" for method, _ in state["requests"]), 0
            )

    def test_isolated_bridge_discard_preflight_delete_and_refusals(self):
        row = candidate()
        target = {key: row[key] for key in ("session", "parent", "agent", "message")}

        # 1. Verified leaf discard on HTTP 204 and HTTP 200.
        for delete_status in (204, 200):
            with (
                self.subTest(delete_status=delete_status),
                tempfile.TemporaryDirectory() as directory,
                _mock_server(
                    directory, row, version="2.5.1", delete_status=delete_status
                ) as (url, state),
            ):
                result = _run_probe(
                    directory,
                    {
                        "endpoint": {"url": url, "password": "synthetic"},
                        "directory": directory,
                        "version": "2.5.1",
                        "target": target,
                        "expect": "tail",
                        "action": "discard",
                    },
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(
                    json.loads(result.stdout),
                    {"pid": 42, "active": [], "check": "discarded"},
                )
                self.assertIn(row["session"], state["deleted"])
                self.assertNotIn(row["parent"], state["deleted"])
                self.assertIn(
                    ("GET", f"/api/session?parentID={row['session']}&limit=1"),
                    state["requests"],
                )
                self.assertEqual(
                    [item for item in state["requests"] if item[0] == "DELETE"],
                    [("DELETE", f"/api/session/{row['session']}")],
                )

        # 2. Refuses non-leaf child BEFORE issuing DELETE.
        for descendants in (
            {"data": [{"id": "ses_grandchild"}], "cursor": {"next": None}},
            {"data": [], "cursor": {"next": "cursor_token"}},
        ):
            with (
                self.subTest(descendants=descendants),
                tempfile.TemporaryDirectory() as directory,
                _mock_server(directory, row, child_descendants=descendants) as (
                    url,
                    state,
                ),
            ):
                result = _run_probe(
                    directory,
                    {
                        "endpoint": {"url": url, "password": "synthetic"},
                        "directory": directory,
                        "version": "2.5.1",
                        "target": target,
                        "expect": "tail",
                        "action": "discard",
                    },
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(state["deleted"], set())
                self.assertEqual(
                    sum(method == "DELETE" for method, _ in state["requests"]), 0
                )

        # 3. Active child or parent returns "active" WITHOUT calling DELETE.
        for active_id in (row["session"], row["parent"]):
            with (
                self.subTest(active=active_id),
                tempfile.TemporaryDirectory() as directory,
                _mock_server(
                    directory, row, active_sessions={active_id: {"type": "running"}}
                ) as (url, state),
            ):
                result = _run_probe(
                    directory,
                    {
                        "endpoint": {"url": url, "password": "synthetic"},
                        "directory": directory,
                        "version": "2.5.1",
                        "target": target,
                        "expect": "tail",
                        "action": "discard",
                    },
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout)["check"], "active")
                self.assertEqual(state["deleted"], set())

        # 4. Fails closed if post-delete GET still returns 200 instead of 404.
        with (
            tempfile.TemporaryDirectory() as directory,
            _mock_server(directory, row, post_delete_get_status=200) as (url, _state),
        ):
            result = _run_probe(
                directory,
                {
                    "endpoint": {"url": url, "password": "synthetic"},
                    "directory": directory,
                    "version": "2.5.1",
                    "target": target,
                    "expect": "tail",
                    "action": "discard",
                },
            )
            self.assertNotEqual(result.returncode, 0)

        # 5. Refuses discard without expect="tail" or without target.
        with tempfile.TemporaryDirectory() as directory:
            for bad_payload in (
                {
                    "endpoint": {"url": "http://127.0.0.1:9", "password": "synthetic"},
                    "directory": directory,
                    "target": target,
                    "expect": "settled",
                    "action": "discard",
                },
                {
                    "endpoint": {"url": "http://127.0.0.1:9", "password": "synthetic"},
                    "directory": directory,
                    "target": None,
                    "expect": None,
                    "action": "discard",
                },
            ):
                result = _run_probe(directory, bad_payload)
                self.assertNotEqual(result.returncode, 0)

    def test_owner_passes_expected_version_and_handles_discard_status(self):
        row = candidate()
        owner = repair.Owner.__new__(repair.Owner)
        owner.box = box
        owner.directory = "/demo"
        owner.data = {"home": "/home/demo"}
        owner.version = "2.5.1"
        owner.pid = None
        owner.recheck = Mock()
        owner.worker = Mock(
            side_effect=[
                {"pid": 42, "active": [], "check": "verified"},
                {"rows": [row]},
                {"pid": 42, "active": [], "check": "discarded"},
                {"pid": 42, "active": [row["session"]], "check": "active"},
            ]
        )
        conn = {"url": "http://127.0.0.1:12345", "password": "synthetic"}
        self.assertEqual(owner.probe(conn), (set(), "verified"))
        self.assertEqual(owner.worker.call_args_list[0].args[1]["version"], "2.5.1")
        self.assertEqual(owner.observe(row), {row["session"]: row})
        self.assertEqual(owner.worker.call_args_list[1].args[1]["version"], "2.5.1")
        owner.discard(conn, row)
        discard_settings = owner.worker.call_args_list[2].args[1]
        self.assertEqual(discard_settings["version"], "2.5.1")
        self.assertEqual(discard_settings["action"], "discard")
        self.assertEqual(discard_settings["expect"], "tail")
        with self.assertRaisesRegex(repair.Unverified, "active"):
            owner.discard(conn, row)

    def test_parser_dispatch_is_early_and_only_for_sync_selectors(self):
        prefix = ["sync", "--repair-interrupted"]
        with patch.object(repair, "guide", return_value=7) as guide:
            self.assertEqual(box.main([*prefix, "--workspace", "a" * 32]), 7)
            self.assertEqual(guide.call_count, 1)
            for args in (
                [*prefix, "--persisted"],
                [*prefix, "--memory", "2g"],
                ["start", "--repair-interrupted"],
            ):
                with (
                    self.subTest(args=args),
                    self.assertRaisesRegex(box.BoxError, "workspace selectors"),
                ):
                    box.main(args)
            self.assertEqual(guide.call_count, 1)

    def test_verification_rejects_replaced_job_or_tail(self):
        reviewed = candidate()
        owner = repair.Owner.__new__(repair.Owner)
        owner.recheck = Mock()
        owner.probe = Mock(return_value=(set(), "verified"))
        cancelled = {
            **reviewed,
            "job": None,
            "job_status": None,
            "job_kind": None,
            "job_count": 0,
        }
        settled = {
            **cancelled,
            "last_kind": "idle",
            "tail_message": "msg_idle",
            "unfinished": False,
            "original_completed": True,
            "claim": False,
            "busy": False,
        }
        cases = (
            ("reviewed", reviewed, True),
            ("reviewed", {**reviewed, "job": "msg_next"}, False),
            ("cancelled", {**cancelled, "tail_message": "msg_other"}, False),
            ("cancelled", {**cancelled, "child_count": 1}, False),
            ("cancelled", cancelled, True),
            ("settled", {**settled, "original_completed": False}, False),
            ("settled", settled, True),
        )
        for stage, observed, accepted in cases:
            with self.subTest(stage=stage, observed=observed):
                owner.observe = Mock(return_value={reviewed["session"]: observed})
                if accepted:
                    owner.check({}, reviewed, stage)
                else:
                    with self.assertRaises(repair.Unverified):
                        owner.check({}, reviewed, stage)

        # Stage "discarded" accepts empty observation and refuses leftover rows.
        owner.observe = Mock(return_value={})
        owner.check({}, reviewed, "discarded")
        owner.observe = Mock(return_value={reviewed["session"]: reviewed})
        with self.assertRaises(repair.Unverified):
            owner.check({}, reviewed, "discarded")

    def test_only_confirmed_child_opens_parent_and_only_verified_cancel_shows_followup(
        self,
    ):
        row = candidate()
        owner, browser = Mock(), Mock()
        owner.pinned = {"id": "test"}
        owner.container = "a" * 64
        owner.environment = {}
        browser.return_value = contextlib.nullcontext()
        for responses, verification, opened in (
            ([""], [], False),
            ([row["session"], ""], ["reviewed", "reviewed"], True),
            (
                [row["session"], "check", "check"],
                ["reviewed", "reviewed", "cancelled", "settled"],
                True,
            ),
        ):
            with self.subTest(responses=responses):
                owner.reset_mock()
                browser.reset_mock()
                output = StringIO()
                with (
                    patch.object(repair, "_prompt", side_effect=responses),
                    patch.object(repair.workspace_service, "open_web_session", browser),
                    contextlib.redirect_stdout(output),
                ):
                    self.assertEqual(
                        repair._guide_child(owner, {}, row), "settled" in verification
                    )
                self.assertEqual(browser.called, opened)
                self.assertEqual(
                    [call.args[-1] for call in owner.check.call_args_list], verification
                )
                self.assertEqual(
                    "Saved job removal verified." in output.getvalue(),
                    "cancelled" in verification,
                )
                if opened:
                    self.assertEqual(
                        browser.call_args.args[-1].web_session, row["parent"]
                    )

    def test_multi_session_table_selection_and_confirmed_discard(self):
        now_ms = 1_750_000_000_000
        self.assertEqual(repair._format_age(now_ms, now_ms=now_ms), "now")
        self.assertEqual(repair._format_age(now_ms - 59_000, now_ms=now_ms), "now")
        self.assertEqual(repair._format_age(now_ms - 60_000, now_ms=now_ms), "1m")
        self.assertEqual(repair._format_age(now_ms - 3 * 3600_000, now_ms=now_ms), "3h")
        self.assertEqual(
            repair._format_age(now_ms - 14 * 86400_000, now_ms=now_ms), "14d"
        )

        rows = [
            candidate(
                session="ses_child_1",
                parent="ses_parent_1",
                agent="general",
                created_at=now_ms - 14 * 86400_000,
            ),
            candidate(
                session="ses_child_2",
                parent="ses_parent_2",
                agent="explore",
                created_at=now_ms - 3 * 3600_000,
            ),
            candidate(
                session="ses_child_3",
                parent="ses_parent_3",
                agent="custom-agent",
                created_at=now_ms - 15_000,
            ),
        ]
        table = repair._format_table(rows, now_ms=now_ms)
        self.assertIn("Eligible interrupted subagent sessions (3):", table)
        for text in (
            "ses_child_1",
            "ses_parent_1",
            "14d",
            "ses_child_2",
            "explore",
            "3h",
            "ses_child_3",
            "custom-agent",
            "now",
        ):
            self.assertIn(text, table)

        for titles in ([], {"not a session": "x"}, {"ses_parent": 1}):
            with self.subTest(titles=titles), self.assertRaises(repair.Unverified):
                repair._rows({"rows": [], "titles": titles})

        # Selection parser validation.
        self.assertEqual(repair._parse_selection("all", 3), [0, 1, 2])
        self.assertEqual(repair._parse_selection("2", 3), [1])
        self.assertEqual(repair._parse_selection("1,3", 3), [0, 2])
        self.assertEqual(repair._parse_selection("1, 3", 3), [0, 2])
        for bad in ("", "0", "4", "1,1", "1,", ",1", "1,,2", "-1", "01", "foo"):
            with self.subTest(bad_selection=bad):
                self.assertIsNone(repair._parse_selection(bad, 3))

        self.assertEqual(repair._parse_command("", rows), ("quit", []))
        self.assertEqual(repair._parse_command("quit", rows), ("quit", []))
        self.assertEqual(repair._parse_command("guide 2", rows), ("guide", [1]))
        self.assertEqual(repair._parse_command("ses_child_3", rows), ("guide", [2]))
        self.assertEqual(repair._parse_command("guide", rows[:1]), ("guide", [0]))
        self.assertEqual(repair._parse_command("guide", rows)[0], "invalid")
        self.assertEqual(
            repair._parse_command("discard all", rows), ("discard", [0, 1, 2])
        )
        self.assertEqual(
            repair._parse_command("discard 1,3", rows), ("discard", [0, 2])
        )
        self.assertEqual(repair._parse_command("discard", rows)[0], "invalid")

        # Cancelled typed confirmation deletes nothing and returns unresolved on quit.
        owner = Mock()
        output = StringIO()
        with (
            patch.object(
                repair,
                "_prompt",
                side_effect=["discard 1,3", "discard 1", "discard 1,3", "", "quit"],
            ),
            contextlib.redirect_stdout(output),
        ):
            resolved, settled, discarded = repair._review_candidates(
                owner, {}, rows, now_ms=now_ms
            )
        self.assertEqual((resolved, settled, discarded), (False, 0, 0))
        owner.discard.assert_not_called()
        self.assertIn("Discard cancelled. No sessions were deleted.", output.getvalue())

        # Confirmed discard 1,3 then guide remaining single child -> all resolved!
        owner = Mock()
        output = StringIO()
        with (
            patch.object(
                repair,
                "_prompt",
                side_effect=["discard 1,3", "discard 2", "guide"],
            ),
            patch.object(repair, "_guide_child", return_value=True) as guide_child,
            contextlib.redirect_stdout(output),
        ):
            resolved, settled, discarded = repair._review_candidates(
                owner, {}, rows, now_ms=now_ms
            )
        self.assertEqual((resolved, settled, discarded), (True, 1, 2))
        self.assertEqual(
            [call.args[1]["session"] for call in owner.discard.call_args_list],
            ["ses_child_1", "ses_child_3"],
        )
        self.assertEqual(
            [
                (call.args[1]["session"], call.args[2])
                for call in owner.check.call_args_list
            ],
            [
                ("ses_child_1", "reviewed"),
                ("ses_child_1", "discarded"),
                ("ses_child_3", "reviewed"),
                ("ses_child_3", "discarded"),
            ],
        )
        guide_child.assert_called_once()
        self.assertEqual(guide_child.call_args.args[2]["session"], "ses_child_2")
        self.assertIn("Discarded: ses_child_1", output.getvalue())
        self.assertIn("Discarded: ses_child_3", output.getvalue())
        self.assertIn("Settled: ses_child_2", output.getvalue())

        # Failure mid-batch stops honestly without continuing to remaining children.
        owner = Mock()
        owner.check.side_effect = [
            None,
            None,
            repair.Unverified("child became active"),
        ]
        output = StringIO()
        with (
            patch.object(
                repair,
                "_prompt",
                side_effect=["discard all", "discard 3"],
            ),
            contextlib.redirect_stdout(output),
        ):
            resolved, settled, discarded = repair._review_candidates(
                owner, {}, rows, now_ms=now_ms
            )
        self.assertEqual((resolved, settled, discarded), (False, 0, 0))
        self.assertEqual(
            [call.args[1]["session"] for call in owner.discard.call_args_list],
            ["ses_child_1"],
        )
        self.assertIn("Discarded: ses_child_1", output.getvalue())
        self.assertNotIn("Discarded: ses_child_2", output.getvalue())
        self.assertNotIn("Discarded: ses_child_3", output.getvalue())
        self.assertIn(
            "Could not verify this discard step. child became active ",
            output.getvalue(),
        )

    def test_hint_is_pending_only_and_never_appears_for_uncertain_cleanup(self):
        for reason, recovery, expected in (
            ("pending", False, True),
            ("pending", True, False),
            ("cleanup-unverified", False, False),
        ):
            with self.subTest(reason=reason, recovery=recovery):
                report = box.history_recovery.Report(
                    manual=True,
                    recovery_attempted=recovery,
                    reason=reason,
                    pending_sessions=1,
                    review_interrupted=True,
                )
                with (
                    patch.object(box.lifecycle_output, "concise", return_value=True),
                    patch.object(box.lifecycle_output, "record"),
                    patch.object(box.startup_output, "line") as line,
                ):
                    box._report_history_result(report, recovered=False, error=None)
                self.assertEqual(
                    "sync --repair-interrupted" in line.call_args.args[0], expected
                )

    def test_non_manual_pending_exit_never_advises_plain_sync_and_surfaces_repair_hint(
        self,
    ):
        for recovery, review_interrupted, expect_repair in (
            (False, False, False),
            (True, False, False),
            (False, True, True),
            (True, True, True),
        ):
            with self.subTest(recovery=recovery, review_interrupted=review_interrupted):
                report = box.history_recovery.Report(
                    manual=False,
                    recovery_attempted=recovery,
                    verified=True,
                    reason="pending",
                    pending_sessions=6,
                    review_interrupted=review_interrupted,
                )
                with (
                    patch.object(box.lifecycle_output, "concise", return_value=True),
                    patch.object(box.lifecycle_output, "record"),
                    patch.object(box.startup_output, "line") as line,
                ):
                    box._report_history_result(report, recovered=False, error=None)
                rendered = line.call_args.args[0]
                self.assertIn(
                    "History partially synced: some sessions were still unsettled.",
                    rendered,
                )
                self.assertIn("Pending: 6.", rendered)
                self.assertIn(
                    "Sync does not settle unfinished work; resolve it in OpenCode.",
                    rendered,
                )
                self.assertNotIn("retry with 'oc-box sync'", rendered)
                self.assertEqual(
                    "oc-box sync --repair-interrupted" in rendered, expect_repair
                )

        # Verify _sync_sessions also sets review_interrupted on non-manual post-stop recovery!
        pending_err = box.HistoryPending("unsettled")
        pending_err.history_pending_reason = "assistant-tail"
        with tempfile.TemporaryDirectory() as tmp:
            ws_path = Path(tmp) / "workspace.json"
            data = {
                "id": "88e91d73d2dd4361bfad1e3cb219f30c",
                "project": tmp,
                "home": "/home/demo",
                "home_volume": "home-demo",
                "opencode_version": "2.5.1",
                "ready": True,
            }
            report = box.history_recovery.Report(manual=False, recovery_attempted=True)
            token = box.history_recovery.REPORT.set(report)
            counts = {
                "sessions": 0,
                "exported": 0,
                "interrupted": 0,
                "pending": 0,
                "unchanged": 0,
                "updated": 0,
            }
            try:
                with (
                    patch.object(
                        box,
                        "refresh_sessions",
                        return_value={"sessions": ["ses_child_1"], "synced": {}},
                    ),
                    patch.object(
                        box, "export_container_session", side_effect=pending_err
                    ),
                    patch.object(box.runtime_safeguard, "current", return_value=None),
                    self.assertRaises(box.HistoryPending),
                ):
                    box._sync_sessions(ws_path, data, 0.0, "post-stop-reader", counts)
            finally:
                box.history_recovery.REPORT.reset(token)
            self.assertTrue(report.review_interrupted)

        # When post-shutdown orphaned job cleanup verified 0 dead jobs remain,
        # non-manual pending guidance omits the stopped-mode hint and reports cleared rows.
        for recovered, populated, reason, checked, cleared, expect_stopped_hint in (
            (False, None, "pending", True, 2, False),
            (False, None, "pending", True, 0, False),
            (False, None, "pending", False, 0, True),
            (True, True, None, True, 1, False),
            (False, True, None, True, 3, False),
        ):
            with self.subTest(
                recovered=recovered,
                reason=reason,
                checked=checked,
                cleared=cleared,
            ):
                report = box.history_recovery.Report(
                    manual=False,
                    recovery_attempted=recovered or reason == "pending",
                    populated=populated,
                    verified=True,
                    reason=reason,
                    pending_sessions=4 if reason == "pending" else 0,
                    review_interrupted=reason == "pending",
                    orphaned_jobs_checked=checked,
                    orphaned_jobs_cleared=cleared,
                )
                with (
                    patch.object(box.lifecycle_output, "concise", return_value=True),
                    patch.object(box.lifecycle_output, "record"),
                    patch.object(box.startup_output, "line") as line,
                ):
                    box._report_history_result(report, recovered=recovered, error=None)
                rendered = line.call_args.args[0]
                if cleared > 0:
                    self.assertIn(
                        f"Cleared {cleared} orphaned background job row(s) after shutdown.",
                        rendered,
                    )
                else:
                    self.assertNotIn("orphaned background job row(s)", rendered)
                self.assertEqual(
                    "while stopped to clear stale job rows" in rendered,
                    expect_stopped_hint,
                )

    def test_jobless_stalled_leaf_child_guide_skips_interrupt_and_discard_deletes_natively(
        self,
    ):
        jobless = {
            **candidate(),
            "job": None,
            "job_status": None,
            "job_kind": None,
            "job_count": 0,
        }
        self.assertTrue(repair._candidate(jobless))
        self.assertTrue(repair._no_job(jobless))
        # Mismatched single job or multiple jobs remain strictly rejected.
        self.assertFalse(repair._candidate({**jobless, "job_count": 1}))
        self.assertFalse(repair._candidate({**candidate(), "job_count": 2}))
        self.assertFalse(repair._candidate({**candidate(), "job_status": "error"}))

        # Owner.check("reviewed") for a jobless candidate accepts _no_job and rejects newly appearing jobs.
        owner = repair.Owner.__new__(repair.Owner)
        owner.recheck = Mock()
        owner.probe = Mock(return_value=(set(), "verified"))
        owner.observe = Mock(return_value={jobless["session"]: jobless})
        owner.check({}, jobless, "reviewed")
        owner.observe = Mock(return_value={jobless["session"]: candidate()})
        with self.assertRaises(repair.Unverified):
            owner.check({}, jobless, "reviewed")

        # _guide_child skips session.interrupt and goes directly to Stage 2 settle.
        owner = repair.Owner.__new__(repair.Owner)
        owner.box = box
        owner.pinned = {"id": "ws-1"}
        owner.container = "a" * 64
        owner.environment = {}
        owner.check = Mock()
        output = StringIO()
        with (
            patch.object(
                repair,
                "_prompt",
                side_effect=[jobless["session"], "check"],
            ),
            patch.object(
                repair.workspace_service,
                "_device_engine_scope",
                return_value=contextlib.nullcontext(),
            ),
            patch.object(
                repair.workspace_service,
                "open_web_session",
                return_value=contextlib.nullcontext(),
            ),
            contextlib.redirect_stdout(output),
        ):
            settled = repair._guide_child(owner, {"url": "http://127.0.0.1:1"}, jobless)
        self.assertTrue(settled)
        rendered = output.getvalue()
        self.assertIn("Saved job: none (already cleared)", rendered)
        self.assertNotIn("session.interrupt", rendered)
        self.assertIn("Use the native subagent tool once", rendered)
        stages = [call.args[2] for call in owner.check.call_args_list]
        self.assertEqual(stages, ["reviewed", "reviewed", "settled"])

        # _discard_children deletes a jobless leaf child via OpenCode's native API.
        owner = repair.Owner.__new__(repair.Owner)
        owner.check = Mock()
        owner.discard = Mock()
        discard_out = StringIO()
        with (
            patch.object(repair, "_prompt", return_value="discard 1"),
            contextlib.redirect_stdout(discard_out),
        ):
            discarded, confirmed = repair._discard_children(
                owner, {"url": "http://127.0.0.1:1"}, [jobless]
            )
        self.assertTrue(confirmed)
        self.assertEqual(discarded, [jobless["session"]])
        owner.discard.assert_called_once()
        self.assertEqual(
            [call.args[2] for call in owner.check.call_args_list],
            ["reviewed", "discarded"],
        )

    def test_live_guide_reports_active_skipped_candidates_and_excludes_live_shell_from_orphan_hint(
        self,
    ):
        row = {
            **candidate(),
            "job": None,
            "job_status": None,
            "job_kind": None,
            "job_count": 0,
        }
        data = {
            "id": "88e91d73d2dd4361bfad1e3cb219f30c",
            "project": "/demo",
            "home": "/home/demo",
            "home_volume": "home-demo",
            "opencode_version": "2.5.1",
            "ready": True,
        }
        args = SimpleNamespace(project="/demo", workspace=None)

        class FakeOwner:
            def __init__(self, *_, **__):
                self.control = None
                self.orphan_job_count = 0
                self.orphan_shell_count = None

            def recheck(self):
                return None

            def probe(self, _conn):
                return {row["parent"]}, "verified"

            def observe(self):
                self.orphan_job_count = 1
                self.orphan_shell_count = 1
                self.titles = repair._titles(
                    {"titles": {row["parent"]: "Fix\x1b[31m\u202e the\nbuild\u200b"}}
                )
                return {row["session"]: row}

        attached = SimpleNamespace(
            stream=object(),
            connection={"url": "http://127.0.0.1:9999", "password": "pw"},
        )
        out = StringIO()
        out.isatty = lambda: True
        with (
            patch.object(repair.sys, "platform", "linux"),
            patch.object(repair.os, "geteuid", return_value=1000),
            patch.dict(repair.os.environ, {}, clear=True),
            patch.object(repair.os.path, "lexists", return_value=False),
            patch.object(repair.sys.stdin, "isatty", return_value=True),
            patch.object(repair, "_require_foreground"),
            patch.object(
                box,
                "find_workspace",
                return_value=(Path("/tmp/ws/workspace.json"), data),
            ),
            patch.object(box, "_stop_guard_binding", return_value=((), None)),
            patch.object(
                box,
                "_ordinary_workspace_route",
                return_value=contextlib.nullcontext(lambda: None),
            ),
            patch.object(
                repair.workspace_service, "controller_running", return_value=True
            ),
            patch.object(
                repair.workspace_service,
                "_attach_control",
                return_value=contextlib.nullcontext(attached),
            ),
            patch.object(repair, "Owner", FakeOwner),
            contextlib.redirect_stdout(out),
        ):
            rc = repair.guide(box, args)
        self.assertEqual(rc, 0)
        text = out.getvalue()
        self.assertIn(
            "1 skipped because the child or its parent session is currently active",
            text,
        )
        self.assertIn(f"  {row['parent']}  (1 subagent)  'Fix[31m the build'\n", text)
        for hidden in ("\x1b", "\u202e", "\u200b"):
            self.assertNotIn(hidden, text)
        # Running shell row is accurately described as possibly active or stale (not falsely dropped).
        self.assertIn(
            "Found 1 running shell job row(s) (may be active in this workspace or stale from an earlier run)",
            text,
        )
        self.assertNotIn("subagent job row(s)", text)

        # If 2 orphan rows exist (1 shell + 1 settled/missing subagent), report both categories clearly.
        class FakeOwnerMixed(FakeOwner):
            def observe(self):
                # One shell row, one idle child and one child that is still running.
                self.orphan_job_count = 3
                self.orphan_shell_count = 1
                self.orphan_children = ["ses_idle", row["parent"]]
                return {}

        out2 = StringIO()
        out2.isatty = lambda: True
        with (
            patch.object(repair.sys, "platform", "linux"),
            patch.object(repair.os, "geteuid", return_value=1000),
            patch.dict(repair.os.environ, {}, clear=True),
            patch.object(repair.os.path, "lexists", return_value=False),
            patch.object(repair.sys.stdin, "isatty", return_value=True),
            patch.object(repair, "_require_foreground"),
            patch.object(
                box,
                "find_workspace",
                return_value=(Path("/tmp/ws/workspace.json"), data),
            ),
            patch.object(box, "_stop_guard_binding", return_value=((), None)),
            patch.object(
                box,
                "_ordinary_workspace_route",
                return_value=contextlib.nullcontext(lambda: None),
            ),
            patch.object(
                repair.workspace_service, "controller_running", return_value=True
            ),
            patch.object(
                repair.workspace_service,
                "_attach_control",
                return_value=contextlib.nullcontext(attached),
            ),
            patch.object(repair, "Owner", FakeOwnerMixed),
            contextlib.redirect_stdout(out2),
        ):
            rc2 = repair.guide(box, args)
        self.assertEqual(rc2, 0)
        text2 = out2.getvalue()
        self.assertIn("Found 1 subagent job row(s) with no half-written reply", text2)
        self.assertIn("Note: 1 subagent(s) are running without a half-written", text2)
        self.assertIn("Found 1 running shell job row(s)", text2)

    def test_observer_rejects_recovery_only_job_reference_and_non_leaf_in_discovery(
        self,
    ):
        parent = "ses_" + "1" * 26
        rec_child = "ses_" + "2" * 26
        nonleaf = "ses_" + "3" * 26
        grandchild = "ses_" + "4" * 26
        compacting = "ses_" + "5" * 26
        clean_jobless = "ses_" + "6" * 26
        with contextlib.closing(sqlite3.connect(":memory:")) as db:
            for table, cols in _SCHEMA_242.items():
                defs = ", ".join(
                    f"{name} {kind}"
                    + (
                        " PRIMARY KEY"
                        if name in ("id", "notification_id")
                        and not (table == "job" and name == "id")
                        else ""
                    )
                    for kind, names in cols.items()
                    for name in names.split()
                )
                db.execute(f"CREATE TABLE {table} ({defs})")
            db.executemany(
                "INSERT INTO session_v2 (id, project_id, workspace_id, parent_id, directory, agent, time_compacting) "
                "VALUES (?, 'proj', 'ws', ?, '/demo', 'general', ?)",
                [
                    (parent, None, None),
                    (rec_child, parent, None),
                    (nonleaf, parent, None),
                    (grandchild, nonleaf, None),
                    (compacting, parent, 999),
                    (clean_jobless, parent, None),
                ],
            )
            for idx, sid in enumerate(
                (rec_child, nonleaf, grandchild, compacting, clean_jobless), 1
            ):
                db.execute(
                    "INSERT INTO session_message (id, session_id, type, seq, time_created, data) "
                    "VALUES (?, ?, 'assistant', 1, 10, '{\"time\":{\"created\":10}}')",
                    (f"msg_{idx:026d}", sid),
                )
            # Corrupt/recovery-only job row referencing rec_child ONLY inside recovery.childSessionID!
            db.execute(
                "INSERT INTO job (notification_id, id, session_id, child_session_id, kind, status, recovery) "
                "VALUES (?, 'job_other', ?, NULL, 'subagent', 'running', ?)",
                (
                    "msg_" + "9" * 26,
                    parent,
                    json.dumps(
                        {
                            "kind": "subagent",
                            "parentSessionID": parent,
                            "childSessionID": rec_child,
                            "agent": "General",
                        }
                    ),
                ),
            )
            caps = observer._probe_schema(db)
            db.set_authorizer(observer._authorizer(sqlite3))
            try:
                discovered = observer._rows(db, Path("/demo"), None, caps)
                self.assertEqual(
                    [r["session"] for r in discovered], [grandchild, clean_jobless]
                )
                self.assertEqual(discovered[0]["root"], parent)
                # Targeted read on rec_child MUST see job_count == 1 (not jobless!) and _session_absent == False.
                rec_row = observer._rows(
                    db,
                    Path("/demo"),
                    [{"session": rec_child, "message": "msg_" + "0" * 25 + "1"}],
                    caps,
                )[0]
                self.assertEqual(rec_row["job_count"], 1)
                self.assertIsNone(rec_row["job"])
                self.assertFalse(repair._candidate(rec_row))
                self.assertFalse(observer._session_absent(db, rec_child, caps))
            finally:
                db.set_authorizer(lambda *_: sqlite3.SQLITE_OK)

    def test_probe_is_get_only_and_rejects_an_active_parent(self):
        row = candidate()
        settings = {
            "endpoint": {"url": "http://127.0.0.1:12345", "password": "synthetic"},
            "directory": "/demo",
            "version": "2.5.1",
            "target": {
                key: row[key] for key in ("session", "parent", "agent", "message")
            },
            "expect": "tail",
        }
        info = {"version": "2.5.1", "pid": 42, "urls": [settings["endpoint"]["url"]]}
        mocked_request = Mock(
            side_effect=[info, {"data": {row["parent"]: {"type": "running"}}}]
        )
        scope = {"__name__": "_offline_repair", "__package__": None}
        exec(repair._probe_worker_source(box.PACKAGE), scope)
        output = StringIO()
        with (
            patch.object(scope["os"], "getcwd", return_value="/demo"),
            patch.dict(scope, endpoint_request=Mock(return_value=mocked_request)),
            patch.object(sys, "stdin", StringIO(json.dumps(settings))),
            contextlib.redirect_stdout(output),
        ):
            scope["main"](["interrupted-repair-probe", "/synthetic/opencode"])
        self.assertEqual(json.loads(output.getvalue())["check"], "active")
        self.assertEqual(
            [call.args for call in mocked_request.call_args_list],
            [
                ("GET", "/api/info"),
                ("GET", "/api/session/active"),
            ],
        )

    def test_isolated_bridge_discard_prechecks_request_budget_before_delete(self):
        row = candidate()
        target = {key: row[key] for key in ("session", "parent", "agent", "message")}
        # 7 fixed pre-delete requests + P message pages:
        # P=31 -> reads=38, reads+3=41 > 40 -> refuses BEFORE issuing DELETE!
        with (
            tempfile.TemporaryDirectory() as directory,
            _mock_server(directory, row, version="2.5.1", message_pages=31) as (
                url,
                state,
            ),
        ):
            result = _run_probe(
                directory,
                {
                    "endpoint": {"url": url, "password": "synthetic"},
                    "directory": directory,
                    "version": "2.5.1",
                    "target": target,
                    "expect": "tail",
                    "action": "discard",
                },
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(state["deleted"], set())
            self.assertEqual(
                sum(method == "DELETE" for method, _ in state["requests"]), 0
            )

        # Exact boundary P=30 -> reads=37, reads+3=40 -> DELETE + GET 404 + /api/info succeed!
        with (
            tempfile.TemporaryDirectory() as directory,
            _mock_server(directory, row, version="2.5.1", message_pages=30) as (
                url,
                state,
            ),
        ):
            result = _run_probe(
                directory,
                {
                    "endpoint": {"url": url, "password": "synthetic"},
                    "directory": directory,
                    "version": "2.5.1",
                    "target": target,
                    "expect": "tail",
                    "action": "discard",
                },
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                json.loads(result.stdout),
                {"pid": 42, "active": [], "check": "discarded"},
            )
            self.assertEqual(state["deleted"], {row["session"]})

        # Long subagent transcripts whose 100-message page exceeds 2 MiB still verify & discard cleanly.
        with (
            tempfile.TemporaryDirectory() as directory,
            _mock_server(
                directory,
                row,
                version="2.5.1",
                message_pad_bytes=3 * 1024 * 1024,
            ) as (url, state),
        ):
            result = _run_probe(
                directory,
                {
                    "endpoint": {"url": url, "password": "synthetic"},
                    "directory": directory,
                    "version": "2.5.1",
                    "target": target,
                    "expect": "tail",
                    "action": "discard",
                },
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                json.loads(result.stdout),
                {"pid": 42, "active": [], "check": "discarded"},
            )
            self.assertEqual(state["deleted"], {row["session"]})

    def test_guide_allows_devices_and_podman_args_and_pins_local_engine(self):
        ident = "a" * 64
        base_data = {
            "id": "88e91d73d2dd4361bfad1e3cb219f30c",
            "project": "/demo",
            "home": "/home/demo",
            "home_volume": "home-demo",
            "container": ident,
            "opencode_version": "2.5.1",
            "ready": True,
        }
        running_info = {
            "Id": ident,
            "State": {
                "Running": True,
                "Paused": False,
                "Restarting": False,
                "Pid": 4242,
                "Status": "running",
                "StartedAt": "2026-12-01T00:00:00Z",
            },
            "HostConfig": {
                "Devices": [
                    {
                        "PathOnHost": "/dev/kvm",
                        "PathInContainer": "/dev/kvm",
                        "CgroupPermissions": "rwm",
                    }
                ]
            },
            "Mounts": [
                {"Type": "bind", "Source": "/demo", "Destination": "/demo"},
                {
                    "Type": "volume",
                    "Source": "/private/volumes/home-demo/_data",
                    "Destination": "/home/demo",
                    "Name": "home-demo",
                },
                {"Type": "bind", "Source": "/extra/host", "Destination": "/extra"},
            ],
        }
        pinned_env = {"HOME": "/home/tester", "PATH": "/usr/bin:/bin", "X_PINNED": "1"}
        fallback_env = {"HOME": "/home/tester", "PATH": "/usr/bin:/bin"}

        two_mounts = running_info["Mounts"][:2]
        device_only_info = {**running_info, "Mounts": two_mounts}
        podman_args_data = {**base_data, "podman_args": ["--volume=/extra/host:/extra"]}

        # Confirm _verified_mounts enforces exact 2 mounts unless podman_args is saved,
        # allows extra mounts outside home with podman_args, and rejects missing/duplicate/shadowing mounts.
        self.assertTrue(repair._verified_mounts(box, base_data, device_only_info))
        self.assertFalse(repair._verified_mounts(box, base_data, running_info))
        self.assertTrue(repair._verified_mounts(box, podman_args_data, running_info))
        self.assertFalse(
            repair._verified_mounts(
                box,
                podman_args_data,
                {**running_info, "Mounts": running_info["Mounts"][1:]},
            )
        )
        self.assertFalse(
            repair._verified_mounts(
                box,
                podman_args_data,
                {
                    **running_info,
                    "Mounts": [running_info["Mounts"][0], running_info["Mounts"][2]],
                },
            )
        )
        # Reject extra mount shadowing home subpaths or duplicating required destinations.
        self.assertFalse(
            repair._verified_mounts(
                box,
                podman_args_data,
                {
                    **running_info,
                    "Mounts": [
                        *two_mounts,
                        {
                            "Type": "bind",
                            "Source": "/other",
                            "Destination": "/home/demo/.local/share/opencode",
                        },
                    ],
                },
            )
        )
        self.assertFalse(
            repair._verified_mounts(
                box,
                podman_args_data,
                {**running_info, "Mounts": [*two_mounts, two_mounts[0]]},
            )
        )

        # Typical Linux layout: project directory inside $HOME (/home/demo/devel/project under /home/demo).
        home_project_data = {
            **base_data,
            "project": "/home/demo/devel/project",
            "devices": ["/dev/kvm:rw"],
        }
        home_project_mounts = [
            {
                "Type": "volume",
                "Source": "/private/volumes/home-demo/_data",
                "Destination": "/home/demo",
                "Name": "home-demo",
            },
            {
                "Type": "bind",
                "Source": "/home/demo/devel/project",
                "Destination": "/home/demo/devel/project",
            },
        ]
        self.assertTrue(
            repair._verified_mounts(
                box, home_project_data, {**running_info, "Mounts": home_project_mounts}
            )
        )
        home_project_podman = {
            **home_project_data,
            "podman_args": ["--volume=/extra/host:/extra"],
        }
        self.assertTrue(
            repair._verified_mounts(
                box,
                home_project_podman,
                {
                    **running_info,
                    "Mounts": [
                        *home_project_mounts,
                        {
                            "Type": "bind",
                            "Source": "/extra/host",
                            "Destination": "/extra",
                        },
                    ],
                },
            )
        )
        self.assertFalse(
            repair._verified_mounts(
                box,
                home_project_podman,
                {
                    **running_info,
                    "Mounts": [
                        *home_project_mounts,
                        {
                            "Type": "bind",
                            "Source": "/other",
                            "Destination": "/home/demo/.local/share/opencode",
                        },
                    ],
                },
            )
        )
        self.assertFalse(
            repair._verified_mounts(
                box,
                home_project_podman,
                {
                    **running_info,
                    "Mounts": [*home_project_mounts, home_project_mounts[1]],
                },
            )
        )

        # Stopped device-mapped container also passes _interrupted_repair_hint_stopped.
        stopped_device = {
            **device_only_info,
            "State": {"Running": False, "Pid": 0, "Status": "exited"},
        }
        with patch.object(box, "_inspect_sync_container", return_value=stopped_device):
            self.assertTrue(
                box._interrupted_repair_hint_stopped(
                    {**base_data, "devices": ["/dev/kvm:rw"]}, {"Id": ident}
                )
            )

        cases = (
            ("kvm-pinned-engine", {"devices": ["/dev/kvm:rw"]}, pinned_env, pinned_env),
            ("kvm-fallback-env", {"devices": ["/dev/kvm:rw"]}, None, fallback_env),
            (
                "podman-args",
                {
                    "podman_args": [
                        "--group-add=keep-groups",
                        "--volume=/extra/host:/extra",
                    ]
                },
                None,
                fallback_env,
            ),
            (
                "devices-and-podman-args",
                {
                    "devices": ["/dev/kvm:rw"],
                    "podman_args": ["--group-add=keep-groups"],
                },
                pinned_env,
                pinned_env,
            ),
        )
        for label, extra, client_env, expected_env in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                ws_path = Path(tmp) / "workspace.json"
                data = {**base_data, **extra}
                args = Mock(project="/demo", workspace=None)
                fake_stream = Mock(fileno=Mock(return_value=99))
                attached = repair.workspace_service.AttachedControl(
                    {"url": "http://127.0.0.1:12345", "password": "synthetic"},
                    fake_stream,
                    1234,
                )
                captured_envs = []

                def fake_inspect(d, *, local_only=False, env=None, **_kwargs):
                    self.assertTrue(local_only)
                    captured_envs.append(dict(env) if env is not None else None)
                    return running_info if data.get("podman_args") else device_only_info

                clean_env = {"PATH": "/usr/bin:/bin", "HOME": "/home/tester"}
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
                        patch.object(
                            box, "find_workspace", return_value=(ws_path, data)
                        )
                    )
                    stack.enter_context(
                        patch.object(
                            box,
                            "_ordinary_workspace_route",
                            return_value=contextlib.nullcontext(lambda: None),
                        )
                    )
                    stack.enter_context(
                        patch.object(
                            box, "_stop_guard_binding", return_value=((), None)
                        )
                    )
                    stack.enter_context(
                        patch.object(
                            box, "maintenance_host_env", return_value=dict(fallback_env)
                        )
                    )
                    client_engine_mock = stack.enter_context(
                        patch.object(
                            box.runtime_safeguard,
                            "client_engine",
                            return_value=dict(client_env)
                            if client_env is not None
                            else None,
                        )
                    )
                    stack.enter_context(
                        patch.object(box, "inspect_owned", side_effect=fake_inspect)
                    )
                    stack.enter_context(
                        patch.object(
                            repair.workspace_control,
                            "disposal_observation",
                            return_value=("tok", False),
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
                            repair.Owner, "probe", return_value=(set(), "verified")
                        )
                    )
                    stack.enter_context(
                        patch.object(repair.Owner, "observe", return_value={})
                    )
                    rc = repair.guide(box, args)
                self.assertEqual(rc, 0)
                self.assertIn("No eligible interrupted subagent runs", out.getvalue())
                self.assertTrue(captured_envs)
                self.assertTrue(all(env == expected_env for env in captured_envs))
                if data.get("devices"):
                    client_engine_mock.assert_called_once_with(box, ws_path, data)
                else:
                    client_engine_mock.assert_not_called()

    def test_guide_reports_specific_actionable_refusals(self):
        base_data = {
            "id": "88e91d73d2dd4361bfad1e3cb219f30c",
            "project": "/demo",
            "home": "/home/demo",
            "home_volume": "home-demo",
            "container": "a" * 64,
            "opencode_version": "2.5.1",
            "ready": True,
        }
        args = Mock(project="/demo", workspace=None)
        clean_env = {"PATH": "/usr/bin:/bin", "HOME": "/home/tester"}
        cases = (
            ("missing", None, ((), None), clean_env, "No registered workspace"),
            (
                "incomplete-restore",
                {**base_data, "restore_incomplete": True, "ready": False},
                ((), None),
                clean_env,
                "incomplete restore",
            ),
            (
                "unready",
                {**base_data, "ready": False},
                ((), None),
                clean_env,
                "completed setup",
            ),
            (
                "unsupported-v1",
                {**base_data, "opencode_version": "1.19.5"},
                ((), None),
                clean_env,
                "OpenCode 2.x",
            ),
            (
                "unsupported-prerelease",
                {**base_data, "opencode_version": "2.5.1-beta.1"},
                ((), None),
                clean_env,
                "OpenCode 2.x",
            ),
            (
                "stop-guard-fence",
                base_data,
                ((), (1, 2, 3, 4)),
                clean_env,
                "runtime-safeguard",
            ),
            (
                "slot-volume",
                {**base_data, "slot_volume": "oc-box-slots-" + "a" * 32},
                ((), None),
                clean_env,
                "runtime-safeguard",
            ),
            (
                "container-env",
                base_data,
                ((), None),
                {**clean_env, "CONTAINER_HOST": "ssh://remote"},
                "CONTAINER_\\*.*DOCKER_HOST",
            ),
            (
                "podman-env",
                base_data,
                ((), None),
                {**clean_env, "PODMAN_CONNECTIONS_CONF": "/tmp/conn.json"},
                "PODMAN_\\*",
            ),
            (
                "storage-env",
                base_data,
                ((), None),
                {**clean_env, "STORAGE_DRIVER": "vfs"},
                "STORAGE_\\*",
            ),
            (
                "docker-host",
                base_data,
                ((), None),
                {**clean_env, "DOCKER_HOST": "unix:///tmp/docker.sock"},
                "DOCKER_HOST",
            ),
        )
        for label, data, guard_binding, env, pattern in cases:
            with (
                self.subTest(case=label),
                patch.dict(repair.os.environ, env, clear=True),
                patch.object(repair.os, "geteuid", return_value=1000),
                patch.object(repair.os.path, "lexists", return_value=False),
                patch.object(repair.sys.stdin, "isatty", return_value=True),
                patch.object(repair.sys.stdout, "isatty", return_value=True),
                patch.object(
                    box,
                    "find_workspace",
                    return_value=(Path("/tmp/ws/workspace.json"), data),
                ),
                patch.object(box, "_stop_guard_binding", return_value=guard_binding),
                self.assertRaisesRegex(box.BoxError, pattern),
            ):
                repair.guide(box, args)

    def test_sync_sessions_repair_hint_matches_canonical_2x_and_allows_devices(self):
        pending_err = box.HistoryPending("unsettled")
        pending_err.history_pending_reason = "assistant-tail"
        cases = (
            ("2.5.1-kvm", "2.5.1", {"devices": ["/dev/kvm:rw"]}, True),
            (
                "2.4.2-podman-args",
                "2.4.2",
                {"podman_args": ["--group-add=keep-groups"]},
                True,
            ),
            ("prerelease-refused", "2.5.1-beta.1", {}, False),
            ("v1-refused", "1.19.5", {}, False),
        )
        for label, version, extra, expected in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                ws_path = Path(tmp) / "workspace.json"
                data = {
                    "id": "88e91d73d2dd4361bfad1e3cb219f30c",
                    "project": tmp,
                    "home": "/home/demo",
                    "home_volume": "home-demo",
                    "opencode_version": version,
                    "ready": True,
                    **extra,
                }
                report = box.history_recovery.Report(manual=True)
                token = box.history_recovery.REPORT.set(report)
                counts = {
                    "sessions": 0,
                    "exported": 0,
                    "interrupted": 0,
                    "pending": 0,
                    "unchanged": 0,
                    "updated": 0,
                }
                try:
                    with (
                        patch.object(
                            box,
                            "refresh_sessions",
                            return_value={"sessions": ["ses_child_1"], "synced": {}},
                        ),
                        patch.object(
                            box, "export_container_session", side_effect=pending_err
                        ),
                        patch.object(
                            box.runtime_safeguard, "current", return_value=None
                        ),
                        self.assertRaises(box.HistoryPending),
                    ):
                        box._sync_sessions(ws_path, data, 0.0, "live", counts)
                finally:
                    box.history_recovery.REPORT.reset(token)
                self.assertEqual(report.review_interrupted, expected)

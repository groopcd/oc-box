"""Unit tests for LiveExportWorker, LiveBackgroundSync, and probe_activity_worker."""

import ast
import base64
import contextlib
import fcntl
import http.server
import io
import json
import os
from pathlib import Path
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlparse

from oc_box import (
    history_reader,
    history_recovery,
    host_archive_service,
    live_history_sync as lhs,
    oc_box as box,
    opencode_v2_io,
    runtime_safeguard,
    workspace_control,
    workspace_preferences as preferences,
    workspace_service,
)


class _MockLoopbackServer:
    """Configurable HTTP/1.1 keep-alive mock OpenCode loopback server."""

    def __init__(self, directory, password="mock-loopback-password"):
        self.directory = directory
        self.password = password
        self.expected_auth = "Basic " + base64.b64encode(
            ("opencode:" + password).encode("utf-8")
        ).decode("ascii")
        self.lock = threading.Lock()
        self.sessions = {}  # sid -> {"info": ..., "messages": ..., "export_messages": optional}
        self.active = {}  # sid -> {"type": "running"}
        self.jobs = []  # [{"id": ..., "sessionID": ..., "kind": ..., "status": ...}]
        self.page_size = 100
        self.connections = 0
        self.request_log = []
        self.drop_on_path = None  # substring that causes abrupt TCP close
        self.bad_json_on_path = None
        self.status_on_path = {}  # substring -> status code
        self.delay_on_path = {}  # substring -> seconds
        self.raw_export_override = {}  # sid -> raw bytes
        self.activity_hook = None  # optional callback(count) -> mutate active/jobs
        self._activity_calls = 0

        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            disable_nagle_algorithm = True

            def log_message(self, format, *args):
                return

            def setup(self):
                with outer.lock:
                    outer.connections += 1
                super().setup()

            def _send(self, status, body_bytes, content_type="application/json"):
                self.send_response(status)
                if content_type:
                    self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body_bytes)))
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                if body_bytes:
                    self.wfile.write(body_bytes)
                    self.wfile.flush()

            def do_GET(self):
                if self.headers.get("Authorization") != outer.expected_auth:
                    self._send(401, b'{"_tag":"UnauthorizedError"}')
                    return
                with outer.lock:
                    outer.request_log.append(self.path)
                    drop = outer.drop_on_path
                    bad_json = outer.bad_json_on_path
                    status_map = dict(outer.status_on_path)
                    delay_map = dict(outer.delay_on_path)
                    hook = outer.activity_hook
                for needle, secs in delay_map.items():
                    if needle in self.path:
                        time.sleep(secs)
                if drop and drop in self.path:
                    self.close_connection = True
                    try:
                        self.connection.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    self.connection.close()
                    return
                if bad_json and bad_json in self.path:
                    self._send(200, b"{not-valid-json")
                    return
                for needle, code in status_map.items():
                    if needle in self.path:
                        self._send(code, b'{"error":"injected"}')
                        return

                parsed = urlparse(self.path)
                path = parsed.path
                qs = parse_qs(parsed.query)

                if path == "/api/project":
                    self._send(200, b"[]")
                    return

                if path == "/api/session/active":
                    with outer.lock:
                        outer._activity_calls += 1
                        call_n = outer._activity_calls
                    if callable(hook):
                        hook(call_n)
                    with outer.lock:
                        body = json.dumps({"data": outer.active}).encode("utf-8")
                    self._send(200, body)
                    return

                if path == "/api/experimental/job":
                    with outer.lock:
                        body = json.dumps({"data": outer.jobs}).encode("utf-8")
                    self._send(200, body)
                    return

                if path == "/api/session":
                    with outer.lock:
                        items = [
                            entry["info"]
                            for entry in outer.sessions.values()
                            if entry["info"].get("location", {}).get("directory")
                            == outer.directory
                        ]
                        page_size = outer.page_size
                    start = int(qs.get("cursor", ["0"])[0])
                    chunk = items[start : start + page_size]
                    nxt = (
                        str(start + page_size)
                        if start + page_size < len(items)
                        else None
                    )
                    body = json.dumps(
                        {"data": chunk, "cursor": {"previous": None, "next": nxt}}
                    ).encode("utf-8")
                    self._send(200, body)
                    return

                if path.startswith("/api/session/") and path.endswith("/message"):
                    sid = path[len("/api/session/") : -len("/message")]
                    with outer.lock:
                        entry = outer.sessions.get(sid)
                        page_size = outer.page_size
                    if entry is None:
                        self._send(404, b'{"error":"not-found"}')
                        return
                    msgs = entry["messages"]
                    start = int(qs.get("cursor", ["0"])[0])
                    chunk = msgs[start : start + page_size]
                    nxt = (
                        str(start + page_size)
                        if start + page_size < len(msgs)
                        else None
                    )
                    body = json.dumps(
                        {"data": chunk, "cursor": {"previous": None, "next": nxt}}
                    ).encode("utf-8")
                    self._send(200, body)
                    return

                if path.startswith("/api/experimental/session/") and path.endswith(
                    "/export"
                ):
                    sid = path[len("/api/experimental/session/") : -len("/export")]
                    with outer.lock:
                        raw_override = outer.raw_export_override.get(sid)
                        entry = outer.sessions.get(sid)
                    if raw_override is not None:
                        self._send(200, raw_override)
                        return
                    if entry is None:
                        self._send(404, b'{"error":"not-found"}')
                        return
                    exp_msgs = entry.get("export_messages", entry["messages"])
                    body = json.dumps(
                        {"data": {"info": entry["info"], "messages": exp_msgs}},
                        separators=(",", ":"),
                    ).encode("utf-8")
                    self._send(200, body)
                    return

                self._send(404, b'{"error":"unknown"}')

        class Server(http.server.ThreadingHTTPServer):
            allow_reuse_address = True
            daemon_threads = True

            def handle_error(self, request, client_address):
                exc = sys.exc_info()[1]
                if isinstance(exc, (BrokenPipeError, ConnectionResetError)):
                    return
                super().handle_error(request, client_address)

        self._server = Server(("127.0.0.1", 0), Handler)
        self.port = self._server.server_port
        self.url = f"http://127.0.0.1:{self.port}"
        self.endpoint = {"url": self.url, "password": self.password}
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self._thread.start()

    def add_session(
        self,
        sid,
        *,
        title="Session",
        updated=1700000001000,
        parent_id=None,
        messages=None,
        export_messages=None,
    ):
        info = {
            "id": sid,
            "projectID": "60553daf96b5e7f395efb22c7af4cb4f923a16b3",
            "cost": 0,
            "tokens": {
                "input": 5,
                "output": 5,
                "reasoning": 0,
                "cache": {"read": 0, "write": 0},
            },
            "time": {"created": 1700000000000, "updated": updated, "idle": updated},
            "title": title,
            "location": {"directory": self.directory},
        }
        if parent_id is not None:
            info["parentID"] = parent_id
        msgs = (
            messages
            if messages is not None
            else [
                {
                    "id": f"msg_{sid}_1",
                    "type": "user",
                    "text": f"prompt for {sid}",
                    "time": {"created": 1700000000100},
                }
            ]
        )
        entry = {"info": info, "messages": msgs}
        if export_messages is not None:
            entry["export_messages"] = export_messages
        with self.lock:
            self.sessions[sid] = entry

    def close(self):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)


class LiveExportWorkerTests(unittest.TestCase):
    def setUp(self):
        self.project_dir = "/tmp/synthetic-live-project"
        self.srv = _MockLoopbackServer(self.project_dir)
        self.addCleanup(self.srv.close)

    def _worker(self, **kwargs):
        return lhs.LiveExportWorker(
            self.srv.endpoint,
            self.project_dir,
            local=True,
            version="2.5.0",
            **kwargs,
        )

    def test_sessions_export_wire_activity_and_keepalive_reuse(self):
        self.srv.page_size = 1
        self.srv.add_session("ses_a", title="Alpha", updated=100)
        self.srv.add_session(
            "ses_b",
            title="Beta",
            updated=200,
            messages=[
                {"id": "msg_b1", "type": "user", "text": "hi", "time": {"created": 1}},
                {
                    "id": "msg_b2",
                    "type": "assistant",
                    "time": {"created": 2, "completed": 3},
                },
            ],
        )

        with self._worker() as worker:
            inv = worker.sessions()
            self.assertEqual([s["id"] for s in inv], ["ses_a", "ses_b"])
            exp_a = worker.export("ses_a")
            self.assertEqual(exp_a["info"]["title"], "Alpha")
            exp_b = worker.export("ses_b")
            self.assertEqual(len(exp_b["messages"]), 2)
            wire_a = worker.export("ses_a", wire=True)
            self.assertIsInstance(wire_a, bytes)
            self.assertTrue(wire_a.startswith(b'{"data":'))
            self.assertEqual(json.loads(wire_a)["data"]["info"]["id"], "ses_a")
            act = worker.activity()
            self.assertEqual(act["active"], {"data": {}})
            self.assertEqual(act["jobs"], {"data": []})
            # Repeat several more requests to prove keep-alive single TCP connection!
            for _ in range(5):
                worker.activity()

        self.assertEqual(self.srv.connections, 1)

    def test_pending_messages_keep_worker_alive_and_interrupted_superseded(self):
        # Running shell -> UNSETTLED (running-shell), worker stays alive!
        self.srv.add_session(
            "ses_shell",
            messages=[
                {"id": "msg_s1", "type": "shell", "status": "running"},
            ],
        )
        # Assistant tail -> UNSETTLED (assistant-tail)
        self.srv.add_session(
            "ses_tail",
            messages=[
                {"id": "msg_t1", "type": "assistant", "time": {"created": 1}},
            ],
        )
        # Export mismatch -> CHANGED (source-changed)
        self.srv.add_session(
            "ses_changed",
            messages=[
                {"id": "msg_c1", "type": "user", "text": "hi", "time": {"created": 1}}
            ],
            export_messages=[],
        )
        # Superseded unfinished assistant followed by settled user message -> ocBoxInterrupted!
        settled = {
            "id": "msg_ok2",
            "type": "user",
            "text": "after",
            "time": {"created": 2},
        }
        self.srv.add_session(
            "ses_superseded",
            messages=[
                {"id": "msg_dead1", "type": "assistant", "time": {"created": 1}},
                settled,
            ],
            export_messages=[settled],
        )

        with self._worker() as worker:
            for sid, reason in (
                ("ses_shell", "running-shell"),
                ("ses_tail", "assistant-tail"),
                ("ses_changed", "source-changed"),
            ):
                with self.assertRaises(lhs.LiveWorkerError) as ctx:
                    worker.export(sid)
                self.assertEqual(ctx.exception.category, "pending")
                self.assertEqual(ctx.exception.returncode, 2)
                self.assertEqual(ctx.exception.history_pending_reason, reason)

            # Worker is STILL alive and serves the next request cleanly!
            exp = worker.export("ses_superseded")
            self.assertEqual(exp[opencode_v2_io.INTERRUPTED], {"assistant": 1})
            self.assertEqual(exp["messages"], [settled])
            # Wire mode with ocBoxInterrupted re-encodes envelope cleanly.
            wire = worker.export("ses_superseded", wire=True)
            self.assertEqual(
                json.loads(wire)["data"][opencode_v2_io.INTERRUPTED], {"assistant": 1}
            )

    def test_idle_export_omits_unsettled_entries(self):
        kept = {"id": "msg_u1", "type": "user", "text": "hi", "time": {"created": 1}}
        self.srv.add_session(
            "ses_cut",
            messages=[
                kept,
                {"id": "msg_s1", "type": "shell", "status": "running"},
                {"id": "msg_t1", "type": "assistant", "time": {"created": 2}},
            ],
            export_messages=[kept],
        )
        with self._worker() as worker:
            refused = worker.run("export", session="ses_cut")
            self.assertEqual(refused.returncode, 2)
            result = worker.run("export", session="ses_cut", idle=True)
            self.assertEqual(result.returncode, 0)
            exported = json.loads(result.stdout)
            self.assertEqual(exported["messages"], [kept])
            self.assertEqual(exported[opencode_v2_io.INTERRUPTED], {"assistant": 2})
            with self.assertRaises(lhs.LiveWorkerError):
                worker.run("sessions", idle=True)

    def test_transport_loss_sets_audited_disconnect_and_refuses_reuse(self):
        self.srv.add_session("ses_drop")
        self.srv.drop_on_path = "/export"

        worker = self._worker()
        try:
            worker.start()
            with self.assertRaises(lhs.LiveWorkerError) as ctx:
                worker.export("ses_drop")
            self.assertEqual(ctx.exception.category, "transport")
            self.assertEqual(
                ctx.exception.fixed_message, opencode_v2_io.HISTORY_TRANSPORT
            )
            self.assertEqual(ctx.exception.returncode, 2)
            self.assertTrue(ctx.exception.history_source_read_failed)
            self.assertTrue(ctx.exception.history_audited_disconnect)

            # No auto-restart / no replay: any further call MUST fail with "closed"!
            with self.assertRaises(lhs.LiveWorkerError) as ctx2:
                worker.sessions()
            self.assertEqual(ctx2.exception.category, "closed")
        finally:
            # Worker exited cleanly with code 2 after fatal HISTORY_TRANSPORT frame.
            worker.close()

    def test_run_returns_completed_process_markers_for_transport_loss(self):
        self.srv.add_session("ses_drop_cp")
        self.srv.drop_on_path = "/export"
        with self._worker() as worker:
            res = worker.run("export", session="ses_drop_cp")
            self.assertEqual(res.returncode, 2)
            self.assertEqual(
                opencode_v2_io.fixed_message(res.stderr),
                opencode_v2_io.HISTORY_TRANSPORT,
            )

    def test_strict_eof_and_cleanup_failure_detection(self):
        # Rogue worker writes trailing garbage after handshake & exits 0 -> cleanup failure!
        rogue_script = (
            "import json, sys\n"
            "sys.stdin.readline()\n"
            f"sys.stdout.write(json.dumps({{'protocol': {lhs.PROTOCOL!r}}}) + '\\n')\n"
            "sys.stdout.flush()\n"
            "sys.stdin.read()\n"
            "sys.stdout.write('TRAILING')\n"
            "sys.stdout.flush()\n"
        )
        worker = lhs.LiveExportWorker(
            self.srv.endpoint,
            self.project_dir,
            command=[sys.executable, "-c", rogue_script],
        )
        worker.start()
        with self.assertRaises(lhs.LiveWorkerError) as ctx:
            worker.close()
        self.assertEqual(ctx.exception.category, "cleanup")
        self.assertTrue(ctx.exception.history_source_cleanup_failed)

    def test_abort_event_interrupts_slow_read_and_reaps_cleanly(self):
        self.srv.add_session("ses_slow")
        self.srv.delay_on_path["/export"] = 1.5
        abort = threading.Event()
        worker = self._worker(abort_event=abort)
        worker.start()
        timer = threading.Timer(0.15, abort.set)
        timer.start()
        t0 = time.monotonic()
        try:
            with self.assertRaises(lhs.LiveWorkerError) as ctx:
                worker.export("ses_slow", timeout=5.0)
            self.assertEqual(ctx.exception.category, "aborted")
            self.assertLess(time.monotonic() - t0, 1.0)
        finally:
            timer.cancel()
            worker.close()

    def test_supplied_gate_guards_the_spawn_and_every_write_to_the_child(self):
        self.srv.add_session("ses_a")
        entries, refusing = [], threading.Event()

        class Refused(Exception):
            pass

        @contextlib.contextmanager
        def gate():
            if refusing.is_set():
                raise Refused
            entries.append(True)
            yield

        with self._worker(gate=gate) as worker:
            self.assertEqual(len(entries), 2)  # the spawn and the handshake
            worker.export("ses_a")
            self.assertEqual(len(entries), 3)
            served = len(self.srv.request_log)
            self.assertGreater(served, 0)
            refusing.set()
            with self.assertRaises(Refused):
                worker.export("ses_a")
        self.assertEqual(len(self.srv.request_log), served)

    def test_context_manager_attaches_cleanup_failed_to_body_exception(self):
        rogue_script = (
            "import json, sys\n"
            "sys.stdin.readline()\n"
            f"sys.stdout.write(json.dumps({{'protocol': {lhs.PROTOCOL!r}}}) + '\\n')\n"
            "sys.stdout.flush()\n"
            "sys.stdin.read()\n"
            "sys.stdout.write('EXTRA')\n"
            "sys.stdout.flush()\n"
        )
        worker = lhs.LiveExportWorker(
            self.srv.endpoint,
            self.project_dir,
            command=[sys.executable, "-c", rogue_script],
        )
        with self.assertRaises(RuntimeError) as ctx:
            with worker:
                raise RuntimeError("body-error")
        self.assertEqual(str(ctx.exception), "body-error")
        self.assertTrue(getattr(ctx.exception, "history_source_cleanup_failed", False))

    def test_checked_export_if_not_match_short_circuits_and_detects_single_bit_change(
        self,
    ):
        self.srv.add_session("ses_digest", title="Original title", updated=100)
        with self._worker() as worker:
            # First export returns full payload + 64-hex raw-export digest.
            data, sha1, unchanged, interrupted = worker.export_checked("ses_digest")
            self.assertFalse(unchanged)
            self.assertFalse(interrupted)
            self.assertEqual(data["info"]["title"], "Original title")
            self.assertRegex(sha1, r"^[0-9a-f]{64}$")

            # Matching if_not_match returns unchanged=True with no payload body.
            data2, sha2, unchanged2, interrupted2 = worker.export_checked(
                "ses_digest", if_not_match=sha1
            )
            self.assertIsNone(data2)
            self.assertEqual(sha2, sha1)
            self.assertTrue(unchanged2)
            self.assertFalse(interrupted2)

            # Even wire=True supports unchanged short-circuit cleanly.
            wdata, wsha, wunchanged, _ = worker.export_checked(
                "ses_digest", wire=True, if_not_match=sha1
            )
            self.assertIsNone(wdata)
            self.assertEqual(wsha, sha1)
            self.assertTrue(wunchanged)

            # 1-bit change in session content (same updated timestamp!) invalidates
            # digest and returns the full updated export immediately.
            with self.srv.lock:
                self.srv.sessions["ses_digest"]["info"]["title"] = "Original titlf"
            data3, sha3, unchanged3, _ = worker.export_checked(
                "ses_digest", if_not_match=sha1
            )
            self.assertFalse(unchanged3)
            self.assertNotEqual(sha3, sha1)
            self.assertEqual(data3["info"]["title"], "Original titlf")

            # Trailing unfinished assistant still raises pending even with if_not_match.
            with self.srv.lock:
                self.srv.sessions["ses_digest"]["messages"].append(
                    {
                        "id": "msg_unfinished_tail",
                        "type": "assistant",
                        "time": {"created": 101},
                        "content": [],
                    }
                )
            with self.assertRaises(lhs.LiveWorkerError) as pending_ctx:
                worker.export_checked("ses_digest", if_not_match=sha3)
            self.assertEqual(pending_ctx.exception.category, "pending")
            self.assertEqual(
                pending_ctx.exception.history_pending_reason, "assistant-tail"
            )

            # Invalid if_not_match fails closed with binding error.
            with self.assertRaises(lhs.LiveWorkerError) as bind_ctx:
                worker.export_checked("ses_digest", if_not_match="not-a-sha256")
            self.assertEqual(bind_ctx.exception.category, "binding")

    def test_forged_unchanged_reply_without_matching_digest_fails_closed(self):
        self.srv.add_session("ses_forged", title="Forged", updated=100)
        for case, sent_if_not_match, reply_sha in (
            ("mismatched-digest", "f" * 64, "0" * 64),
            ("unsolicited-unchanged", None, "0" * 64),
        ):
            with self.subTest(case=case):
                rogue = (
                    "import json, sys\n"
                    "sys.stdin.readline()\n"
                    f"sys.stdout.write(json.dumps({{'protocol': {lhs.PROTOCOL!r}}}) + '\\n')\n"
                    "sys.stdout.flush()\n"
                    "req = json.loads(sys.stdin.readline())\n"
                    f"sys.stdout.write(json.dumps({{'id': req['id'], 'unchanged': True, 'export_sha256': {reply_sha!r}, 'interrupted': False}}) + '\\n')\n"
                    "sys.stdout.flush()\n"
                    "sys.stdin.read()\n"
                )
                worker = lhs.LiveExportWorker(
                    self.srv.endpoint,
                    self.project_dir,
                    command=[sys.executable, "-c", rogue],
                )
                worker.start()
                try:
                    with self.assertRaises(lhs.LiveWorkerError) as ctx:
                        worker.export_checked(
                            "ses_forged", if_not_match=sent_if_not_match
                        )
                    self.assertEqual(ctx.exception.category, "protocol")
                finally:
                    worker.close()

    def test_checked_export_if_not_match_preserves_interrupted_and_active_refusal(self):
        self.srv.add_session("ses_omit", title="Superseded", updated=100)
        with self.srv.lock:
            # One superseded incomplete assistant followed by a completed turn.
            self.srv.sessions["ses_omit"]["messages"] = [
                {
                    "id": "msg_superseded_1",
                    "type": "assistant",
                    "time": {"created": 100},
                    "content": [],
                },
                {
                    "id": "msg_done_1",
                    "type": "user",
                    "time": {"created": 101},
                    "content": [{"type": "text", "text": "continue"}],
                },
            ]
            # Native export omits the unfinished superseded assistant.
            self.srv.sessions["ses_omit"]["export_messages"] = [
                self.srv.sessions["ses_omit"]["messages"][1]
            ]
        with self._worker() as worker:
            # First miss reports interrupted=True (consistent with hit!).
            data1, sha1, unchanged1, int1 = worker.export_checked("ses_omit")
            self.assertFalse(unchanged1)
            self.assertTrue(int1)
            self.assertEqual(data1[opencode_v2_io.INTERRUPTED], {"assistant": 1})

            # Fast-path hit also reports interrupted=True.
            data2, sha2, unchanged2, int2 = worker.export_checked(
                "ses_omit", if_not_match=sha1
            )
            self.assertIsNone(data2)
            self.assertEqual(sha2, sha1)
            self.assertTrue(unchanged2)
            self.assertTrue(int2)

            # Active session still refuses even when if_not_match matches!
            with self.srv.lock:
                self.srv.active = {"ses_omit": {"type": "running"}}
            with self.assertRaises(lhs.LiveWorkerError) as ctx:
                worker.export_checked("ses_omit", if_not_match=sha1)
            self.assertEqual(ctx.exception.category, "pending")
            self.assertEqual(ctx.exception.history_pending_reason, "active-session")

            # Adding a second omitted assistant changes the digest even if export bytes match.
            with self.srv.lock:
                self.srv.active = {}
                self.srv.sessions["ses_omit"]["messages"].insert(
                    1,
                    {
                        "id": "msg_superseded_2",
                        "type": "assistant",
                        "time": {"created": 100},
                        "content": [],
                    },
                )
            data3, sha3, unchanged3, int3 = worker.export_checked(
                "ses_omit", if_not_match=sha1
            )
            self.assertFalse(unchanged3)
            self.assertNotEqual(sha3, sha1)
            self.assertTrue(int3)
            self.assertEqual(data3[opencode_v2_io.INTERRUPTED], {"assistant": 2})


def _worker_functions():
    body = lhs.WORKER_SCRIPT.split('if __name__ == "__main__":', 1)[0]
    for line in (
        "os.environ.clear()\n",
        'os.environ.update({"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})\n',
        "os.umask(0o077)\n",
    ):
        body = body.replace(line, "")
    namespace = {}
    exec(compile(body, "<worker_script>", "exec"), namespace)
    return namespace


class WorkerConversationScopeTests(unittest.TestCase):
    """Sync covers the project's main conversations from any of its folders."""

    FOLDER = "/workspace/project"

    def database(
        self, root, *, vcs="git", project_column=True, worktree=FOLDER, pid="prj"
    ):
        path = Path(root) / "opencode.db"
        column = "project_id TEXT," if project_column else ""
        with contextlib.closing(sqlite3.connect(path)) as conn, conn:
            conn.executescript(
                f"""
                CREATE TABLE project (id TEXT PRIMARY KEY, worktree TEXT, vcs TEXT);
                CREATE TABLE session_v2 (
                    id TEXT PRIMARY KEY, {column} parent_id TEXT,
                    directory TEXT NOT NULL, title TEXT
                );
                CREATE TABLE session_message (
                    id TEXT PRIMARY KEY, session_id TEXT NOT NULL,
                    seq INTEGER NOT NULL, data TEXT NOT NULL
                );
                CREATE TABLE session_part (
                    message_id TEXT NOT NULL, session_id TEXT NOT NULL,
                    ordinal INTEGER NOT NULL, data TEXT NOT NULL,
                    PRIMARY KEY (message_id, ordinal)
                );
                """
            )
            conn.execute("INSERT INTO project VALUES (?, ?, ?)", (pid, worktree, vcs))
            rows = (
                ("ses_root", pid, None, self.FOLDER),
                ("ses_agent", pid, "ses_root", self.FOLDER),
                ("ses_before_git", "old", None, self.FOLDER),
                ("ses_moved", pid, None, "/elsewhere"),
                ("ses_moved_agent", pid, "ses_moved", "/elsewhere"),
                ("ses_other", "oth", None, "/other"),
            )
            for sid, project, parent, directory in rows:
                values = [sid, *([project] if project_column else []), parent]
                values += [directory, sid]
                conn.execute(
                    f"INSERT INTO session_v2 VALUES ({','.join('?' * len(values))})",
                    values,
                )
                conn.execute(
                    "INSERT INTO session_message VALUES (?, ?, 1, '{}')",
                    ("msg_" + sid, sid),
                )
        return path

    def hashed(self, **options):
        with tempfile.TemporaryDirectory(prefix="oc-box-scope-hashes-") as tmp:
            result = _worker_functions()["_db_session_hashes"](
                str(self.database(tmp, **options)),
                time.monotonic() + 30,
                directory=self.FOLDER,
            )
        self.assertTrue(result["available"], result)
        return set(result["hashes"])

    def test_checksums_cover_moved_main_conversations_and_no_agents(self):
        self.assertEqual(self.hashed(), {"ses_root", "ses_before_git", "ses_moved"})

    def test_checksums_cover_a_project_recorded_at_another_clone(self):
        self.assertEqual(
            self.hashed(worktree="/clone"),
            {"ses_root", "ses_before_git", "ses_moved"},
        )

    def test_checksums_keep_the_folder_rule_without_a_git_project(self):
        for name, options in (
            ("not git", {"vcs": None}),
            ("shared id of repositories without commits", {"pid": "global"}),
            ("schema without projects", {"project_column": False}),
        ):
            with self.subTest(name=name):
                self.assertEqual(self.hashed(**options), {"ses_root", "ses_before_git"})

    def test_live_listing_adds_the_git_projects_conversations_from_other_folders(
        self,
    ):
        functions = _worker_functions()

        def item(ident, project, directory=self.FOLDER):
            return {
                "id": ident,
                "projectID": project,
                "location": {"directory": directory},
            }

        root = item("ses_root", "prj")
        moved = item("ses_moved", "prj", "/elsewhere")
        git = {"id": "prj", "canonical": self.FOLDER, "vcs": "git"}
        failed = functions["_HTTPStatus"]

        class Client:
            def __init__(self, projects):
                self.projects = projects

            def get(self, path, deadline):
                if path == "/api/project":
                    if isinstance(self.projects, Exception):
                        raise self.projects
                    return self.projects
                whole = path.startswith("/api/session?project=")
                rows = [root, moved, item("ses_other", "oth", "/other")]
                return {"data": rows if whole else [root], "cursor": {"next": None}}

        def listed(projects):
            return functions["_session_inventory"](
                Client(projects), self.FOLDER, time.monotonic() + 30
            )

        self.assertEqual(listed([git]), [root, moved])
        self.assertEqual(listed([{**git, "vcs": None}]), [root])
        self.assertEqual(listed([{**git, "canonical": "/clone"}]), [root, moved])
        for code in (404, 500):
            with self.assertRaises(failed):
                listed(failed(code))
        for reply in ({"data": [git]}, [{"id": "prj", "vcs": "git"}]):
            with self.assertRaises(functions["FixedError"]):
                listed(reply)


class WorkerDbSessionHashesTests(unittest.TestCase):
    def test_worker_known_non_history_covers_audited_fts_and_legacy_tables(self):
        tree = ast.parse(lhs.WORKER_SCRIPT)
        fn = next(
            (
                node
                for node in tree.body
                if isinstance(node, ast.FunctionDef)
                and node.name == "_db_session_hashes"
            ),
            None,
        )
        self.assertIsNotNone(fn)
        extracted = {}
        for node in ast.walk(fn):
            if (
                isinstance(node, ast.Assign)
                and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
                and node.targets[0].id in ("tracked", "known_non_history")
                and isinstance(node.value, ast.Call)
                and isinstance(node.value.func, ast.Name)
                and node.value.func.id == "frozenset"
                and len(node.value.args) == 1
            ):
                extracted[node.targets[0].id] = frozenset(
                    ast.literal_eval(node.value.args[0])
                )
        self.assertEqual(set(extracted), {"tracked", "known_non_history"})
        tracked = extracted["tracked"]
        known_non_history = extracted["known_non_history"]
        expected = (
            history_reader._AUDITED_2X_TABLES
            | history_reader._FTS_TABLE_NAMES
            | history_reader._LEGACY_TABLES
            | {history_reader._LEGACY_DRIZZLE_TABLE}
        ) - tracked
        self.assertEqual(expected - known_non_history, frozenset())
        self.assertLessEqual(expected, known_non_history)
        self.assertEqual(tracked & known_non_history, frozenset())
        self.assertIn("session_search_document", known_non_history)

    def test_db_session_hashes_accepts_fts_session_search_document_tables(self):
        body = lhs.WORKER_SCRIPT.split('if __name__ == "__main__":', 1)[0]
        body = (
            body.replace("os.environ.clear()\n", "")
            .replace(
                'os.environ.update({"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})\n',
                "",
            )
            .replace("os.umask(0o077)\n", "")
        )
        ns = {}
        exec(compile(body, "<worker_script>", "exec"), ns)
        db_session_hashes = ns["_db_session_hashes"]

        with tempfile.TemporaryDirectory(prefix="oc-box-fts-hashes-") as tmp:
            db_path = Path(tmp) / "opencode.db"
            conn = sqlite3.connect(str(db_path))
            try:
                conn.executescript(
                    """
                    CREATE TABLE session_v2 (
                        id TEXT PRIMARY KEY,
                        directory TEXT NOT NULL,
                        title TEXT,
                        version TEXT NOT NULL,
                        time_created INTEGER NOT NULL,
                        time_updated INTEGER NOT NULL
                    );
                    CREATE TABLE session_message (
                        id TEXT PRIMARY KEY,
                        session_id TEXT NOT NULL,
                        type TEXT NOT NULL,
                        seq INTEGER NOT NULL,
                        time_created INTEGER NOT NULL,
                        time_updated INTEGER NOT NULL,
                        data TEXT NOT NULL
                    );
                    CREATE TABLE session_part (
                        message_id TEXT NOT NULL,
                        session_id TEXT NOT NULL,
                        ordinal INTEGER NOT NULL,
                        type TEXT NOT NULL,
                        data TEXT NOT NULL,
                        PRIMARY KEY (message_id, ordinal)
                    );
                    CREATE TABLE session_search_document (
                        id INTEGER PRIMARY KEY,
                        source_id TEXT NOT NULL,
                        session_id TEXT NOT NULL
                    );
                    CREATE TABLE session_search_config (
                        k PRIMARY KEY,
                        v
                    );
                    CREATE TABLE session_search_data (
                        id INTEGER PRIMARY KEY,
                        block BLOB
                    );
                    CREATE TABLE session_search_docsize (
                        id INTEGER PRIMARY KEY,
                        sz BLOB
                    );
                    CREATE TABLE session_search_idx (
                        segid,
                        term,
                        pgno,
                        PRIMARY KEY (segid, term)
                    );
                    INSERT INTO session_v2 (
                        id, directory, title, version, time_created, time_updated
                    ) VALUES (
                        'ses_fts_1', '/workspace/project', 'FTS Session', '2.5.0', 1000, 2000
                    );
                    INSERT INTO session_message (
                        id, session_id, type, seq, time_created, time_updated, data
                    ) VALUES (
                        'msg_fts_1', 'ses_fts_1', 'user', 1, 1000, 1000, '{}'
                    );
                    INSERT INTO session_part (
                        message_id, session_id, ordinal, type, data
                    ) VALUES (
                        'msg_fts_1', 'ses_fts_1', 0, 'text', '{"text":"hello"}'
                    );
                    INSERT INTO session_search_document (
                        id, source_id, session_id
                    ) VALUES (
                        1, 'src_1', 'ses_fts_1'
                    );
                    """
                )
                conn.commit()
            finally:
                conn.close()

            res = db_session_hashes(str(db_path), time.monotonic() + 10.0)
            self.assertIs(res.get("ok"), True)
            self.assertIs(res.get("available"), True)
            self.assertNotEqual(res.get("reason"), "schema-invalid")
            self.assertIn("ses_fts_1", res["hashes"])
            self.assertEqual(len(res["hashes"]["ses_fts_1"]), 64)
            self.assertEqual(res["ineligible"], [])

            scoped = db_session_hashes(
                str(db_path),
                time.monotonic() + 10.0,
                directory="/workspace/project",
            )
            self.assertIs(scoped.get("available"), True)
            self.assertEqual(scoped["hashes"], res["hashes"])


class BusyTreeTests(unittest.TestCase):
    def test_upward_ancestor_exclusion_and_cycle_guard(self):
        sessions = [
            {"id": "ses_root1"},
            {"id": "ses_child1a", "parentID": "ses_root1"},
            {"id": "ses_child1b", "parentID": "ses_root1"},
            {"id": "ses_grand1", "parentID": "ses_child1a"},
            {"id": "ses_root2"},
            {"id": "ses_child2", "parentID": "ses_root2"},
        ]
        # Job on grandchild excludes ONLY itself + parent + grandparent up to root;
        # finished sibling child1b and unrelated root2/child2 remain eligible!
        busy = lhs.busy_session_trees(
            sessions,
            active={},
            jobs=[
                {
                    "id": "job1",
                    "sessionID": "ses_grand1",
                    "kind": "shell",
                    "status": "running",
                }
            ],
        )
        self.assertEqual(busy, {"ses_root1", "ses_child1a", "ses_grand1"})
        self.assertNotIn("ses_child1b", busy)
        self.assertNotIn("ses_root2", busy)
        self.assertNotIn("ses_child2", busy)

        # Active root2 excludes ONLY root2, NOT its already-finished child2!
        busy2 = lhs.busy_session_trees(
            sessions, active={"ses_root2": {"type": "running"}}, jobs=[]
        )
        self.assertEqual(busy2, {"ses_root2"})
        self.assertNotIn("ses_child2", busy2)

        # Job with childSessionID / child_session_id walks up without touching siblings.
        busy3 = lhs.busy_session_trees(
            sessions,
            active={},
            jobs=[
                {
                    "id": "job2",
                    "sessionID": "ses_root1",
                    "childSessionID": "ses_child1b",
                    "kind": "subagent",
                    "status": "running",
                }
            ],
        )
        self.assertEqual(busy3, {"ses_root1", "ses_child1b"})
        self.assertNotIn("ses_child1a", busy3)
        self.assertNotIn("ses_grand1", busy3)

        # Cyclic parentID links terminate cleanly without looping forever.
        cyclic = [
            {"id": "ses_cyc_a", "parentID": "ses_cyc_b"},
            {"id": "ses_cyc_b", "parentID": "ses_cyc_a"},
            {"id": "ses_cyc_child", "parentID": "ses_cyc_a"},
        ]
        busy_cyc = lhs.busy_session_trees(
            cyclic, active={"ses_cyc_a": {"type": "running"}}, jobs=[]
        )
        self.assertEqual(busy_cyc, {"ses_cyc_a", "ses_cyc_b"})
        self.assertNotIn("ses_cyc_child", busy_cyc)


class LiveBackgroundSyncTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.state_root = self.root / "state-root"
        self.ws_id = "b" * 32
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
        self.srv = _MockLoopbackServer(str(self.project_dir))
        self.addCleanup(self.srv.close)
        self.stop_token = workspace_control.capture(self.ws_path)
        self.host_db = {}  # archive_id -> {"info": ..., "messages": ...}
        self.direct_calls = []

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
            self.direct_calls.append(
                (
                    archive_id,
                    replace,
                    (self.ws_dir / "history" / f"{archive_id}.json").is_file(),
                )
            )
            info = json.loads(json.dumps(parsed["info"]))
            info["location"] = {"directory": str(cwd)}
            stored = {"info": info, "messages": parsed["messages"]}
            self.host_db[archive_id] = stored
            return stored

    def _make_sync(self, **kwargs):
        def factory(abort_event):
            return lhs.LiveExportWorker(
                self.srv.endpoint,
                str(self.project_dir),
                local=True,
                worker_timeout=None,
                abort_event=abort_event,
                version="2.5.0",
            )

        defaults = dict(
            stop_token=self.stop_token,
            poll_interval=0.04,
            cooldown_polls=2,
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

    def test_oversized_session_is_left_for_quit_and_not_exported_again(self):
        self.srv.add_session(
            "ses_big",
            updated=600,
            messages=[
                {
                    "id": "msg_big",
                    "type": "user",
                    "text": "x" * 20000,
                    "time": {"created": 1700000000100},
                }
            ],
        )
        self.srv.add_session("ses_small", updated=500)
        limit = lhs.action_payload_limit

        with (
            patch.object(
                lhs,
                "action_payload_limit",
                side_effect=lambda action: (
                    4096 if action.startswith("export") else limit(action)
                ),
            ),
            patch.object(
                host_archive_service,
                "archive_session_direct",
                side_effect=self._fake_archive_direct,
            ),
        ):
            sync = self._make_sync(cooldown_polls=1)
            try:
                for _ in range(5):
                    sync._cycle()
                worker = sync._worker
                status = sync.last_status()
            finally:
                sync._close_worker()

        state = box.session_state(self.ws_path)
        self.assertEqual(set(state["synced"]), {"ses_small"})
        exports = [
            path
            for path in self.srv.request_log
            if path.startswith("/api/experimental/session/ses_big/export")
            or path.startswith("/api/session/ses_big/export")
        ]
        self.assertEqual(len(exports), 1, self.srv.request_log)
        self.assertIsNotNone(worker)
        self.assertEqual(
            (status["state"], status["reason"], status["pending"]),
            ("deferred", "quit-sync", 1),
        )

    def test_cooldown_tree_exclusion_private_publish_first_watermark_and_zero_stdio(
        self,
    ):
        # Root1 + Child1: Child1 has a running job -> ENTIRE tree excluded!
        self.srv.add_session("ses_tree_root", title="Tree Root", updated=500)
        self.srv.add_session(
            "ses_tree_child", title="Tree Child", updated=500, parent_id="ses_tree_root"
        )
        self.srv.jobs = [
            {
                "id": "job_1",
                "sessionID": "ses_tree_child",
                "kind": "subagent",
                "status": "running",
            }
        ]
        # Settled session should sync after 2 consecutive unchanged polls!
        self.srv.add_session("ses_settled", title="Settled One", updated=400)

        out_buf, err_buf = io.StringIO(), io.StringIO()
        with (
            patch.object(
                host_archive_service,
                "archive_session_direct",
                side_effect=self._fake_archive_direct,
            ),
            patch.object(
                workspace_control,
                "admission",
                side_effect=AssertionError("NEVER acquire admission"),
            ),
            contextlib.redirect_stdout(out_buf),
            contextlib.redirect_stderr(err_buf),
        ):
            sync = self._make_sync(cooldown_polls=2, poll_interval=0.04)
            sync.start()
            self.assertTrue(self._wait_for(lambda: sync.metrics()["synced_count"] == 1))
            # Let a few more polls run -> clean watermark prevents duplicate exports/writes!
            time.sleep(0.18)
            metrics = sync.stop(timeout=5.0)

        self.assertTrue(metrics["clean_stop"])
        self.assertEqual(metrics["synced_count"], 1)
        self.assertEqual(metrics["errors"], 0)
        self.assertEqual(out_buf.getvalue(), "")
        self.assertEqual(err_buf.getvalue(), "")

        # Only ses_settled was synced; private archive ALREADY existed before direct write!
        self.assertEqual(len(self.direct_calls), 1)
        aid, replace, existed_before_write = self.direct_calls[0]
        self.assertFalse(replace)
        self.assertTrue(existed_before_write)

        state = box.session_state(self.ws_path)
        self.assertIn("ses_settled", state["synced"])
        self.assertEqual(state["host_sessions"]["ses_settled"], aid)
        self.assertNotIn("ses_tree_root", state.get("synced", {}))
        self.assertNotIn("ses_tree_child", state.get("synced", {}))

    def test_active_session_pauses_cycles_completely(self):
        # Active child excludes itself AND its ancestor root -> nothing left to copy -> paused.
        self.srv.add_session("ses_active_root", title="Active Root", updated=200)
        self.srv.add_session(
            "ses_active_child",
            title="Active Child",
            updated=200,
            parent_id="ses_active_root",
        )
        self.srv.active = {"ses_active_child": {"type": "running"}}
        with patch.object(
            host_archive_service,
            "archive_session_direct",
            side_effect=self._fake_archive_direct,
        ):
            sync = self._make_sync(cooldown_polls=1, poll_interval=0.03)
            sync.start()
            self.assertTrue(self._wait_for(lambda: sync.metrics()["skipped_busy"] >= 2))
            self.assertEqual(len(self.direct_calls), 0)
            paused = sync.last_status()
            self.assertIsNotNone(paused)
            self.assertEqual(paused["state"], "paused")
            self.assertEqual(paused["reason"], "active")
            self.assertEqual(paused["synced"], 0)
            self.assertEqual(paused["total"], 1)
            self.assertEqual(paused["pending"], 0)
            self.assertEqual(paused["busy"], 1)
            self.assertEqual(paused["percent"], 0)
            # Clear active -> the root syncs; its agent is not copied.
            with self.srv.lock:
                self.srv.active = {}
            self.assertTrue(self._wait_for(lambda: sync.metrics()["synced_count"] == 1))
            self.assertTrue(
                self._wait_for(
                    lambda: (sync.last_status() or {}).get("state") == "synced"
                )
            )
            metrics = sync.stop(timeout=5.0)
        self.assertTrue(metrics["clean_stop"])
        self.assertEqual(metrics["synced_count"], 1)
        self.assertGreaterEqual(metrics["skipped_busy"], 2)

    def test_unrelated_active_sibling_allows_idle_tree_sync_paced_to_one_write_per_cycle(
        self,
    ):
        # Active child + its ancestor root MUST stay untouched while unrelated idle
        # sessions sync gently at max 1 host DB write per cycle (even with max_sessions_per_cycle=3).
        self.srv.add_session("ses_busy_root", title="Busy Root", updated=900)
        self.srv.add_session(
            "ses_busy_child",
            title="Busy Child",
            updated=900,
            parent_id="ses_busy_root",
        )
        self.srv.add_session("ses_idle_a", title="Idle A", updated=300)
        self.srv.add_session("ses_idle_b", title="Idle B", updated=200)
        self.srv.add_session("ses_idle_c", title="Idle C", updated=100)
        self.srv.active = {"ses_busy_child": {"type": "running"}}

        with patch.object(
            host_archive_service,
            "archive_session_direct",
            side_effect=self._fake_archive_direct,
        ):
            sync = self._make_sync(cooldown_polls=1, max_sessions_per_cycle=3)
            try:
                # Cycle 1: active sibling -> write_budget=1 -> syncs ONLY newest idle (ses_idle_a)!
                sync._cycle()
                self.assertEqual(len(self.direct_calls), 1)
                state = box.session_state(self.ws_path)
                self.assertEqual(set(state["synced"]), {"ses_idle_a"})
                self.assertEqual(sync.last_status()["state"], "syncing")
                self.assertEqual(sync.last_status()["synced"], 1)
                self.assertEqual(sync.last_status()["busy"], 1)

                # Cycle 2: still active -> max 1 more write (ses_idle_b).
                sync._cycle()
                self.assertEqual(len(self.direct_calls), 2)
                state = box.session_state(self.ws_path)
                self.assertEqual(set(state["synced"]), {"ses_idle_a", "ses_idle_b"})

                # Cycle 3: syncs last idle session (ses_idle_c); remaining unsynced are busy -> paused!
                sync._cycle()
                self.assertEqual(len(self.direct_calls), 3)
                state = box.session_state(self.ws_path)
                self.assertEqual(
                    set(state["synced"]), {"ses_idle_a", "ses_idle_b", "ses_idle_c"}
                )
                self.assertNotIn("ses_busy_root", state["synced"])
                self.assertNotIn("ses_busy_child", state["synced"])
                status = sync.last_status()
                self.assertEqual(status["state"], "paused")
                self.assertEqual(status["reason"], "active")
                self.assertEqual(status["synced"], 3)
                self.assertEqual(status["total"], 4)
                self.assertEqual(status["pending"], 0)
                self.assertEqual(status["busy"], 1)
                self.assertEqual(status["percent"], 75)

                # Cycle 4: no idle candidates left while busy tree stays active -> increments skipped_busy!
                before_skips = sync.metrics()["skipped_busy"]
                sync._cycle()
                self.assertEqual(sync.metrics()["skipped_busy"], before_skips + 1)
                self.assertEqual(len(self.direct_calls), 3)

                # Confirm neither busy session was ever exported while active!
                exported_paths = [
                    p for p in self.srv.request_log if p.endswith("/export")
                ]
                self.assertFalse(
                    any(
                        "ses_busy_root" in p or "ses_busy_child" in p
                        for p in exported_paths
                    )
                )

                # Now clear active -> the held root syncs in 1 idle cycle (write_budget=3)!
                with self.srv.lock:
                    self.srv.active = {}
                sync._cycle()
                self.assertEqual(len(self.direct_calls), 4)
                final = sync.last_status()
                self.assertEqual(final["state"], "synced")
                self.assertEqual(final["synced"], 4)
                self.assertEqual(final["total"], 4)
                self.assertEqual(final["busy"], 0)
                self.assertEqual(final["percent"], 100)
            finally:
                sync._close_worker()

    def test_buffered_background_archive_encodes_once_and_hashes_unchanged_file_once(
        self,
    ):
        self.srv.add_session("ses_buffered", title="Buffered", updated=300)
        with (
            patch.object(
                host_archive_service,
                "archive_session_direct",
                side_effect=self._fake_archive_direct,
            ),
            patch.object(
                box, "_json_byte_chunks", wraps=box._json_byte_chunks
            ) as encode,
            patch.object(
                box,
                "_archive_matches_checkpoint",
                wraps=box._archive_matches_checkpoint,
            ) as match,
        ):
            first = self._make_sync(cooldown_polls=1)
            try:
                first._cycle()
            finally:
                first._close_worker()
            self.assertEqual(len(self.direct_calls), 1)
            self.assertEqual(encode.call_count, 1)
            self.assertEqual(match.call_count, 0)
            state = box.session_state(self.ws_path)
            state.pop("export_digests", None)
            box.atomic_json(box.session_file(self.ws_path), state)

            second = self._make_sync(cooldown_polls=1)
            try:
                second._cycle()
            finally:
                second._close_worker()
            self.assertEqual(len(self.direct_calls), 1)
            self.assertEqual(encode.call_count, 2)
            match.assert_called_once()

    def test_mid_cycle_sibling_activity_tightens_write_budget_without_aborting_idle_candidate(
        self,
    ):
        self.srv.add_session("ses_sibling", title="Sibling", updated=500)
        self.srv.add_session("ses_idle_1", title="Idle 1", updated=400)
        self.srv.add_session("ses_idle_2", title="Idle 2", updated=300)
        self.srv.add_session("ses_idle_3", title="Idle 3", updated=200)

        # Call 1 (cycle start): idle. Call 2 (before ses_sibling): ses_sibling becomes active!
        # ses_sibling is skipped; ses_idle_1 proceeds with tightened write_budget=1;
        # ses_idle_2 is NOT written in this same cycle because writes_done == 1 == write_budget!
        def flip_mid_cycle(call_n):
            if call_n >= 2:
                with self.srv.lock:
                    self.srv.active = {"ses_sibling": {"type": "running"}}

        self.srv.activity_hook = flip_mid_cycle
        with patch.object(
            host_archive_service,
            "archive_session_direct",
            side_effect=self._fake_archive_direct,
        ):
            sync = self._make_sync(cooldown_polls=1, max_sessions_per_cycle=3)
            try:
                sync._cycle()
                # ses_sibling was skipped (busy), ses_idle_1 synced (1 write), and
                # tightened write_budget=1 stopped the cycle before ses_idle_2!
                self.assertEqual(len(self.direct_calls), 1)
                state = box.session_state(self.ws_path)
                self.assertEqual(set(state["synced"]), {"ses_idle_1"})
                self.assertEqual(sync.metrics()["skipped_busy"], 1)
            finally:
                sync._close_worker()

    def test_unsynced_prioritized_ahead_of_checkpointed_and_unchanged_watermark_budget(
        self,
    ):
        # Pre-populate 25 already-checkpointed sessions with NEWER timestamps (5000..5024).
        synced_map = {}
        host_sessions = {}
        session_ids = []
        for idx in range(25):
            sid = f"ses_old_{idx:02d}"
            self.srv.add_session(sid, title=f"Old {idx}", updated=5000 + idx)
            raw = {
                "info": self.srv.sessions[sid]["info"],
                "messages": self.srv.sessions[sid]["messages"],
            }
            archived = box.archive_session(raw, self.data, copy_payload=True)
            aid = archived["info"]["id"]
            target = self.ws_dir / "history" / (aid + ".json")
            digest = box._write_history_archive(target, archived, None)
            synced_map[sid] = digest
            host_sessions[sid] = aid
            session_ids.append(sid)
        box.atomic_json(
            box.session_file(self.ws_path),
            {
                "sessions": session_ids,
                "synced": synced_map,
                "host_sessions": host_sessions,
            },
        )

        # Add 3 genuinely unsynced sessions with OLDER timestamps (100, 200, 300).
        self.srv.add_session("ses_new_1", title="New 1", updated=100)
        self.srv.add_session("ses_new_2", title="New 2", updated=200)
        self.srv.add_session("ses_new_3", title="New 3", updated=300)

        with patch.object(
            host_archive_service,
            "archive_session_direct",
            side_effect=self._fake_archive_direct,
        ):
            sync = self._make_sync(cooldown_polls=1, max_sessions_per_cycle=2)
            try:
                # Cycle 1: prioritizes unsynced sessions (newest first: ses_new_3, ses_new_2),
                # stops immediately at write_budget=2 without wasting exports on old sessions!
                self.srv.request_log.clear()
                sync._cycle()
                exports_c1 = [p for p in self.srv.request_log if p.endswith("/export")]
                self.assertEqual(len(self.direct_calls), 2)
                self.assertEqual(
                    exports_c1,
                    [
                        "/api/experimental/session/ses_new_3/export",
                        "/api/experimental/session/ses_new_2/export",
                    ],
                )
                state = box.session_state(self.ws_path)
                self.assertIn("ses_new_3", state["synced"])
                self.assertIn("ses_new_2", state["synced"])
                self.assertNotIn("ses_new_1", state["synced"])

                # Cycle 2: syncs remaining unsynced ses_new_1 FIRST (1 write < write_budget=2),
                # then verifies 19 already-checkpointed watermarks in the SAME cycle (20 exports total)!
                self.srv.request_log.clear()
                sync._cycle()
                exports_c2 = [p for p in self.srv.request_log if p.endswith("/export")]
                self.assertEqual(len(self.direct_calls), 3)
                self.assertEqual(len(exports_c2), 20)
                self.assertEqual(
                    exports_c2[0], "/api/experimental/session/ses_new_1/export"
                )
                self.assertEqual(len(sync._clean_watermarks), 22)

                # Cycle 3: verifies the remaining 6 checkpointed sessions with 0 host writes -> synced 100%!
                self.srv.request_log.clear()
                sync._cycle()
                exports_c3 = [p for p in self.srv.request_log if p.endswith("/export")]
                self.assertEqual(len(self.direct_calls), 3)
                self.assertEqual(len(exports_c3), 6)
                self.assertEqual(len(sync._clean_watermarks), 28)
                final = sync.last_status()
                self.assertEqual(final["state"], "synced")
                self.assertEqual(final["synced"], 28)
                self.assertEqual(final["total"], 28)
                self.assertEqual(final["percent"], 100)

                # Cycle 4: all 28 clean -> 0 exports, 0 writes!
                self.srv.request_log.clear()
                sync._cycle()
                exports_c4 = [p for p in self.srv.request_log if p.endswith("/export")]
                self.assertEqual(exports_c4, [])
                self.assertEqual(len(self.direct_calls), 3)
            finally:
                sync._close_worker()

            # Fresh daemon over the same 28 checkpointed sessions (0 unsynced):
            # verifies up to 20 unchanged watermarks in 1 cycle with 0 host writes,
            # and prioritizes a dirty older session ahead of newer unverified ones!
            fresh = self._make_sync(cooldown_polls=1, max_sessions_per_cycle=2)
            try:
                self.srv.request_log.clear()
                fresh._cycle()
                exports_f1 = [p for p in self.srv.request_log if p.endswith("/export")]
                self.assertEqual(len(exports_f1), 20)
                self.assertEqual(len(self.direct_calls), 3)
                self.assertEqual(len(fresh._clean_watermarks), 20)

                # Mutate ses_old_00 (updated=5000 -> 5001, still older than unverified
                # ses_old_04 at 5004!) -> dirty priority runs ses_old_00 FIRST!
                with self.srv.lock:
                    self.srv.sessions["ses_old_00"]["info"]["title"] = "Old 0 Dirty"
                    self.srv.sessions["ses_old_00"]["info"]["time"]["updated"] = 5001
                    self.srv.sessions["ses_old_00"]["messages"].append(
                        {
                            "id": "msg_old_00_dirty",
                            "type": "user",
                            "text": "updated",
                            "time": {"created": 1700000009000},
                        }
                    )
                self.srv.request_log.clear()
                fresh._cycle()
                exports_f2 = [p for p in self.srv.request_log if p.endswith("/export")]
                self.assertEqual(
                    exports_f2[0], "/api/experimental/session/ses_old_00/export"
                )
                self.assertEqual(len(self.direct_calls), 4)
                self.assertTrue(self.direct_calls[-1][1])  # replace=True
            finally:
                fresh._close_worker()

    def test_host_archive_lock_non_blocking_deferral(self):
        self.srv.add_session("ses_locked", updated=100)
        lock_file = self.state_root / ".host-archive.lock"
        lock_file.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(lock_file, os.O_RDWR | os.O_CREAT, 0o600)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX)

        with patch.object(
            host_archive_service,
            "archive_session_direct",
            side_effect=self._fake_archive_direct,
        ):
            sync = self._make_sync(cooldown_polls=1, poll_interval=0.03)
            sync.start()
            self.assertTrue(self._wait_for(lambda: sync.metrics()["skipped_busy"] >= 2))
            self.assertEqual(len(self.direct_calls), 0)
            # Release lock -> sync completes on next cycle without having blocked!
            fcntl.flock(fd, fcntl.LOCK_UN)
            self.assertTrue(self._wait_for(lambda: sync.metrics()["synced_count"] == 1))
            metrics = sync.stop(timeout=5.0)
        self.assertTrue(metrics["clean_stop"])
        self.assertEqual(metrics["synced_count"], 1)
        self.assertGreaterEqual(metrics["skipped_busy"], 2)

    def test_host_service_json_deferral_and_recovery(self):
        self.srv.add_session("ses_svc", updated=100)
        svc_dir = self.xdg_state / "opencode"
        svc_dir.mkdir(mode=0o700)
        svc_file = svc_dir / "service.json"
        svc_file.write_text('{"pid": 99999}', encoding="utf-8")

        with patch.object(
            host_archive_service,
            "archive_session_direct",
            side_effect=self._fake_archive_direct,
        ):
            sync = self._make_sync(cooldown_polls=1, poll_interval=0.03)
            sync.start()
            self.assertTrue(
                self._wait_for(lambda: sync.metrics()["deferred_host_service"] >= 2)
            )
            self.assertEqual(len(self.direct_calls), 0)
            svc_file.unlink()
            self.assertTrue(self._wait_for(lambda: sync.metrics()["synced_count"] == 1))
            metrics = sync.stop(timeout=5.0)
        self.assertTrue(metrics["clean_stop"])
        self.assertEqual(metrics["synced_count"], 1)
        self.assertGreaterEqual(metrics["deferred_host_service"], 2)

    def test_workspace_control_stop_preempts_sync(self):
        self.srv.add_session("ses_preempt", updated=100)
        workspace_control.request_stop(self.ws_path)
        with (
            patch.object(
                host_archive_service,
                "archive_session_direct",
                side_effect=self._fake_archive_direct,
            ),
            patch.object(
                workspace_control,
                "admission",
                side_effect=AssertionError("NEVER acquire admission"),
            ),
        ):
            sync = self._make_sync(cooldown_polls=1, poll_interval=0.03)
            sync.start()
            # Daemon detects changed stop token and exits on its own!
            self.assertTrue(self._wait_for(lambda: not sync._thread.is_alive()))
            metrics = sync.stop(timeout=5.0)
        self.assertTrue(metrics["clean_stop"])
        self.assertEqual(metrics["synced_count"], 0)
        self.assertEqual(len(self.direct_calls), 0)

    def test_cooperative_drain_finishes_in_flight_write_and_does_not_start_second(self):
        self.srv.add_session("ses_one", title="One", updated=200)
        self.srv.add_session("ses_two", title="Two", updated=100)
        entered = threading.Event()
        release = threading.Event()

        def slow_direct(*args, **kwargs):
            entered.set()
            release.wait(timeout=3.0)
            return self._fake_archive_direct(*args, **kwargs)

        with patch.object(
            host_archive_service, "archive_session_direct", side_effect=slow_direct
        ):
            sync = self._make_sync(
                cooldown_polls=1, poll_interval=0.03, max_sessions_per_cycle=2
            )
            sync.start()
            self.assertTrue(entered.wait(timeout=3.0))
            # Start stop() in another thread while 1 write is in flight
            stop_result = {}

            def do_stop():
                stop_result["metrics"] = sync.stop(timeout=5.0)

            stopper = threading.Thread(target=do_stop)
            stopper.start()
            time.sleep(0.08)
            # Still draining the 1 in-flight write
            self.assertTrue(stopper.is_alive())
            release.set()
            stopper.join(timeout=5.0)
            self.assertFalse(stopper.is_alive())

        metrics = stop_result["metrics"]
        self.assertTrue(metrics["clean_stop"])
        # Exactly 1 write drained cooperatively; the 2nd candidate was NOT started!
        self.assertEqual(metrics["synced_count"], 1)
        self.assertEqual(len(self.direct_calls), 1)
        state = box.session_state(self.ws_path)
        self.assertEqual(len(state["synced"]), 1)

    def test_transient_error_is_caught_safely_and_subsequent_cycle_succeeds(self):
        self.srv.add_session("ses_retry", updated=100)
        attempts = {"n": 0}

        def flaky_direct(*args, **kwargs):
            attempts["n"] += 1
            if attempts["n"] == 1:
                raise host_archive_service.DirectArchiveError("request")
            return self._fake_archive_direct(*args, **kwargs)

        with patch.object(
            host_archive_service, "archive_session_direct", side_effect=flaky_direct
        ):
            sync = self._make_sync(cooldown_polls=1, poll_interval=0.03)
            sync.start()
            self.assertTrue(self._wait_for(lambda: sync.metrics()["synced_count"] == 1))
            metrics = sync.stop(timeout=5.0)

        self.assertTrue(metrics["clean_stop"])
        self.assertEqual(metrics["synced_count"], 1)
        self.assertGreaterEqual(metrics["errors"], 1)

    def test_oversize_session_falls_back_cleanly_to_pure_cli_import_and_replace(self):
        self.srv.add_session("ses_big", title="Large session rev 1", updated=100)
        cli_calls = []
        stored = {}

        def fake_run(
            cmd,
            *,
            env=None,
            cwd=None,
            capture=False,
            private=False,
            check=True,
            timeout=None,
            stdin=None,
            **kw,
        ):
            cli_calls.append(list(cmd))
            # Verify fenced env (preserving -sqlite_fts fence) & silent execution.
            self.assertTrue(capture)
            self.assertTrue(private)
            self.assertIn("OPENCODE_CONFIG_CONTENT", env)
            self.assertIn("-sqlite_fts", env.get("OPENCODE_FLAGS", "").split(","))
            self.assertLessEqual(timeout, 25.0)
            if "api" in cmd and "get" in cmd:
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    stdout=json.dumps({"data": [], "cursor": {"next": None}}),
                    stderr="",
                )
            if "delete" in cmd:
                stored.pop(cmd[cmd.index("delete") + 1], None)
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            if "import" in cmd:
                archived = json.loads(
                    Path(cmd[cmd.index("import") + 1]).read_text(encoding="utf-8")
                )
                archived["info"]["location"] = {"directory": str(cwd)}
                stored[archived["info"]["id"]] = archived
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            if "export" in cmd:
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    stdout=json.dumps(stored[cmd[cmd.index("export") + 1]]),
                    stderr="",
                )
            raise AssertionError(f"Unexpected CLI call: {cmd}")

        with (
            patch.object(host_archive_service, "MAX_ARCHIVE_BYTES", 10),
            patch.object(
                host_archive_service,
                "archive_session_direct",
                side_effect=AssertionError(
                    "Direct archive should not be called above cap"
                ),
            ),
            patch.object(box, "run", side_effect=fake_run),
        ):
            sync = self._make_sync(cooldown_polls=1, poll_interval=0.03)
            sync.start()
            self.assertTrue(self._wait_for(lambda: sync.metrics()["synced_count"] == 1))
            self.assertEqual(sync.metrics()["cli_fallback_count"], 1)
            self.assertEqual(sync.metrics()["errors"], 0)
            self.assertTrue(any("import" in c for c in cli_calls))
            self.assertTrue(any("export" in c for c in cli_calls))

            # Update session -> fallback performs child-check + delete + import + export!
            with self.srv.lock:
                self.srv.sessions["ses_big"]["info"]["title"] = "Large session rev 2"
                self.srv.sessions["ses_big"]["info"]["time"]["updated"] = 200
            self.assertTrue(self._wait_for(lambda: sync.metrics()["synced_count"] == 2))
            metrics = sync.stop(timeout=5.0)

        self.assertTrue(metrics["clean_stop"])
        self.assertEqual(metrics["cli_fallback_count"], 2)
        self.assertEqual(metrics["errors"], 0)
        self.assertTrue(any("delete" in c for c in cli_calls))

    def test_direct_oversize_error_falls_back_to_cli_import(self):
        self.srv.add_session("ses_oversize_err", title="Edge oversize", updated=100)
        stored = {}

        def fake_run(cmd, *, cwd=None, **kw):
            if "import" in cmd:
                archived = json.loads(
                    Path(cmd[cmd.index("import") + 1]).read_text(encoding="utf-8")
                )
                archived["info"]["location"] = {"directory": str(cwd)}
                stored[archived["info"]["id"]] = archived
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            if "export" in cmd:
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    stdout=json.dumps(stored[cmd[cmd.index("export") + 1]]),
                    stderr="",
                )
            raise AssertionError(f"Unexpected CLI call: {cmd}")

        with (
            patch.object(
                host_archive_service,
                "archive_session_direct",
                side_effect=host_archive_service.DirectArchiveError(
                    "oversize", mutated=False
                ),
            ),
            patch.object(box, "run", side_effect=fake_run),
        ):
            sync = self._make_sync(cooldown_polls=1, poll_interval=0.03)
            sync.start()
            self.assertTrue(self._wait_for(lambda: sync.metrics()["synced_count"] == 1))
            metrics = sync.stop(timeout=5.0)

        self.assertTrue(metrics["clean_stop"])
        self.assertEqual(metrics["cli_fallback_count"], 1)
        self.assertEqual(metrics["errors"], 0)

    def test_repeated_per_session_failure_backs_off_without_blocking_other_sessions(
        self,
    ):
        self.srv.add_session("ses_bad", title="Always fails", updated=200)
        self.srv.add_session("ses_good", title="Healthy session", updated=100)
        bad_attempts = {"n": 0}

        def selective_direct(exe, env, cwd, archive_id, payload_bytes, **kwargs):
            archived = json.loads(payload_bytes.decode("utf-8"))
            if "Always fails" in archived["info"].get("title", ""):
                bad_attempts["n"] += 1
                raise host_archive_service.DirectArchiveError("request")
            return self._fake_archive_direct(
                exe, env, cwd, archive_id, payload_bytes, **kwargs
            )

        with patch.object(
            host_archive_service, "archive_session_direct", side_effect=selective_direct
        ):
            # poll_interval=0.05 -> 1st fail retries next cycle, 2nd fail backs off 0.1s, 3rd 0.2s, 4th 0.4s...
            sync = self._make_sync(cooldown_polls=1, poll_interval=0.05)
            sync.start()
            self.assertTrue(self._wait_for(lambda: sync.metrics()["synced_count"] == 1))
            time.sleep(0.35)
            metrics = sync.stop(timeout=5.0)

        self.assertTrue(metrics["clean_stop"])
        self.assertEqual(metrics["synced_count"], 1)
        # Healthy session synced cleanly while failing session backed off instead of spinning every poll.
        self.assertGreaterEqual(bad_attempts["n"], 2)
        self.assertLessEqual(bad_attempts["n"], 5)

    def test_previously_checkpointed_failing_session_stays_dirty_and_never_reports_synced(
        self,
    ):
        self.srv.add_session("ses_old_fail", title="Stale checkpoint fail", updated=200)
        box.atomic_json(
            box.session_file(self.ws_path),
            {
                "sessions": ["ses_old_fail"],
                "synced": {"ses_old_fail": "0" * 64},
                "host_sessions": {"ses_old_fail": "ses_existing_archive"},
            },
        )
        with patch.object(
            host_archive_service,
            "archive_session_direct",
            side_effect=host_archive_service.DirectArchiveError("request"),
        ):
            sync = self._make_sync(cooldown_polls=1, poll_interval=0.04)
            sync.start()
            self.assertTrue(self._wait_for(lambda: sync.metrics()["errors"] >= 2))
            time.sleep(0.12)
            status = sync.last_status()
            metrics = sync.stop(timeout=5.0)

        self.assertTrue(metrics["clean_stop"])
        self.assertEqual(metrics["synced_count"], 0)
        self.assertIsNotNone(status)
        self.assertNotEqual(status.get("state"), "synced")
        self.assertEqual(status.get("pending"), 1)

    def test_giant_session_deferred_to_quit_pre_and_post_export_without_mutating_host(
        self,
    ):
        # 1. Brand-new giant session exceeds max_bg_archive_bytes after export ->
        # deferred cleanly to Quit without writing private/host archive, while a
        # small sibling session syncs live normally.
        self.srv.add_session(
            "ses_giant_new",
            title="Giant new " + ("G" * 1200),
            updated=100,
        )
        self.srv.add_session("ses_small_ok", title="Small", updated=100)

        direct_calls = []

        def spy_direct(*args, **kw):
            direct_calls.append(args[3])
            return self._fake_archive_direct(*args, **kw)

        with patch.object(
            host_archive_service, "archive_session_direct", side_effect=spy_direct
        ):
            sync = self._make_sync(
                cooldown_polls=1,
                poll_interval=60.0,
                max_bg_archive_bytes=1000,
            )
            sync.start()
            # Audit Fix #2: with poll_interval=60.0 (only 1 cycle runs!), after
            # syncing ses_small_ok alongside deferred ses_giant_new with
            # write_budget remaining, sidebar must settle IMMEDIATELY to
            # ("deferred", "quit-sync") instead of sticking on "syncing"!
            self.assertTrue(
                self._wait_for(
                    lambda: (
                        sync.metrics()["synced_count"] == 1
                        and sync.metrics()["deferred_large"] >= 1
                        and (sync.last_status() or {}).get("state") == "deferred"
                    )
                )
            )
            status = sync.last_status()
            metrics = sync.stop(timeout=5.0)

        self.assertTrue(metrics["clean_stop"])
        self.assertTrue(metrics["write_clean"])
        self.assertEqual(metrics["errors"], 0)
        self.assertEqual(metrics["synced_count"], 1)
        self.assertEqual(metrics["deferred_large"], 1)
        self.assertIn("ses_giant_new", metrics["touched_sessions"])
        self.assertEqual(metrics["host_uncertain_sessions"], [])
        self.assertIsNotNone(status)
        self.assertEqual(status["state"], "deferred")
        self.assertEqual(status["reason"], "quit-sync")
        self.assertEqual(status["pending"], 1)
        self.assertEqual(len(direct_calls), 1)
        state = box.session_state(self.ws_path)
        self.assertIn("ses_small_ok", state.get("synced", {}))
        self.assertNotIn("ses_giant_new", state.get("synced", {}))

        # 2. Pre-existing large archive on disk:
        #    (a) When unmodified (synced & not dirty), background sync skips HTTP
        #        export AND does NOT add it to touched_sessions.
        #    (b) When modified (updated advances), pre-export known_size defers
        #        immediately with ZERO HTTP export calls and preserves existing files.
        self.srv.add_session(
            "ses_giant_disk",
            title="Giant existing " + ("D" * 1200),
            updated=500,
        )
        raw_existing = self.srv.sessions["ses_giant_disk"]
        archived_existing = box.archive_session(
            raw_existing, self.data, copy_payload=True
        )
        disk_aid = archived_existing["info"]["id"]
        archives = self.ws_path.parent / "history"
        archives.mkdir(parents=True, exist_ok=True, mode=0o700)
        disk_target = archives / (disk_aid + ".json")
        disk_digest = box._write_history_archive(disk_target, archived_existing, None)
        self.assertGreater(disk_target.stat().st_size, 1000)
        orig_bytes = disk_target.read_bytes()
        state["sessions"] = sorted(set(state.get("sessions", [])) | {"ses_giant_disk"})
        state.setdefault("synced", {})["ses_giant_disk"] = disk_digest
        state.setdefault("host_sessions", {})["ses_giant_disk"] = disk_aid
        box.atomic_json(box.session_file(self.ws_path), state)

        exported_sids = []

        def tracked_worker(abort_event):
            w = lhs.LiveExportWorker(
                self.srv.endpoint,
                str(self.project_dir),
                local=True,
                worker_timeout=None,
                abort_event=abort_event,
                version="2.5.0",
            )
            orig_export = w.export
            orig_export_checked = w.export_checked

            def spy_export(sid, *a, **kw):
                exported_sids.append(sid)
                return orig_export(sid, *a, **kw)

            def spy_export_checked(sid, *a, **kw):
                exported_sids.append(sid)
                return orig_export_checked(sid, *a, **kw)

            w.export = spy_export
            w.export_checked = spy_export_checked
            return w

        with patch.object(
            host_archive_service,
            "archive_session_direct",
            side_effect=AssertionError(
                "Host write must not run for deferred large session"
            ),
        ):
            sync2 = self._make_sync(
                cooldown_polls=1,
                poll_interval=0.03,
                max_bg_archive_bytes=1000,
                worker_factory=tracked_worker,
            )
            sync2.start()
            # (a) Wait for unmodified cycles: ses_giant_disk must NOT be exported or touched.
            time.sleep(0.2)
            self.assertNotIn("ses_giant_disk", exported_sids)
            self.assertNotIn("ses_giant_disk", sync2.touched_sessions())

            # (b) Modify ses_giant_disk -> pre-export known_size defers with ZERO export!
            with self.srv.lock:
                self.srv.sessions["ses_giant_disk"]["info"]["title"] = (
                    "Giant modified " + ("M" * 1200)
                )
                self.srv.sessions["ses_giant_disk"]["info"]["time"]["updated"] = 600
            self.assertTrue(
                self._wait_for(
                    lambda: (
                        "ses_giant_disk" in sync2.touched_sessions()
                        and sync2.metrics()["deferred_large"] >= 1
                    )
                )
            )
            time.sleep(0.15)
            status2 = sync2.last_status()
            metrics2 = sync2.stop(timeout=5.0)

        self.assertNotIn("ses_giant_disk", exported_sids)
        self.assertEqual(disk_target.read_bytes(), orig_bytes)
        self.assertTrue(metrics2["clean_stop"])
        self.assertTrue(metrics2["write_clean"])
        self.assertEqual(metrics2["errors"], 0)
        self.assertIn("ses_giant_disk", metrics2["touched_sessions"])
        self.assertIsNotNone(status2)
        self.assertEqual(status2["state"], "deferred")
        self.assertEqual(status2["reason"], "quit-sync")

    def test_quit_sync_uses_export_digest_fastpath_and_heals_bit_change_or_damaged_archive(
        self,
    ):
        self.srv.add_session("ses_fast", title="Stable session", updated=100)
        with patch.object(
            host_archive_service,
            "archive_session_direct",
            side_effect=self._fake_archive_direct,
        ):
            sync = self._make_sync(cooldown_polls=1, poll_interval=0.03)
            sync.start()
            self.assertTrue(self._wait_for(lambda: sync.metrics()["synced_count"] == 1))
            metrics = sync.stop(timeout=5.0)
        self.assertTrue(metrics["clean_stop"])

        state = box.session_state(self.ws_path)
        self.assertIn("export_digests", state)
        self.assertIn("ses_fast", state["export_digests"])
        saved_entry = state["export_digests"]["ses_fast"]
        host_id = state["host_sessions"]["ses_fast"]
        archive_file = self.ws_path.parent / "history" / (host_id + ".json")
        self.assertTrue(archive_file.is_file())

        def run_quit_pass(archive_spy=None):
            live_conn = {
                "workspace": self.data["id"],
                "url": self.srv.endpoint["url"],
                "password": self.srv.endpoint["password"],
            }
            worker = lhs.LiveExportWorker(
                self.srv.endpoint,
                str(self.project_dir),
                local=True,
                worker_timeout=None,
                version="2.5.0",
            )
            counts = dict.fromkeys(
                (
                    "sessions",
                    "exported",
                    "unchanged",
                    "updated",
                    "pending",
                    "interrupted",
                ),
                0,
            )
            with worker:
                t_live = workspace_service.CONNECTION.set(live_conn)
                t_worker = box._LIVE_EXPORT_WORKER.set(worker)
                t_quit = box._QUIT_EXPORT_CONNECTION.set(live_conn)
                try:
                    with (
                        patch.object(
                            host_archive_service,
                            "archive_session_direct",
                            side_effect=lambda *a, fence_version=None, **kw: (
                                self._fake_archive_direct(*a, **kw)
                            ),
                        ),
                        patch.object(
                            box,
                            "archive_session",
                            side_effect=archive_spy or box.archive_session,
                        ),
                        patch.object(box, "state_root", return_value=self.state_root),
                    ):
                        box._sync_sessions(
                            self.ws_path,
                            self.data,
                            time.monotonic(),
                            "private-endpoint",
                            counts,
                        )
                finally:
                    box._QUIT_EXPORT_CONNECTION.reset(t_quit)
                    box._LIVE_EXPORT_WORKER.reset(t_worker)
                    workspace_service.CONNECTION.reset(t_live)
            return counts

        # 1. Unchanged session + intact host archive -> cryptographic fast path skips
        #    host archive_session / json re-encoding / host DB import completely!
        archive_calls = []
        orig_archive = box.archive_session

        def spy_archive(*args, **kwargs):
            archive_calls.append(args[0]["info"]["id"])
            return orig_archive(*args, **kwargs)

        c1 = run_quit_pass(archive_spy=spy_archive)
        self.assertEqual(c1["exported"], 1)
        self.assertEqual(c1["unchanged"], 1)
        self.assertEqual(c1["updated"], 0)
        self.assertEqual(archive_calls, [])

        # 2. Tamper/damage host archive file on disk -> fails _archive_matches_checkpoint
        #    up front and heals via full export + archive path!
        archive_file.write_text('{"corrupted": true}\n', encoding="utf-8")
        c2 = run_quit_pass(archive_spy=spy_archive)
        self.assertEqual(c2["exported"], 1)
        self.assertEqual(c2["unchanged"], 1)
        self.assertEqual(archive_calls, ["ses_fast"])
        self.assertTrue(
            box._archive_matches_checkpoint(
                archive_file, state["synced"]["ses_fast"], saved_entry["size"]
            )
        )

        # 3. 1-bit change in container session (even keeping updated=100!) -> falls
        #    straight through full export -> archive -> import -> verify!
        archive_calls.clear()
        with self.srv.lock:
            self.srv.sessions["ses_fast"]["info"]["title"] = "Stable sessioo"
        c3 = run_quit_pass(archive_spy=spy_archive)
        self.assertEqual(c3["exported"], 1)
        self.assertEqual(c3["unchanged"], 0)
        self.assertEqual(c3["updated"], 1)
        self.assertEqual(archive_calls, ["ses_fast"])
        new_state = box.session_state(self.ws_path)
        self.assertNotEqual(
            new_state["export_digests"]["ses_fast"]["sha256"], saved_entry["sha256"]
        )

        # 4. Next Quit immediately hits fast path again with the new digest!
        archive_calls.clear()
        c4 = run_quit_pass(archive_spy=spy_archive)
        self.assertEqual(c4["unchanged"], 1)
        self.assertEqual(c4["updated"], 0)
        self.assertEqual(archive_calls, [])

        # 5. Wrong archive permissions (0o644) invalidates fast path and re-archives to 0o600.
        archive_file.chmod(0o644)
        archive_calls.clear()
        c5 = run_quit_pass(archive_spy=spy_archive)
        self.assertEqual(c5["unchanged"], 1)
        self.assertEqual(archive_calls, ["ses_fast"])
        self.assertEqual(stat.S_IMODE(archive_file.lstat().st_mode), 0o600)

        # 6. Non-dict export_digests self-heals on first-run seeding; missing sessions prune.
        corrupted_state = box.session_state(self.ws_path)
        corrupted_state["export_digests"] = ["not-a-dict"]
        box.atomic_json(box.session_file(self.ws_path), corrupted_state)
        archive_calls.clear()
        c6 = run_quit_pass(archive_spy=spy_archive)
        self.assertEqual(c6["unchanged"], 1)
        self.assertEqual(archive_calls, ["ses_fast"])
        healed = box.session_state(self.ws_path)
        self.assertIsInstance(healed["export_digests"], dict)
        self.assertIn("ses_fast", healed["export_digests"])

        # 7. Exclusion contexts strictly disable _eligible_export_digest.
        archives_dir = self.ws_path.parent / "history"
        t_worker = box._LIVE_EXPORT_WORKER.set(object())
        try:
            self.assertIsNotNone(
                box._eligible_export_digest(self.data, healed, "ses_fast", archives_dir)
            )
            for ctx_var in (
                history_reader.CURRENT,
                box._GUARDED_PURGE_HISTORY,
                history_recovery.FENCE,
                runtime_safeguard._ACTIVE,
            ):
                tok = ctx_var.set(object())
                try:
                    self.assertIsNone(
                        box._eligible_export_digest(
                            self.data, healed, "ses_fast", archives_dir
                        )
                    )
                finally:
                    ctx_var.reset(tok)
        finally:
            box._LIVE_EXPORT_WORKER.reset(t_worker)

        # 8. refresh_sessions prunes deleted/missing sessions from export_digests.
        with self.srv.lock:
            self.srv.sessions.clear()
        run_quit_pass(archive_spy=spy_archive)
        pruned = box.session_state(self.ws_path)
        self.assertEqual(pruned["export_digests"], {})

    def test_cooldown_resets_on_update_replace_on_resync_and_quit_handoff(self):
        self.srv.add_session("ses_evolving", title="Rev 1", updated=100)
        # Keep mutating updated timestamp for first few polls so cooldown resets!
        poll_count = {"n": 0}
        orig_hook = self.srv.activity_hook

        def bump_then_settle(n):
            poll_count["n"] = n
            if n <= 3:
                with self.srv.lock:
                    self.srv.sessions["ses_evolving"]["info"]["time"]["updated"] = (
                        100 + n
                    )
            if orig_hook:
                orig_hook(n)

        self.srv.activity_hook = bump_then_settle
        with patch.object(
            host_archive_service,
            "archive_session_direct",
            side_effect=self._fake_archive_direct,
        ):
            sync = self._make_sync(cooldown_polls=2, poll_interval=0.03)
            sync.start()
            self.assertTrue(self._wait_for(lambda: sync.metrics()["synced_count"] == 1))
            self.assertGreaterEqual(poll_count["n"], 4)
            # First write must have replace=False!
            self.assertFalse(self.direct_calls[0][1])

            # Now mutate session content AND updated timestamp -> resyncs with replace=True!
            with self.srv.lock:
                self.srv.sessions["ses_evolving"]["info"]["title"] = "Rev 2"
                self.srv.sessions["ses_evolving"]["info"]["time"]["updated"] = 999
                self.srv.sessions["ses_evolving"]["messages"].append(
                    {
                        "id": "msg_rev2",
                        "type": "user",
                        "text": "follow-up",
                        "time": {"created": 1700000002000},
                    }
                )
            self.assertTrue(self._wait_for(lambda: sync.metrics()["synced_count"] == 2))
            self.assertTrue(self.direct_calls[1][1])
            metrics = sync.stop(timeout=5.0)

        self.assertTrue(metrics["clean_stop"])
        # Authoritative Quit handoff check: re-exporting ses_evolving matches sessions-v2.json["synced"]
        # and private archive file digest byte-for-byte -> 0 updated sessions left for Quit!
        with lhs.LiveExportWorker(
            self.srv.endpoint, str(self.project_dir), local=True, version="2.5.0"
        ) as w:
            exp = w.export("ses_evolving")
        archived = box.archive_session(exp, self.data, copy_payload=True)
        state = box.session_state(self.ws_path)
        checkpoint = state["synced"]["ses_evolving"]
        target = self.ws_dir / "history" / (archived["info"]["id"] + ".json")
        digest = box._write_history_archive(target, archived, checkpoint)
        self.assertEqual(digest, checkpoint)

    def test_agents_are_never_copied_and_their_running_root_is_held_back(self):
        self.srv.add_session("ses_root", title="Busy Root", updated=900)
        self.srv.add_session(
            "ses_child_run", title="Running Child", updated=850, parent_id="ses_root"
        )
        self.srv.add_session(
            "ses_child_done", title="Done Child", updated=300, parent_id="ses_root"
        )
        self.srv.add_session(
            "ses_grand_done",
            title="Done Grandchild",
            updated=100,
            parent_id="ses_child_done",
        )
        self.srv.add_session("ses_idle", title="Idle Root", updated=50)
        # Only the agent's job marks the root busy.
        self.srv.jobs = [
            {
                "id": "job_sub",
                "sessionID": "ses_root",
                "childSessionID": "ses_child_run",
                "kind": "subagent",
                "status": "running",
            }
        ]

        with patch.object(
            host_archive_service,
            "archive_session_direct",
            side_effect=self._fake_archive_direct,
        ):
            sync = self._make_sync(cooldown_polls=1, max_sessions_per_cycle=3)
            try:
                for _ in range(3):
                    sync._cycle()
                state = box.session_state(self.ws_path)
                self.assertEqual(set(state["synced"]), {"ses_idle"})
                status = sync.last_status()
                self.assertEqual(status["state"], "paused")
                self.assertEqual(status["reason"], "active")
                self.assertEqual(status["synced"], 1)
                self.assertEqual(status["total"], 2)
                self.assertEqual(status["busy"], 1)
                self.assertEqual(status["pending"], 0)
                exported = [p for p in self.srv.request_log if p.endswith("/export")]
                self.assertTrue(exported)
                self.assertTrue(all("ses_idle" in p for p in exported), exported)
            finally:
                sync.stop(timeout=5.0)

    def test_excluded_session_drops_clean_watermark_and_reverifies_without_timestamp_change(
        self,
    ):
        self.srv.add_session("ses_same_ts", title="Rev 1", updated=500)
        with patch.object(
            host_archive_service,
            "archive_session_direct",
            side_effect=self._fake_archive_direct,
        ):
            sync = self._make_sync(cooldown_polls=1, max_sessions_per_cycle=2)
            try:
                # Cycle 1: syncs and sets clean watermark for (500, digest1).
                sync._cycle()
                self.assertEqual(len(self.direct_calls), 1)
                self.assertIn("ses_same_ts", sync._clean_watermarks)

                # Cycle 2: session becomes active -> enters excluded -> clean watermark popped!
                with self.srv.lock:
                    self.srv.active = {"ses_same_ts": {"type": "running"}}
                sync._cycle()
                self.assertNotIn("ses_same_ts", sync._clean_watermarks)

                # Mutate session content WITHOUT changing time.updated, then clear active.
                with self.srv.lock:
                    self.srv.sessions["ses_same_ts"]["info"]["title"] = "Rev 2"
                    self.srv.sessions["ses_same_ts"]["messages"].append(
                        {
                            "id": "msg_same_ts_2",
                            "type": "user",
                            "text": "changed while busy",
                            "time": {"created": 1700000003000},
                        }
                    )
                    self.srv.active = {}

                # Cycle 3: MUST re-export and replace host archive despite identical updated ts!
                sync._cycle()
                self.assertEqual(len(self.direct_calls), 2)
                self.assertTrue(self.direct_calls[1][1])  # replace=True
            finally:
                sync._close_worker()

    def test_cold_start_db_hash_seeding_graceful_fallback_on_unavailable_or_error(self):
        self.srv.add_session("ses_fb", title="Fallback", updated=500)
        raw = {
            "info": self.srv.sessions["ses_fb"]["info"],
            "messages": self.srv.sessions["ses_fb"]["messages"],
        }
        archived = box.archive_session(raw, self.data, copy_payload=True)
        aid = archived["info"]["id"]
        target = self.ws_dir / "history" / (aid + ".json")
        digest = box._write_history_archive(target, archived, None)
        size = target.stat().st_size
        box.atomic_json(
            box.session_file(self.ws_path),
            {
                "sessions": ["ses_fb"],
                "synced": {"ses_fb": digest},
                "host_sessions": {"ses_fb": aid},
                "db_hashes": {
                    "ses_fb": {"sha256": "a" * 64, "ctx": "b" * 64, "size": size}
                },
            },
        )

        for label, behavior in (
            (
                "available-false",
                lambda timeout=30.0: {
                    "ok": True,
                    "available": False,
                    "reason": "missing-db",
                },
            ),
            (
                "non-fatal-exception",
                lambda timeout=30.0: (_ for _ in ()).throw(RuntimeError("db-boom")),
            ),
        ):
            with self.subTest(case=label):
                seed_calls = []

                def make_factory(fn):
                    def factory(abort_event):
                        w = lhs.LiveExportWorker(
                            self.srv.endpoint,
                            str(self.project_dir),
                            local=True,
                            worker_timeout=None,
                            abort_event=abort_event,
                            version="2.5.0",
                        )

                        def stub_db(timeout=30.0, **kw):
                            seed_calls.append(timeout)
                            return fn(timeout=timeout)

                        w.db_session_hashes = stub_db
                        return w

                    return factory

                with patch.object(
                    host_archive_service,
                    "archive_session_direct",
                    side_effect=self._fake_archive_direct,
                ):
                    sync = self._make_sync(
                        cooldown_polls=1,
                        max_sessions_per_cycle=2,
                        worker_factory=make_factory(behavior),
                    )
                    try:
                        self.srv.request_log.clear()
                        sync._cycle()
                        # Cold-start seeding attempted once, failed silently (0 errors),
                        # and fell back cleanly to normal export verification!
                        self.assertEqual(len(seed_calls), 1)
                        self.assertEqual(sync.metrics()["errors"], 0)
                        self.assertIn("ses_fb", sync._clean_watermarks)
                        exports = [
                            p for p in self.srv.request_log if p.endswith("/export")
                        ]
                        self.assertEqual(
                            exports, ["/api/experimental/session/ses_fb/export"]
                        )
                        # Second cycle does NOT re-attempt DB seeding!
                        sync._cycle()
                        self.assertEqual(len(seed_calls), 1)
                    finally:
                        sync._close_worker()

    def test_large_existing_workspace_syncs_while_per_run_growth_and_total_ceilings_hold(
        self,
    ):
        self.assertEqual(lhs.MAX_WORKSPACE_HISTORY_FILES, 20000)
        self.assertEqual(lhs.MAX_WORKSPACE_HISTORY_BYTES, 16 * 1024 * 1024 * 1024)
        self.assertEqual(lhs.MAX_BG_RUN_ADDED_FILES, 2000)
        self.assertEqual(lhs.MAX_BG_RUN_ADDED_BYTES, 512 * 1024 * 1024)

        history_dir = self.ws_dir / "history"
        history_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        # Pre-seed a sparse 2 GiB existing archive (> old 512 MiB cap, < 16 GiB ceiling)
        # using zero real disk blocks to model a multi-GiB real workspace.
        legacy_big = history_dir / "ses_legacy_2gib.json"
        with open(legacy_big, "wb") as handle:
            os.truncate(handle.fileno(), 2 * 1024 * 1024 * 1024)

        self.srv.add_session("ses_small_a", updated=100, title="small turn a")
        with patch.object(
            host_archive_service,
            "archive_session_direct",
            side_effect=self._fake_archive_direct,
        ):
            sync = self._make_sync(cooldown_polls=1, max_sessions_per_cycle=4)
            try:
                sync._cycle()
                self.assertEqual(sync.metrics()["synced_count"], 1)
                self.assertEqual(sync.metrics()["errors"], 0)
                self.assertTrue(sync.metrics()["write_clean"])
                self.assertEqual(sync.last_status()["state"], "synced")
            finally:
                sync._close_worker()

        # Per-run new-file cap still blocks runaway creation while permitting updates
        # to existing archives (delta_files == 0).
        self.srv.add_session("ses_run_one", updated=200, title="run one")
        self.srv.add_session("ses_run_two", updated=210, title="run two")
        with patch.object(
            host_archive_service,
            "archive_session_direct",
            side_effect=self._fake_archive_direct,
        ):
            sync_files = self._make_sync(
                cooldown_polls=1,
                max_sessions_per_cycle=4,
                max_run_added_files=1,
            )
            try:
                sync_files._cycle()
                self.assertEqual(sync_files.metrics()["synced_count"], 1)
                self.assertGreaterEqual(sync_files.metrics()["errors"], 1)
                self.assertTrue(sync_files.metrics()["write_clean"])
                self.assertEqual(sync_files.last_status()["state"], "error")
                # Updating the already-existing archive does not add a new file.
                self.srv.add_session("ses_small_a", updated=220, title="small turn a2")
                sync_files._cycle()
                self.assertEqual(sync_files.metrics()["synced_count"], 2)
            finally:
                sync_files._close_worker()

        # Per-run net byte growth cap blocks runaway byte accumulation even well under
        # the 16 GiB total workspace ceiling.
        with self.srv.lock:
            self.srv.sessions.pop("ses_run_one", None)
            self.srv.sessions.pop("ses_run_two", None)
        self.srv.add_session("ses_growth_1", updated=300, title="x" * 2048)
        self.srv.add_session("ses_growth_2", updated=310, title="y" * 4096)
        with patch.object(
            host_archive_service,
            "archive_session_direct",
            side_effect=self._fake_archive_direct,
        ):
            sync_bytes = self._make_sync(
                cooldown_polls=1,
                max_sessions_per_cycle=4,
                max_run_added_bytes=3500,
            )
            try:
                sync_bytes._cycle()
                # ses_growth_2 (~4.4 KiB) exceeds 3500 net bytes and is refused while
                # ses_growth_1 (~2.4 KiB) succeeds cleanly without losing write_clean.
                self.assertEqual(sync_bytes.metrics()["synced_count"], 1)
                self.assertGreaterEqual(sync_bytes.metrics()["errors"], 1)
                self.assertTrue(sync_bytes.metrics()["write_clean"])
                self.assertEqual(sync_bytes.last_status()["state"], "error")
                st_after = box.session_state(self.ws_path)
                self.assertIn("ses_growth_1", st_after.get("synced", {}))
                self.assertNotIn("ses_growth_2", st_after.get("synced", {}))
            finally:
                sync_bytes._close_worker()

        # Zero per-run caps block new files/growth while permitting non-growing updates,
        # and shrinking an existing archive never refunds _bg_added_bytes.
        sync_zero = self._make_sync(
            cooldown_polls=1,
            max_run_added_files=0,
            max_run_added_bytes=0,
        )
        self.assertFalse(
            sync_zero._within_history_quota(
                history_dir, history_dir / "ses_brand_new.json", 100
            )
        )
        existing_file = next(
            p for p in history_dir.iterdir() if p.name != legacy_big.name
        )
        existing_size = existing_file.stat().st_size
        self.assertTrue(
            sync_zero._within_history_quota(history_dir, existing_file, existing_size)
        )
        self.assertFalse(
            sync_zero._within_history_quota(
                history_dir, existing_file, existing_size + 1
            )
        )
        self.assertTrue(
            sync_zero._within_history_quota(
                history_dir, existing_file, max(0, existing_size - 10)
            )
        )
        self.assertEqual(sync_zero._last_quota_delta, (0, 0))

    def test_cold_start_db_hash_seeding_accepts_settled_interrupted_entry_and_rejects_tamper(
        self,
    ):
        self.srv.add_session("ses_intr_ok", title="Settled Interrupted", updated=600)
        self.srv.add_session("ses_intr_bad", title="Tampered Interrupted", updated=601)
        schema_sha = "c" * 64
        db_hashes = {}
        synced = {}
        host_sessions = {}
        live_hashes = {}
        for sid, digest_char, interrupted_flag, tamper_ctx in (
            ("ses_intr_ok", "1", True, False),
            ("ses_intr_bad", "2", True, True),
        ):
            raw = {
                "info": self.srv.sessions[sid]["info"],
                "messages": self.srv.sessions[sid]["messages"],
            }
            archived = box.archive_session(raw, self.data, copy_payload=True)
            aid = archived["info"]["id"]
            target = self.ws_dir / "history" / (aid + ".json")
            checkpoint = box._write_history_archive(target, archived, None)
            inv_sha = box._inventory_item_sha256(self.srv.sessions[sid]["info"])
            row_sha = digest_char * 64
            live_hashes[sid] = row_sha
            synced[sid] = checkpoint
            host_sessions[sid] = aid
            entry = box._db_hash_entry(
                self.data,
                sid,
                aid,
                checkpoint,
                row_sha,
                schema_sha,
                inv_sha,
                target,
                interrupted=interrupted_flag,
            )
            if tamper_ctx:
                entry.pop(
                    "interrupted", None
                )  # Mismatches ctx(omitted=1) vs omitted=0!
            db_hashes[sid] = entry

        box.atomic_json(
            box.session_file(self.ws_path),
            {
                "sessions": ["ses_intr_ok", "ses_intr_bad"],
                "synced": synced,
                "host_sessions": host_sessions,
                "db_hashes": db_hashes,
            },
        )

        def factory(abort_event):
            w = lhs.LiveExportWorker(
                self.srv.endpoint,
                str(self.project_dir),
                local=True,
                worker_timeout=None,
                abort_event=abort_event,
                version="2.5.1",
            )
            w.db_session_hashes = lambda timeout=30.0, **kw: {
                "ok": True,
                "available": True,
                "schema_sha256": schema_sha,
                "hashes": dict(live_hashes),
                "ineligible": [],
            }
            return w

        with patch.object(
            host_archive_service,
            "archive_session_direct",
            side_effect=self._fake_archive_direct,
        ):
            sync = self._make_sync(
                cooldown_polls=1,
                max_sessions_per_cycle=4,
                worker_factory=factory,
            )
            try:
                self.srv.request_log.clear()
                sync._cycle()
                self.assertIn("ses_intr_ok", sync._clean_watermarks)
                exports = [p for p in self.srv.request_log if p.endswith("/export")]
                # Valid settled interrupted entry bypassed cold-start HTTP export,
                # while tampered entry failed closed and required HTTP export.
                self.assertNotIn(
                    "/api/experimental/session/ses_intr_ok/export", exports
                )
                self.assertIn("/api/experimental/session/ses_intr_bad/export", exports)
            finally:
                sync._close_worker()


class ProbeActivityWorkerTests(unittest.TestCase):
    def setUp(self):
        self.project_dir = "/tmp/synthetic-activity-project"
        self.srv = _MockLoopbackServer(self.project_dir)
        self.addCleanup(self.srv.close)
        self.data = {
            "id": "c" * 32,
            "project": self.project_dir,
            "opencode_version": "2.5.0",
        }

    def _factory(self, *, prestart=False):
        def make():
            worker = lhs.LiveExportWorker(
                self.srv.endpoint,
                self.project_dir,
                local=True,
                version=self.data["opencode_version"],
            )
            if prestart:
                worker.start()
            return worker

        if prestart:
            w = make()
            return lambda: w
        return make

    def test_two_quiet_pairs_succeed_with_one_worker_and_brief_busy(self):
        def hook(n):
            with self.srv.lock:
                self.srv.active = {"ses_busy": {"type": "running"}} if n == 1 else {}

        self.srv.activity_hook = hook
        lhs.probe_activity_worker(
            box,
            self.data,
            self.srv.endpoint,
            timeout=5.0,
            interval=0.02,
            worker_factory=self._factory(),
        )
        # 1 busy + 2 quiet = 3 pairs over 1 persistent HTTP keep-alive connection!
        self.assertEqual(self.srv.connections, 1)
        self.assertEqual(self.srv._activity_calls, 3)

    def test_shell_job_timeout_sets_recovery_eligible_and_timing(self):
        self.srv.jobs = [
            {
                "id": "job_1",
                "sessionID": "ses_job1",
                "kind": "subagent",
                "status": "running",
            }
        ]
        with self.assertRaises(box.HistoryWaitTimeout) as ctx:
            lhs.probe_activity_worker(
                box,
                self.data,
                self.srv.endpoint,
                timeout=0.35,
                interval=0.03,
                worker_factory=self._factory(prestart=True),
            )
        self.assertTrue(ctx.exception.recovery_eligible)
        self.assertIn("foreground-queries=", ctx.exception.timing_diagnostic)
        self.assertIn("background-queries=", ctx.exception.timing_diagnostic)

    def test_foreground_active_timeout_on_250_sets_interrupted_foreground(self):
        self.srv.active = {"ses_fg": {"type": "running"}}
        with self.assertRaises(box.HistoryWaitTimeout) as ctx:
            lhs.probe_activity_worker(
                box,
                self.data,
                self.srv.endpoint,
                timeout=0.35,
                interval=0.03,
                worker_factory=self._factory(prestart=True),
            )
        self.assertTrue(ctx.exception.recovery_eligible)
        self.assertTrue(ctx.exception.interrupted_foreground)

    def test_non_shell_job_refuses_recovery_eligibility(self):
        self.srv.jobs = [
            {
                "id": "job_vid",
                "sessionID": "ses_v1",
                "kind": "video",
                "status": "running",
            }
        ]
        with self.assertRaises(box.HistoryWaitTimeout) as ctx:
            lhs.probe_activity_worker(
                box,
                self.data,
                self.srv.endpoint,
                timeout=0.35,
                interval=0.03,
                worker_factory=self._factory(prestart=True),
            )
        self.assertFalse(ctx.exception.recovery_eligible)
        self.assertEqual(ctx.exception.recovery_reason, "non-shell-jobs")

    def test_invalid_json_sets_compatibility_category_and_invalid_options_fail(self):
        self.srv.bad_json_on_path = "/api/session/active"
        with self.assertRaises(box.BoxError) as ctx:
            lhs.probe_activity_worker(
                box,
                self.data,
                self.srv.endpoint,
                timeout=2.0,
                interval=0.02,
                worker_factory=self._factory(),
            )
        self.assertEqual(
            getattr(ctx.exception, "history_compatibility_category", None),
            "invalid-active-response",
        )

        with self.assertRaises(box.BoxError):
            lhs.probe_activity_worker(
                box,
                self.data,
                self.srv.endpoint,
                timeout=-1,
                interval=0.1,
                worker_factory=self._factory(),
            )

    def test_both_activity_transports_reject_boolean_wait_options(self):
        for field in ("timeout", "interval"):
            for wait in (lhs.probe_activity_worker, box.workspace_service.wait_history):
                with self.subTest(field=field, transport=wait.__name__):
                    with self.assertRaisesRegex(box.BoxError, "invalid-wait-options"):
                        wait(box, self.data, self.srv.endpoint, **{field: True})

    def test_malformed_active_response_skips_jobs_query(self):
        self.srv.active = {"invalid-session-id": {"type": "running"}}
        with lhs.LiveExportWorker(
            self.srv.endpoint, self.project_dir, local=True
        ) as worker:
            reply = worker.activity(timeout=2)
        self.assertIn("active", reply)
        self.assertNotIn("jobs", reply)

    def test_malformed_worker_json_is_a_compatibility_refusal(self):
        worker = lhs.LiveExportWorker(self.srv.endpoint, self.project_dir, local=True)
        with (
            patch.object(worker, "start"),
            patch.object(
                worker, "run", return_value=subprocess.CompletedProcess([], 0, "{", "")
            ),
            self.assertRaises(box.BoxError) as raised,
        ):
            lhs.probe_activity_worker(
                box, self.data, self.srv.endpoint, worker_factory=lambda: worker
            )
        self.assertEqual(
            raised.exception.history_compatibility_category, "invalid-active-response"
        )
        self.assertFalse(raised.exception.history_retryable)

    def test_a_wait_helper_killed_underneath_the_wait_is_marked_as_such(self):
        # Stopping the workspace kills the helper while it waits.
        made = []

        def make():
            made.append(self._factory()())
            return made[0]

        self.srv.active = {"ses_busy": {"type": "running"}}
        self.srv.activity_hook = lambda _n: made[0]._child.kill()
        with self.assertRaises(box.BoxError) as raised:
            lhs.probe_activity_worker(
                box,
                self.data,
                self.srv.endpoint,
                timeout=5.0,
                interval=0.02,
                worker_factory=make,
            )
        self.assertTrue(raised.exception.history_source_cleanup_failed)
        self.assertTrue(raised.exception.history_wait_helper_unconfirmed)

    def test_every_unclosed_wait_helper_is_marked_and_other_failures_are_not(self):
        quiet = {"active": {"data": {}}, "jobs": {"data": []}}

        def unclosed():
            raise lhs.LiveWorkerError("cleanup", history_source_cleanup_failed=True)

        def interrupted_close():
            error = KeyboardInterrupt()
            error.history_source_cleanup_failed = True
            raise error

        for name, activity, close, expected in (
            ("after-a-quiet-wait", quiet, unclosed, box.BoxError),
            ("during-an-interrupt", KeyboardInterrupt(), unclosed, KeyboardInterrupt),
            ("interrupted-close", quiet, interrupted_close, KeyboardInterrupt),
            ("closed", KeyboardInterrupt(), lambda: None, KeyboardInterrupt),
        ):
            worker = SimpleNamespace(
                start=lambda: None,
                activity=MagicMock(
                    side_effect=[activity, activity]
                    if isinstance(activity, dict)
                    else activity
                ),
                close=close,
            )
            with self.subTest(name), self.assertRaises(expected) as raised:
                lhs.probe_activity_worker(
                    box,
                    self.data,
                    self.srv.endpoint,
                    interval=0.02,
                    worker_factory=lambda: worker,
                )
            self.assertEqual(
                getattr(raised.exception, "history_wait_helper_unconfirmed", False),
                name != "closed",
            )


class LauncherWiringTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.project = self.root / "project"
        self.project.mkdir()
        self.ws_dir = self.root / "workspaces" / ("a" * 32)
        self.ws_dir.mkdir(parents=True)
        (self.ws_dir / "controller").mkdir()
        self.path = self.ws_dir / "workspace.json"
        self.data = {
            "id": "a" * 32,
            "project": str(self.project),
            "container": "oc-box-test",
            "home": "/home/test",
            "opencode_version": "2.5.0",
        }
        box.atomic_json(self.path, self.data)

    def tearDown(self):
        self.tmp.cleanup()

    def test_host_archive_lock_blocking_and_nonblocking(self):
        with lhs.host_archive_lock(self.root, blocking=True) as acquired:
            self.assertTrue(acquired)
            with lhs.try_host_archive_lock(self.root) as busy:
                self.assertFalse(busy)
        with lhs.try_host_archive_lock(self.root) as free:
            self.assertTrue(free)

    def test_history_worker_command_omits_password_from_argv_and_env(self):
        connection = {
            "url": "http://127.0.0.1:42424",
            "password": "s" * 48,
            "workspace": self.data["id"],
        }
        cmd = box.workspace_service.history_worker_command(
            box, self.data, connection, "print(1)"
        )
        self.assertEqual(cmd[:5], ["podman", "exec", "-i", "--workdir", "/"])
        self.assertNotIn("OPENCODE_PASSWORD", cmd)
        self.assertNotIn("OPENCODE_PASSWORD", cmd.environment)
        self.assertNotIn(connection["password"], " ".join(cmd))
        self.assertNotIn(connection["password"], repr(cmd.environment))

        with patch.object(
            box,
            "exec_command",
            return_value=box.ContainerCommand(["local-python"], {"A": "1"}),
        ) as custom_exec:
            delegated = box.workspace_service.history_worker_command(
                box, self.data, connection, "print(2)"
            )
        self.assertEqual(list(delegated), ["local-python"])
        custom_exec.assert_called_once()

    def test_wait_history_delegates_to_probe_activity_worker_only_when_eligible(self):
        connection = {
            "url": "http://127.0.0.1:42424",
            "password": "p" * 48,
            "workspace": self.data["id"],
        }
        token = box.workspace_service._LIVE_WORKER_CONNECTION.set(connection)
        try:
            with patch.object(lhs, "probe_activity_worker") as probe:
                box.workspace_service.wait_history(
                    box, self.data, connection, timeout=5, interval=0.1
                )
            probe.assert_called_once_with(
                box, self.data, connection, timeout=5, interval=0.1
            )
        finally:
            box.workspace_service._LIVE_WORKER_CONNECTION.reset(token)

    def test_live_export_pass_routes_run_v2_history_and_disconnect_flags(self):
        connection = {
            "url": "http://127.0.0.1:42424",
            "password": "p" * 48,
            "workspace": self.data["id"],
        }
        fake_worker = MagicMock()
        fake_worker.run.side_effect = [
            subprocess.CompletedProcess([], 0, "[]", ""),
            subprocess.CompletedProcess(
                [], 2, "", opencode_v2_io.MARKER + opencode_v2_io.HISTORY_TRANSPORT
            ),
            lhs.LiveWorkerError("protocol"),
        ]
        c_tok = box.workspace_service.CONNECTION.set(connection)
        e_tok = box.workspace_service._LIVE_WORKER_CONNECTION.set(connection)
        try:
            with patch.object(lhs, "LiveExportWorker", return_value=fake_worker):
                with box._live_export_pass(self.data):
                    inv = box.run_v2_history(self.data, "sessions")
                    self.assertEqual(inv.stdout, "[]")
                    with self.assertRaises(box.BoxError) as raised:
                        box.run_v2_history(self.data, "export", session="ses_one")
                    self.assertTrue(
                        getattr(raised.exception, "history_source_read_failed", False)
                    )
                    self.assertTrue(
                        getattr(raised.exception, "history_audited_disconnect", False)
                    )
                    with self.assertRaises(box.BoxError) as proto_err:
                        box.run_v2_history(self.data, "export", session="ses_two")
                    self.assertFalse(
                        getattr(
                            proto_err.exception, "history_source_read_failed", False
                        )
                    )
                    self.assertFalse(
                        getattr(
                            proto_err.exception, "history_audited_disconnect", False
                        )
                    )
            fake_worker.start.assert_called_once()
            fake_worker.close.assert_called_once()
        finally:
            box.workspace_service._LIVE_WORKER_CONNECTION.reset(e_tok)
            box.workspace_service.CONNECTION.reset(c_tok)

    def test_live_export_pass_routes_bound_quiet_source_wire_export_and_lease_ended(
        self,
    ):
        srv = _MockLoopbackServer(str(self.project))
        self.addCleanup(srv.close)
        srv.add_session("ses_quiet_1", title="Quiet One", updated=500)

        data = {**self.data, "container": "c" * 64, "opencode_version": "2.5.0"}
        connection = {**srv.endpoint, "workspace": data["id"]}
        engine_env = {"PATH": "/usr/bin:/bin", "XDG_RUNTIME_DIR": "/tmp/synthetic-run"}
        binding = box._QuietSyncBinding(data["container"], (), engine_env)
        binding.start_verified = True

        def spawn_holder():
            proc = subprocess.Popen(
                [sys.executable, "-c", "import sys; sys.stdin.read()"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )

            def cleanup():
                with contextlib.suppress(OSError):
                    proc.stdin.close()
                with contextlib.suppress(OSError):
                    proc.stdout.close()
                if proc.poll() is None:
                    proc.kill()
                with contextlib.suppress(OSError, subprocess.SubprocessError):
                    proc.wait(timeout=5)

            self.addCleanup(cleanup)
            return proc

        lock_obj = object()
        lock_tok = workspace_service.LIFECYCLE_LOCK.set(lock_obj)
        bind_tok = box._QUIET_SYNC_BINDING.set(binding)
        conn_tok = workspace_service.CONNECTION.set(connection)
        self.addCleanup(workspace_service.CONNECTION.reset, conn_tok)
        self.addCleanup(box._QUIET_SYNC_BINDING.reset, bind_tok)
        self.addCleanup(workspace_service.LIFECYCLE_LOCK.reset, lock_tok)

        source = workspace_service.HistorySource(box, data, stopped_source=True)
        source._lifecycle_lock = lock_obj
        source.connection = connection
        source.child = spawn_holder()
        q_tok = workspace_service._QUIET_HISTORY_SOURCE.set(source)
        self.addCleanup(workspace_service._QUIET_HISTORY_SOURCE.reset, q_tok)

        # 1. Bound quiet source activates LiveExportWorker with worker_command, routes
        #    sessions (wire=False) & export (wire=True), refuses audited disconnect, and
        #    raises lease-ended immediately if quiet_source.child dies mid-pass!
        wire_reply = subprocess.CompletedProcess(
            [],
            0,
            json.dumps(
                {
                    "data": {
                        "info": srv.sessions["ses_quiet_1"]["info"],
                        "messages": srv.sessions["ses_quiet_1"]["messages"],
                    }
                }
            ).encode("utf-8"),
            "",
        )
        wire_reply.quiet_export_envelope = True
        fake_worker = MagicMock()
        fake_worker.run.side_effect = [
            subprocess.CompletedProcess([], 0, "[]", ""),
            wire_reply,
            subprocess.CompletedProcess(
                [], 2, "", opencode_v2_io.MARKER + opencode_v2_io.HISTORY_TRANSPORT
            ),
        ]
        with patch.object(lhs, "LiveExportWorker", return_value=fake_worker) as cls:
            with box._live_export_pass(data):
                self.assertEqual(cls.call_count, 1)
                kw = cls.call_args.kwargs
                self.assertEqual(
                    kw["command"][:8],
                    [
                        "podman",
                        "exec",
                        "-i",
                        "--workdir",
                        "/",
                        data["container"],
                        "/usr/bin/env",
                        "-i",
                    ],
                )
                self.assertEqual(kw["command"][-1], lhs.STDIN_BOOTSTRAP)
                self.assertLess(len(kw["command"][-1].encode("utf-8")), 1024)
                self.assertEqual(kw["command_env"], engine_env)
                self.assertNotIn(connection["password"], repr(kw["command"]))
                self.assertNotIn(connection["password"], repr(kw["command_env"]))

                inv = box.run_v2_history(data, "sessions")
                self.assertEqual(inv.stdout, "[]")
                self.assertEqual(fake_worker.run.call_args_list[0].args, ("sessions",))
                self.assertFalse(fake_worker.run.call_args_list[0].kwargs["wire"])

                exp = box.run_v2_history(data, "export", session="ses_quiet_1")
                self.assertTrue(getattr(exp, "quiet_export_envelope", False))
                self.assertEqual(fake_worker.run.call_args_list[1].args, ("export",))
                self.assertEqual(
                    fake_worker.run.call_args_list[1].kwargs["session"], "ses_quiet_1"
                )
                self.assertTrue(fake_worker.run.call_args_list[1].kwargs["wire"])

                # Quiet transport error must NOT authorize post-stop Reader retry!
                with self.assertRaises(box.BoxError) as transport_err:
                    box.run_v2_history(data, "export", session="ses_quiet_1")
                self.assertFalse(
                    getattr(
                        transport_err.exception, "history_audited_disconnect", False
                    )
                )
                self.assertFalse(
                    getattr(
                        transport_err.exception, "history_source_read_failed", False
                    )
                )

                # Kill the quiet lease mid-pass -> next call refuses with lease-ended
                # BEFORE invoking worker.run!
                source.child.stdin.close()
                source.child.wait(timeout=5)
                calls_before = fake_worker.run.call_count
                with self.assertRaisesRegex(box.BoxError, r"\(lease-ended\)") as ended:
                    box.run_v2_history(data, "export", session="ses_quiet_1")
                self.assertEqual(
                    getattr(ended.exception, "history_source_category", None),
                    "lease-ended",
                )
                self.assertEqual(fake_worker.run.call_count, calls_before)
        fake_worker.start.assert_called_once()
        fake_worker.close.assert_called_once()

        # 2. End-to-end with a REAL LiveExportWorker speaking to _MockLoopbackServer!
        source.child = spawn_holder()
        local_cmd = box.ContainerCommand(
            [sys.executable, "-I", "-S", "-B", "-c", lhs.WORKER_SCRIPT],
            {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
        )
        with patch.object(source, "worker_command", return_value=local_cmd):
            with box._live_export_pass(data):
                listed = box.list_container_sessions(data)
                self.assertEqual([s["id"] for s in listed], ["ses_quiet_1"])
                exported = box.export_container_session(data, "ses_quiet_1")
                self.assertEqual(exported["info"]["title"], "Quiet One")
                self.assertEqual(len(exported["messages"]), 1)
        self.assertEqual(srv.connections, 1)

        # 3. Non-Popen child, unverified start, or mismatched container skips worker!
        for case, mutate in (
            ("mock-child", lambda: setattr(source, "child", MagicMock())),
            ("unverified-start", lambda: setattr(binding, "start_verified", False)),
            (
                "wrong-container",
                lambda: setattr(binding, "container", "d" * 64),
            ),
        ):
            with self.subTest(skip_case=case):
                source.child = spawn_holder()
                binding.start_verified = True
                binding.container = data["container"]
                mutate()
                with patch.object(lhs, "LiveExportWorker") as cls:
                    with box._live_export_pass(data):
                        self.assertIsNone(box._LIVE_EXPORT_WORKER.get())
                    cls.assert_not_called()

    def test_check_host_service_with_none_inspects_real_host_state(self):
        host_state = self.root / "real-host-state"
        (host_state / "opencode").mkdir(parents=True, mode=0o700)
        (host_state / "opencode" / "service.json").write_text('{"pid": 1}\n')
        with patch.dict(os.environ, {"XDG_STATE_HOME": str(host_state)}, clear=False):
            with self.assertRaises(history_reader.Refusal):
                lhs._check_host_service(None, time.monotonic() + 2.0)

    def test_direct_host_archive_oversize_fallback_and_projection_failure_records_host_session(
        self,
    ):
        archived = {
            "info": {
                "id": "ses_archive_big",
                "location": {"directory": str(self.ws_dir / "controller")},
                "title": "hello",
                "time": {"created": 1, "updated": 1},
            },
            "messages": [],
        }
        state = {"sessions": ["ses_src"], "synced": {}, "host_sessions": {}}
        with (
            patch.object(box, "state_root", return_value=self.root),
            patch.object(host_archive_service, "MAX_ARCHIVE_BYTES", 10),
        ):
            self.assertFalse(
                box._archive_host_session_direct(
                    self.path,
                    self.data,
                    archived,
                    replace=False,
                    state=state,
                    ident="ses_src",
                )
            )
            self.assertEqual(state["host_sessions"], {})

        with (
            patch.object(box, "state_root", return_value=self.root),
            patch.object(
                host_archive_service,
                "archive_session_direct",
                return_value={
                    "info": {
                        "id": "ses_archive_big",
                        "location": {"directory": "/wrong/dir"},
                        "title": "tampered",
                        "time": {"created": 1, "updated": 2},
                    },
                    "messages": [],
                },
            ),
        ):
            with self.assertRaisesRegex(box.BoxError, "verification failed"):
                box._archive_host_session_direct(
                    self.path,
                    self.data,
                    archived,
                    replace=False,
                    state=state,
                    ident="ses_src",
                )
        persisted = box.session_state(self.path)
        self.assertEqual(persisted["host_sessions"], {"ses_src": "ses_archive_big"})
        self.assertNotIn("ses_src", persisted["synced"])

    def test_probe_activity_worker_mid_request_timeout_preserves_recovery_and_clean_close(
        self,
    ):
        srv = _MockLoopbackServer(str(self.project))
        self.addCleanup(srv.close)
        srv.jobs = [
            {
                "id": "job_shell_1",
                "sessionID": "ses_shell_1",
                "kind": "shell",
                "status": "running",
            }
        ]

        def slow_on_third(count):
            if count >= 3:
                srv.delay_on_path["/api/experimental/job"] = 0.6

        srv.activity_hook = slow_on_third
        worker = lhs.LiveExportWorker(
            srv.endpoint,
            str(self.project),
            local=True,
            action_timeout=5.0,
            version="2.5.0",
        )
        worker.start()
        with self.assertRaises(box.HistoryWaitTimeout) as ctx:
            lhs.probe_activity_worker(
                box,
                self.data,
                srv.endpoint,
                timeout=0.35,
                interval=0.02,
                worker_factory=lambda: worker,
            )
        self.assertTrue(ctx.exception.recovery_eligible)
        self.assertFalse(getattr(ctx.exception, "history_source_cleanup_failed", False))

    def test_direct_host_archive_fallback_and_mutated_host_sessions_tracking(self):
        archived = {
            "info": {
                "id": "ses_archive_one",
                "location": {"directory": str(self.ws_dir / "controller")},
                "title": "hello",
                "time": {"created": 1, "updated": 1},
            },
            "messages": [],
        }
        state = {"sessions": ["ses_src"], "synced": {}, "host_sessions": {}}
        with (
            patch.object(box, "state_root", return_value=self.root),
            patch.object(
                host_archive_service,
                "archive_session_direct",
                side_effect=host_archive_service.DirectArchiveError(
                    "unsupported", mutated=False
                ),
            ),
        ):
            self.assertFalse(
                box._archive_host_session_direct(
                    self.path,
                    self.data,
                    archived,
                    replace=False,
                    state=state,
                    ident="ses_src",
                )
            )
            self.assertEqual(state["host_sessions"], {})

        with (
            patch.object(box, "state_root", return_value=self.root),
            patch.object(
                host_archive_service,
                "archive_session_direct",
                side_effect=host_archive_service.DirectArchiveError(
                    "deadline", mutated=True
                ),
            ),
        ):
            with self.assertRaisesRegex(box.BoxError, "synchronization failed"):
                box._archive_host_session_direct(
                    self.path,
                    self.data,
                    archived,
                    replace=False,
                    state=state,
                    ident="ses_src",
                )
        persisted = box.session_state(self.path)
        self.assertEqual(persisted["host_sessions"], {"ses_src": "ses_archive_one"})
        self.assertNotIn("ses_src", persisted["synced"])

        oversize_state = {"sessions": ["ses_src"], "synced": {}, "host_sessions": {}}
        with (
            patch.object(box, "state_root", return_value=self.root),
            patch.object(
                host_archive_service,
                "archive_session_direct",
                side_effect=host_archive_service.DirectArchiveError(
                    "oversize", mutated=False
                ),
            ),
        ):
            self.assertFalse(
                box._archive_host_session_direct(
                    self.path,
                    self.data,
                    archived,
                    replace=False,
                    state=oversize_state,
                    ident="ses_src",
                )
            )
            self.assertEqual(oversize_state["host_sessions"], {})

        with (
            patch.object(box, "state_root", return_value=self.root),
            patch.object(
                host_archive_service,
                "archive_session_direct",
                side_effect=host_archive_service.DirectArchiveError("child-sessions"),
            ),
        ):
            with self.assertRaisesRegex(box.BoxError, "linked child sessions"):
                box._archive_host_session_direct(
                    self.path,
                    self.data,
                    archived,
                    replace=True,
                    state=state,
                    ident="ses_src",
                )


class LiveHistorySyncPreferenceTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        root = Path(
            self.stack.enter_context(
                tempfile.TemporaryDirectory(prefix="oc-box-live-sync-pref-")
            )
        )
        self.root = root
        self.state = root / "state"
        self.stack.enter_context(
            patch.dict(
                os.environ,
                {"OC_BOX_STATE_HOME": str(self.state), "OC_BOX_CONTAINER": "0"},
            )
        )
        self.project = root / "project"
        self.project.mkdir()
        self.path, self.data = box.create_workspace(self.project, "tumbleweed")
        self.data.update(ready=True, opencode_version="2.5.0")
        box.atomic_json(self.path, self.data)
        self.ident = self.data["id"]
        self.original = self.path.read_bytes()
        self.stack.enter_context(contextlib.redirect_stdout(io.StringIO()))

    def test_parsers_keep_default_none_and_reject_conflicting_flags(self):
        for parser_fn in (box.parser, workspace_service.web_parser):
            with self.subTest(parser=parser_fn.__name__):
                p = parser_fn()
                default = p.parse_args([])
                self.assertIsNone(default.live_history_sync)
                self.assertIsNone(default.live_history_sync_sidebar)
                self.assertTrue(box.effective_live_history_sync(default))
                self.assertTrue(box.effective_live_history_sync_sidebar(default))
                self.assertIs(
                    p.parse_args(["--live-history-sync"]).live_history_sync, True
                )
                self.assertIs(
                    p.parse_args(["--no-live-history-sync"]).live_history_sync, False
                )
                self.assertIs(
                    p.parse_args(
                        ["--live-history-sync-sidebar"]
                    ).live_history_sync_sidebar,
                    True,
                )
                self.assertIs(
                    p.parse_args(
                        ["--no-live-history-sync-sidebar"]
                    ).live_history_sync_sidebar,
                    False,
                )
                for conflict in (
                    ["--live-history-sync", "--no-live-history-sync"],
                    ["--live-history-sync-sidebar", "--no-live-history-sync-sidebar"],
                ):
                    with (
                        contextlib.redirect_stderr(io.StringIO()),
                        self.assertRaises(SystemExit) as raised,
                    ):
                        p.parse_args(conflict)
                    self.assertEqual(raised.exception.code, 2)

    def test_configure_resolution_persistence_coupling_corrupt_and_v1(self):
        args = box.parser().parse_args([])
        box.configure_live_history_sync(self.path, self.data, args, "2.5.0")
        self.assertTrue(box.effective_live_history_sync(args))
        self.assertTrue(box.effective_live_history_sync_sidebar(args))
        self.assertFalse((self.path.parent / preferences.FILE_NAME).exists())

        # Disabling sidebar alone persists sidebar=False while live sync stays True.
        no_sidebar = box.parser().parse_args(["--no-live-history-sync-sidebar"])
        box.configure_live_history_sync(self.path, self.data, no_sidebar, "2.5.0")
        self.assertTrue(box.effective_live_history_sync(no_sidebar))
        self.assertFalse(box.effective_live_history_sync_sidebar(no_sidebar))
        self.assertIs(
            preferences.read(self.path, self.ident)["live_history_sync_sidebar"], False
        )
        self.assertEqual(self.path.read_bytes(), self.original)

        # Disabling live sync persists live_history_sync=False and preserves sidebar=False.
        off = box.parser().parse_args(["--no-live-history-sync"])
        box.configure_live_history_sync(self.path, self.data, off, "2.5.0")
        self.assertFalse(box.effective_live_history_sync(off))
        self.assertFalse(box.effective_live_history_sync_sidebar(off))
        saved = preferences.read(self.path, self.ident)
        self.assertIs(saved["live_history_sync"], False)
        self.assertIs(saved["live_history_sync_sidebar"], False)

        # Sidebar startup flags refuse when effective live sync is False.
        for flag in ("--live-history-sync-sidebar", "--no-live-history-sync-sidebar"):
            with self.subTest(flag=flag):
                bad = box.parser().parse_args([flag])
                with self.assertRaisesRegex(
                    box.BoxError, "require --live-history-sync"
                ):
                    box.configure_live_history_sync(self.path, self.data, bad, "2.5.0")
                bad_combo = box.parser().parse_args(["--no-live-history-sync", flag])
                with self.assertRaisesRegex(
                    box.BoxError, "require --live-history-sync"
                ):
                    box.configure_live_history_sync(
                        self.path, self.data, bad_combo, "2.5.0"
                    )

        # Re-enabling live sync restores live_history_sync=True while preserving saved sidebar=False!
        on = box.parser().parse_args(["--live-history-sync"])
        box.configure_live_history_sync(self.path, self.data, on, "2.5.0")
        self.assertTrue(box.effective_live_history_sync(on))
        self.assertFalse(box.effective_live_history_sync_sidebar(on))
        # Idempotent on same client args (does not rewrite preference file).
        policy = self.path.parent / preferences.FILE_NAME
        stamp = policy.stat().st_mtime_ns
        box.configure_live_history_sync(self.path, self.data, on, "2.5.0")
        self.assertEqual(policy.stat().st_mtime_ns, stamp)

        # V1 ignores saved preferences without explicit flag, refuses explicit flags.
        v1_default = box.parser().parse_args([])
        box.configure_live_history_sync(self.path, self.data, v1_default, "1.19.5")
        self.assertFalse(box.effective_live_history_sync(v1_default))
        self.assertFalse(box.effective_live_history_sync_sidebar(v1_default))
        for flag, expected in (
            (
                "--live-history-sync",
                "--live-history-sync/--no-live-history-sync require native OpenCode 2.x.",
            ),
            (
                "--no-live-history-sync",
                "--live-history-sync/--no-live-history-sync require native OpenCode 2.x.",
            ),
            (
                "--live-history-sync-sidebar",
                "--live-history-sync-sidebar/--no-live-history-sync-sidebar require native OpenCode 2.x.",
            ),
            (
                "--no-live-history-sync-sidebar",
                "--live-history-sync-sidebar/--no-live-history-sync-sidebar require native OpenCode 2.x.",
            ),
        ):
            with self.subTest(v1_flag=flag):
                v1_explicit = box.parser().parse_args([flag])
                with self.assertRaisesRegex(box.BoxError, expected):
                    box.configure_live_history_sync(
                        self.path, self.data, v1_explicit, "1.19.5"
                    )

        # Corrupt preference file refuses cleanly even with explicit override.
        policy.write_text("{corrupt")
        policy.chmod(0o600)
        for flags in ((), ("--no-live-history-sync",), ("--live-history-sync",)):
            with self.subTest(corrupt_flags=flags):
                corrupt_args = box.parser().parse_args(list(flags))
                with self.assertRaises(box.BoxError):
                    box.configure_live_history_sync(
                        self.path, self.data, corrupt_args, "2.5.0"
                    )
                self.assertEqual(policy.read_text(), "{corrupt")

    def test_unrelated_commands_attach_and_v1_are_refused_before_side_effects(self):
        flags = (
            "--live-history-sync",
            "--no-live-history-sync",
            "--live-history-sync-sidebar",
            "--no-live-history-sync-sidebar",
        )
        non_owning = (
            ["stop"],
            ["sync"],
            ["sync", "--persisted"],
            ["terminal"],
            ["terminal", "--maintenance"],
            ["repair"],
            ["list"],
            ["distros"],
            ["status"],
            ["--status"],
            ["--about"],
            ["--version"],
            ["--json"],
            ["credentials"],
            ["purge"],
            ["upgrade"],
        )
        with (
            patch.object(box, "check_backend") as backend,
            patch.object(box, "launch_credentials") as unlock,
        ):
            for cmd in non_owning:
                for flag in flags:
                    with (
                        self.subTest(cmd=cmd, flag=flag),
                        self.assertRaises(box.BoxError),
                    ):
                        box.main([*cmd, flag])
            with contextlib.redirect_stderr(io.StringIO()):
                for dedicated in (
                    "tui",
                    "logs",
                    "preferences",
                    "doctor",
                    "completion",
                    "backup",
                    "secrets",
                ):
                    with (
                        self.subTest(dedicated=dedicated),
                        self.assertRaises(SystemExit),
                    ):
                        box.main([dedicated, "--no-live-history-sync"])
                    with (
                        self.subTest(dedicated_sidebar=dedicated),
                        self.assertRaises(SystemExit),
                    ):
                        box.main([dedicated, "--no-live-history-sync-sidebar"])
            # Combining --no-live-history-sync with sidebar flags refuses before backend.
            for cmd in (["start"], ["reset"], ["web"]):
                for sflag in (
                    "--live-history-sync-sidebar",
                    "--no-live-history-sync-sidebar",
                ):
                    with (
                        self.subTest(combo=(cmd, sflag)),
                        self.assertRaisesRegex(
                            box.BoxError, "require --live-history-sync"
                        ),
                    ):
                        box.main([*cmd, "--no-live-history-sync", sflag])
        backend.assert_not_called()
        unlock.assert_not_called()

        # Refused when attaching to an already-running controller (TUI, reset, web).
        with (
            patch.object(box, "check_backend"),
            patch.object(workspace_service, "controller_running", return_value=True),
            patch.object(workspace_service, "attach") as attach,
            patch.object(box, "launch_credentials") as unlock,
        ):
            for flag in flags:
                for argv, pattern in (
                    (["start", "--workspace", self.ident, flag], "active V2 workspace"),
                    (["reset", "--workspace", self.ident, flag], "active V2 workspace"),
                    (["web", "--workspace", self.ident, flag], "attached web client"),
                ):
                    with (
                        self.subTest(attach_argv=argv),
                        self.assertRaisesRegex(box.BoxError, pattern),
                    ):
                        box.main(argv)
        attach.assert_not_called()
        unlock.assert_not_called()
        self.assertFalse((self.path.parent / preferences.FILE_NAME).exists())

        # V1 refusal precedes workspace creation, reset removal, and credentials.
        fresh = self.root / "fresh-v1-project"
        fresh.mkdir()
        with (
            patch.object(box, "check_backend"),
            patch.object(workspace_service, "controller_running", return_value=False),
            patch.object(box, "detect_opencode_release", return_value="1.19.5"),
            patch.object(box, "create_workspace") as create,
            patch.object(box, "remove_resources") as remove,
            patch.object(box, "launch_credentials") as unlock,
        ):
            for flag in flags:
                for argv in (
                    ["--project", str(fresh), flag],
                    ["start", "--workspace", self.ident, flag],
                    ["reset", "--workspace", self.ident, flag],
                    ["reset", "--recreate", "--workspace", self.ident, flag],
                ):
                    with (
                        self.subTest(v1_argv=argv),
                        self.assertRaisesRegex(box.BoxError, "native OpenCode 2.x"),
                    ):
                        box.main(argv)
            create.assert_not_called()
            remove.assert_not_called()
            unlock.assert_not_called()
        self.assertFalse((self.path.parent / preferences.FILE_NAME).exists())

    def test_owning_start_reset_and_web_persist_and_inherit_preferences(self):
        with (
            patch.object(box, "check_backend"),
            patch.object(box, "check_resource_controllers"),
            patch.object(box, "check_private_output"),
            patch.object(workspace_service, "controller_running", return_value=False),
            patch.object(box, "detect_opencode_release", return_value="2.5.0"),
            patch.object(
                box, "inspect_owned", return_value={"Id": "f" * 64}
            ) as inspect,
            patch.object(box, "remove_resources") as remove,
            patch.object(
                box,
                "launch_credentials",
                side_effect=lambda *a: contextlib.nullcontext(),
            ),
            patch.object(
                box,
                "validate_host_drop",
                side_effect=box.HostImportUnavailable("not interactive"),
            ),
            patch.object(box, "launch", return_value=0) as launch,
        ):
            # start --no-live-history-sync persists False and resolves effective False.
            self.assertEqual(
                box.main(
                    ["start", "--workspace", self.ident, "--no-live-history-sync"]
                ),
                0,
            )
            self.assertFalse(box.effective_live_history_sync(launch.call_args.args[2]))
            self.assertFalse(
                box.effective_live_history_sync_sidebar(launch.call_args.args[2])
            )
            self.assertIs(
                preferences.read(self.path, self.ident)["live_history_sync"], False
            )
            workspace_data = box.read_json(self.path)
            self.assertNotIn("live_history_sync", workspace_data)
            self.assertNotIn("live_history_sync_sidebar", workspace_data)

            # Subsequent web launch with no flag inherits saved False.
            self.assertEqual(
                box.main(["web", "--workspace", self.ident, "--no-open"]), 0
            )
            self.assertFalse(box.effective_live_history_sync(launch.call_args.args[2]))

            # reset --plan with sidebar flag while live_history_sync is saved False refuses!
            with self.assertRaisesRegex(box.BoxError, "require --live-history-sync"):
                box.main(
                    [
                        "reset",
                        "--plan",
                        "--workspace",
                        self.ident,
                        "--live-history-sync-sidebar",
                    ]
                )

            # web --live-history-sync --no-live-history-sync-sidebar re-enables sync & hides sidebar.
            self.assertEqual(
                box.main(
                    [
                        "web",
                        "--workspace",
                        self.ident,
                        "--no-open",
                        "--live-history-sync",
                        "--no-live-history-sync-sidebar",
                    ]
                ),
                0,
            )
            self.assertTrue(box.effective_live_history_sync(launch.call_args.args[2]))
            self.assertFalse(
                box.effective_live_history_sync_sidebar(launch.call_args.args[2])
            )
            saved = preferences.read(self.path, self.ident)
            self.assertIs(saved["live_history_sync"], True)
            self.assertIs(saved["live_history_sync_sidebar"], False)

            # reset --workspace ID --live-history-sync-sidebar uses existing container (no rebuild) & saves True.
            self.assertEqual(
                box.main(
                    ["reset", "--workspace", self.ident, "--live-history-sync-sidebar"]
                ),
                0,
            )
            remove.assert_not_called()
            self.assertTrue(box.effective_live_history_sync(launch.call_args.args[2]))
            self.assertTrue(
                box.effective_live_history_sync_sidebar(launch.call_args.args[2])
            )
            self.assertIs(
                preferences.read(self.path, self.ident)["live_history_sync_sidebar"],
                True,
            )

            # reset with missing container does NOT persist preferences!
            inspect.return_value = None
            with self.assertRaisesRegex(box.BoxError, "container is missing"):
                box.main(["reset", "--workspace", self.ident, "--no-live-history-sync"])
            self.assertIs(
                preferences.read(self.path, self.ident)["live_history_sync"], True
            )

    def _make_eligible_owner(self):
        owner = object.__new__(workspace_service.Owner)
        owner.connection = {
            "url": "http://127.0.0.1:42424",
            "password": "p" * 48,
            "workspace": self.ident,
        }
        owner.ready = True
        owner.closing = True
        owner.clients = 0
        owner._guest_stop_token = None
        owner._stop_token = workspace_control.capture(self.path)
        owner.publish = MagicMock()
        owner.wait_clients = MagicMock()
        return owner

    def test_launch_client_gates_live_background_sync_and_sidebar_while_keeping_quit_sync(
        self,
    ):
        for command, live_enabled, sidebar_enabled, expect_bg, expect_sidebar in (
            ("start", True, True, True, True),
            ("start", True, False, True, False),
            ("start", False, True, False, False),
            ("reset", False, True, False, False),
            ("web", True, True, True, False),
            ("web", False, True, False, False),
        ):
            with self.subTest(
                command=command,
                live_enabled=live_enabled,
                sidebar_enabled=sidebar_enabled,
            ):
                owner = self._make_eligible_owner()
                args = box.parser().parse_args(
                    ["start" if command == "web" else command]
                )
                args.command = command
                args._live_history_sync_enabled = live_enabled
                args._live_history_sync_sidebar_enabled = sidebar_enabled
                args._live_history_sync_resolved = True

                fake_sync = MagicMock()
                fake_sync._stop_event = threading.Event()
                fake_sync.is_alive.return_value = False
                fake_sync.stop.return_value = {"clean_stop": True}
                seen_quit_conn = []

                def capture_sync_sessions(path, data):
                    seen_quit_conn.append(box._QUIT_EXPORT_CONNECTION.get())

                token = workspace_service._LIVE_WORKER_CONNECTION.set(owner.connection)
                try:
                    with (
                        patch.object(
                            box, "refresh_sessions", return_value={"last": "ses_demo"}
                        ),
                        patch.object(
                            host_archive_service, "_can_pin_child", return_value=True
                        ),
                        patch.object(
                            lhs, "LiveBackgroundSync", return_value=fake_sync
                        ) as bg_cls,
                        patch.object(
                            workspace_service,
                            "client_command",
                            return_value=["native-tui"],
                        ) as client_cmd,
                        patch.object(box, "run_native_tui", return_value=0),
                        patch.object(workspace_service, "web_session", return_value=0),
                        patch.object(workspace_service, "wait_history") as wait_hist,
                        patch.object(
                            box, "sync_sessions", side_effect=capture_sync_sessions
                        ),
                    ):
                        code = box.launch_client(
                            self.path, self.data, args, "2.5.0", None, owner
                        )
                finally:
                    workspace_service._LIVE_WORKER_CONNECTION.reset(token)

                self.assertEqual(code, 0)
                if expect_bg:
                    bg_cls.assert_called_once()
                    fake_sync.start.assert_called_once()
                    fake_sync.stop.assert_called_once()
                else:
                    bg_cls.assert_not_called()
                    fake_sync.start.assert_not_called()
                if command != "web":
                    # The first command is the TUI; quit queries follow it.
                    self.assertEqual(
                        client_cmd.call_args_list[0].kwargs.get(
                            "live_history_sync_sidebar", False
                        ),
                        expect_sidebar,
                    )
                # Authoritative Quit sync stays active even when LiveBackgroundSync is off!
                wait_hist.assert_called_once()
                self.assertEqual(len(seen_quit_conn), 1)
                if command in ("start", "reset", "web"):
                    self.assertIs(seen_quit_conn[0], owner.connection)

    def test_client_command_sets_live_history_sync_sidebar_env_only_for_interactive_tui(
        self,
    ):
        connection = {
            "url": "http://127.0.0.1:42424",
            "password": "p" * 48,
            "workspace": self.ident,
        }
        tui_argv = [
            box.CONTAINER_OPENCODE,
            box.container_project(self.data),
            "--server",
            connection["url"],
        ]

        def env_names(arguments, *, interactive=True, ui_owner=True, sidebar=False):
            cmd = workspace_service.client_command(
                box,
                self.data,
                connection,
                arguments,
                interactive=interactive,
                ui_owner=ui_owner,
                live_history_sync_sidebar=sidebar,
            )
            return json.loads(cmd[cmd.index("-c") + 2])

        self.assertEqual(
            env_names(tui_argv, sidebar=True).get("OC_BOX_LIVE_HISTORY_SYNC_SIDEBAR"),
            "1",
        )
        self.assertEqual(
            env_names(tui_argv, ui_owner=False, sidebar=True).get(
                "OC_BOX_LIVE_HISTORY_SYNC_SIDEBAR"
            ),
            "1",
        )
        self.assertNotIn(
            "OC_BOX_LIVE_HISTORY_SYNC_SIDEBAR", env_names(tui_argv, sidebar=False)
        )
        # Non-TUI or non-interactive commands never receive the sidebar env flag.
        for non_tui, interactive in (
            ([box.CONTAINER_OPENCODE, "api", "get", "/api/info"], False),
            ([box.CONTAINER_OPENCODE, "export", "ses_demo"], False),
            (["python3", "-c", "session-terminal"], True),
            (tui_argv, False),
        ):
            with self.subTest(non_tui=non_tui, interactive=interactive):
                self.assertNotIn(
                    "OC_BOX_LIVE_HISTORY_SYNC_SIDEBAR",
                    env_names(non_tui, interactive=interactive, sidebar=True),
                )


class OversizedSessionTests(unittest.TestCase):
    """One session too large to copy never costs the others their turn."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="oc-box-oversized-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.project = self.root / "project"
        self.project.mkdir()
        environment = patch.dict(
            os.environ, {"OC_BOX_STATE_HOME": str(self.root / "state")}
        )
        environment.start()
        self.addCleanup(environment.stop)
        self.path, self.data = box.create_workspace(self.project, "tumbleweed")
        self.data["opencode_version"] = "2.5.0"
        box.atomic_json(self.path, self.data)
        self.directory = box.container_project(self.data)
        self.srv = _MockLoopbackServer(self.directory)
        self.addCleanup(self.srv.close)
        self.srv.add_session(
            "ses_big",
            updated=300,
            messages=[
                {
                    "id": "msg_big",
                    "type": "user",
                    "text": "private-content " * 2000,
                    "time": {"created": 1700000000100},
                }
            ],
        )
        self.srv.add_session("ses_small", updated=200)
        self.srv.add_session("ses_other", updated=100)
        self.connection = {"workspace": self.data["id"], **self.srv.endpoint}

    def test_live_worker_refuses_only_the_oversized_export_and_keeps_serving(self):
        fixed = "MAX_EXPORT_PAYLOAD = 512 * 1024 * 1024"
        script = lhs.WORKER_SCRIPT.replace(fixed, "MAX_EXPORT_PAYLOAD = 4096")
        self.assertNotEqual(script, lhs.WORKER_SCRIPT)
        cases = {
            # The host's own limit, which follows its free memory.
            "host": (
                patch.object(lhs, "action_payload_limit", return_value=4096),
                {"local": True},
            ),
            # The protocol's fixed limit, refused inside the container.
            "container": (
                contextlib.nullcontext(),
                {"command": [sys.executable, "-I", "-S", "-B", "-c", script]},
            ),
        }
        for name, (limit, options) in cases.items():
            with (
                self.subTest(limit=name),
                limit,
                lhs.LiveExportWorker(
                    self.srv.endpoint, self.directory, version="2.5.0", **options
                ) as worker,
            ):
                for wire in (False, True):
                    result = worker.run("export", session="ses_big", wire=wire)
                    self.assertEqual(result.returncode, 2)
                    self.assertEqual(
                        opencode_v2_io.fixed_message(result.stderr),
                        opencode_v2_io.OVERSIZED,
                    )
                with self.assertRaises(lhs.LiveWorkerError) as refused:
                    worker.export_checked("ses_big")
                self.assertEqual(refused.exception.category, "oversize")
                self.assertEqual(worker.export("ses_small")["info"]["id"], "ses_small")

    def test_post_stop_helper_refuses_only_the_oversized_export_and_keeps_serving(
        self,
    ):
        fixed = "HISTORY_WORKER_EXPORT_PAYLOAD = 512 * 1024 * 1024"
        source = (box.PACKAGE / "opencode_v2_io.py").read_text()
        self.assertIn(fixed, source)
        for name in ("host", "container"):
            reply_limit = (
                patch.object(
                    box.opencode_v2_io,
                    "history_worker_payload_limit",
                    return_value=4096,
                )
                if name == "host"
                else contextlib.nullcontext()
            )

            def command(argv):
                script, *rest = argv[4:]
                if name == "container":
                    script = script.replace(
                        fixed, "HISTORY_WORKER_EXPORT_PAYLOAD = 4096"
                    )

                class Command(list):
                    environment = {"PATH": "/usr/bin:/bin"}

                return Command([sys.executable, "-I", "-S", "-B", "-c", script, *rest])

            reader = SimpleNamespace(
                connection=self.connection,
                remaining=lambda: 60,
                child=SimpleNamespace(poll=lambda: None),
                command=command,
                data=self.data,
            )
            token = history_reader.CURRENT.set(reader)
            try:
                with (
                    self.subTest(limit=name),
                    reply_limit,
                    patch.object(
                        workspace_service,
                        "live_connection",
                        return_value=self.connection,
                    ),
                    history_reader.export_pass(box, self.data),
                ):
                    stream = history_reader.EXPORTS.get()
                    result = stream.run(self.data, "export", {"session": "ses_big"})
                    self.assertEqual(result.returncode, 2)
                    self.assertEqual(
                        opencode_v2_io.fixed_message(result.stderr),
                        opencode_v2_io.OVERSIZED,
                    )
                    result = stream.run(self.data, "export", {"session": "ses_small"})
                    self.assertEqual(result.returncode, 0)
                    self.assertEqual(
                        json.loads(result.stdout)["info"]["id"], "ses_small"
                    )
            finally:
                history_reader.CURRENT.reset(token)

    def test_sync_through_the_live_worker_skips_only_the_oversized_session(self):
        host, imports = {}, []

        def run(argv, **_kwargs):
            if "import" in argv:
                archived = box.read_json(Path(argv[-2]))
                imports.append(archived["info"]["id"])
                archived["info"]["location"] = {
                    "directory": str(self.path.parent / "controller")
                }
                host[archived["info"]["id"]] = archived
            elif "export" in argv:
                ident = argv[argv.index("export") + 1]
                return subprocess.CompletedProcess(argv, 0, json.dumps(host[ident]), "")
            elif "api" in argv:
                return subprocess.CompletedProcess(
                    argv, 0, '{"data": [], "cursor": {}}', ""
                )
            return subprocess.CompletedProcess(argv, 0, "", "")

        errors = io.StringIO()
        with lhs.LiveExportWorker(
            self.srv.endpoint, self.directory, local=True, version="2.5.0"
        ) as worker:
            token = box._LIVE_EXPORT_WORKER.set(worker)
            try:
                with (
                    patch.object(lhs, "action_payload_limit", return_value=4096),
                    patch.object(
                        workspace_service,
                        "live_connection",
                        return_value=self.connection,
                    ),
                    patch.object(box, "run", side_effect=run),
                    contextlib.redirect_stdout(io.StringIO()),
                    contextlib.redirect_stderr(errors),
                    self.assertRaisesRegex(box.BoxError, "size limit"),
                ):
                    box.sync_sessions(self.path, self.data)
            finally:
                box._LIVE_EXPORT_WORKER.reset(token)

        self.assertEqual(len(imports), 2)
        self.assertEqual(
            set(box.session_state(self.path)["synced"]), {"ses_small", "ses_other"}
        )
        self.assertIn("ses_big", errors.getvalue())
        self.assertNotIn("private-content", errors.getvalue())


if __name__ == "__main__":
    unittest.main()

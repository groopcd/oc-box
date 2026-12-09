"""Unit tests for LiveExportWorker, LiveBackgroundSync, and probe_activity_worker."""

import base64
import contextlib
import fcntl
import http.server
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlparse

from oc_box import (
    history_reader,
    host_archive_service,
    live_history_sync as lhs,
    oc_box as box,
    opencode_v2_io,
    workspace_control,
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


class BusyTreeTests(unittest.TestCase):
    def test_connected_component_exclusion(self):
        sessions = [
            {"id": "ses_root1"},
            {"id": "ses_child1a", "parentID": "ses_root1"},
            {"id": "ses_child1b", "parentID": "ses_root1"},
            {"id": "ses_grand1", "parentID": "ses_child1a"},
            {"id": "ses_root2"},
            {"id": "ses_child2", "parentID": "ses_root2"},
        ]
        # Job on grandchild excludes entire root1 component, leaves root2 untouched!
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
        self.assertEqual(
            busy, {"ses_root1", "ses_child1a", "ses_child1b", "ses_grand1"}
        )
        # Active root2 excludes root2 and child2!
        busy2 = lhs.busy_session_trees(
            sessions, active={"ses_root2": {"type": "running"}}, jobs=[]
        )
        self.assertEqual(busy2, {"ses_root2", "ses_child2"})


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
        self.srv.add_session("ses_idle_one", updated=100)
        self.srv.active = {"ses_other": {"type": "running"}}
        with patch.object(
            host_archive_service,
            "archive_session_direct",
            side_effect=self._fake_archive_direct,
        ):
            sync = self._make_sync(cooldown_polls=1, poll_interval=0.03)
            sync.start()
            self.assertTrue(self._wait_for(lambda: sync.metrics()["skipped_busy"] >= 2))
            self.assertEqual(len(self.direct_calls), 0)
            # Clear active -> immediately syncs!
            with self.srv.lock:
                self.srv.active = {}
            self.assertTrue(self._wait_for(lambda: sync.metrics()["synced_count"] == 1))
            metrics = sync.stop(timeout=5.0)
        self.assertTrue(metrics["clean_stop"])
        self.assertEqual(metrics["synced_count"], 1)
        self.assertGreaterEqual(metrics["skipped_busy"], 2)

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


if __name__ == "__main__":
    unittest.main()

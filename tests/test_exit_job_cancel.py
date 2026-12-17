"""Tests for capability-based exit-path background job cancellation (OpenCode 2.x)."""

import base64
import contextlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import shlex
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch
from urllib.parse import urlparse

from oc_box import oc_box as box, workspace_service as service


STOCK_OPENCODE = Path("/opt/oc-box/runtime/bin/opencode")


def _extract_worker_script(command):
    """Extract the inline python script from a validated podman exec command."""
    idx = command.index("-c")
    return command[idx + 1]


def _run_podman_worker_locally(recorded=None):
    """Return a subprocess.run replacement that executes the worker locally."""
    real_run = subprocess.run

    def fake_run(command, **kwargs):
        if recorded is not None:
            recorded.append((list(command), dict(kwargs)))
        script = _extract_worker_script(command)
        return real_run(
            [sys.executable, "-I", "-S", "-B", "-c", script],
            input=kwargs.get("input"),
            stdout=kwargs.get("stdout", subprocess.PIPE),
            stderr=kwargs.get("stderr", subprocess.DEVNULL),
            env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
            timeout=kwargs.get("timeout"),
            check=kwargs.get("check", False),
        )

    return fake_run


class _QuietThreadingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer that suppresses expected early client disconnects."""

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(
            exc, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError)
        ):
            return
        super().handle_error(request, client_address)


class _MockJobServer:
    """Configurable local 127.0.0.1 HTTP server for /api/experimental/job tests."""

    def __init__(
        self,
        *,
        password="secret-password-for-unit-test-0123456789abcdef",
        get_status=200,
        get_body=None,
        get_headers=None,
        active_status=200,
        active_body=None,
        active_headers=None,
        cancel_statuses=None,
        default_cancel_status=204,
        cancel_replies=None,
        cancel_404_bodies=None,
        interrupt_statuses=None,
        default_interrupt_status=200,
        interrupt_replies=None,
        interrupt_404_bodies=None,
        delay_get=0.0,
        delay_cancel=0.0,
        drop_before_first_post=False,
        protocol_version="HTTP/1.1",
    ):
        self.password = password
        self.expected_auth = "Basic " + base64.b64encode(
            ("opencode:" + password).encode("utf-8")
        ).decode("ascii")
        self.get_status = get_status
        self.get_body = (
            json.dumps({"data": []}).encode("utf-8") if get_body is None else get_body
        )
        self.get_headers = dict(get_headers or {})
        self.active_status = active_status
        self.active_body = (
            json.dumps({"data": {}}).encode("utf-8")
            if active_body is None
            else active_body
        )
        self.active_headers = dict(active_headers or {})
        self.cancel_statuses = dict(cancel_statuses or {})
        self.default_cancel_status = default_cancel_status
        self.cancel_replies = dict(cancel_replies or {})
        self.cancel_404_bodies = dict(cancel_404_bodies or {})
        self.interrupt_statuses = dict(interrupt_statuses or {})
        self.default_interrupt_status = default_interrupt_status
        self.interrupt_replies = dict(interrupt_replies or {})
        self.interrupt_404_bodies = dict(interrupt_404_bodies or {})
        self.delay_get = delay_get
        self.delay_cancel = delay_cancel
        self.drop_before_first_post = drop_before_first_post
        self.dropped_once = False
        self.requests = []
        self.lock = threading.Lock()

        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args):
                pass

            def _record(self, method):
                with outer.lock:
                    outer.requests.append(
                        (
                            method,
                            self.path,
                            self.headers.get("Authorization"),
                            self.headers.get("Content-Type"),
                        )
                    )

            def do_GET(self):
                self._record("GET")
                if outer.delay_get:
                    time.sleep(outer.delay_get)
                if self.headers.get("Authorization") != outer.expected_auth:
                    self.send_response(401)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if self.path == "/api/session/active":
                    body = outer.active_body
                    resp_status = outer.active_status
                    resp_headers = outer.active_headers
                else:
                    body = outer.get_body
                    resp_status = outer.get_status
                    resp_headers = outer.get_headers
                self.send_response(resp_status)
                for key, val in resp_headers.items():
                    self.send_header(key, val)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                if (
                    outer.drop_before_first_post
                    and self.path == "/api/experimental/job"
                ):
                    self.send_header("Connection", "keep-alive")
                self.end_headers()
                if body:
                    self.wfile.write(body)
                if (
                    outer.drop_before_first_post
                    and self.path == "/api/experimental/job"
                    and not outer.dropped_once
                ):
                    outer.dropped_once = True
                    self.close_connection = True

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                if length:
                    self.rfile.read(length)
                self._record("POST")
                if outer.delay_cancel:
                    time.sleep(outer.delay_cancel)
                if self.headers.get("Authorization") != outer.expected_auth:
                    self.send_response(401)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if self.path.startswith("/api/session/") and self.path.endswith(
                    "/interrupt"
                ):
                    sid = self.path[len("/api/session/") : -len("/interrupt")]
                    status = outer.interrupt_statuses.get(
                        sid, outer.default_interrupt_status
                    )
                    if status == 200:
                        reply_obj = outer.interrupt_replies.get(
                            sid, {"interrupted": True}
                        )
                        body = (
                            reply_obj
                            if isinstance(reply_obj, (bytes, bytearray))
                            else json.dumps(reply_obj).encode("utf-8")
                        )
                    elif status == 404 and sid in outer.interrupt_404_bodies:
                        raw_404 = outer.interrupt_404_bodies[sid]
                        body = (
                            raw_404
                            if isinstance(raw_404, (bytes, bytearray))
                            else json.dumps(raw_404).encode("utf-8")
                        )
                    else:
                        body = b""
                else:
                    prefix = "/api/experimental/job/"
                    suffix = "/cancel"
                    job_id = (
                        self.path[len(prefix) : -len(suffix)]
                        if self.path.startswith(prefix) and self.path.endswith(suffix)
                        else ""
                    )
                    status = outer.cancel_statuses.get(
                        job_id, outer.default_cancel_status
                    )
                    if status == 200:
                        if job_id in outer.cancel_replies:
                            reply_obj = outer.cancel_replies[job_id]
                            body = (
                                reply_obj
                                if isinstance(reply_obj, (bytes, bytearray))
                                else json.dumps(reply_obj).encode("utf-8")
                            )
                        else:
                            body = b'{"ok":true}'
                    elif status == 404 and job_id in outer.cancel_404_bodies:
                        raw_404 = outer.cancel_404_bodies[job_id]
                        body = (
                            raw_404
                            if isinstance(raw_404, (bytes, bytearray))
                            else json.dumps(raw_404).encode("utf-8")
                        )
                    else:
                        body = b""
                self.send_response(status)
                if status != 204:
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if body:
                    self.wfile.write(body)

        Handler.protocol_version = protocol_version
        self.server = _QuietThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self):
        return f"http://127.0.0.1:{self.server.server_port}"

    def connection(self):
        return {"url": self.url, "password": self.password}

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()


class ExitJobCancelWorkerTests(unittest.TestCase):
    def setUp(self):
        self.data = {
            "id": "a" * 32,
            "container": "oc-box-test-container",
            "opencode_version": "2.5.1",
            "project": "/tmp/project",
            "home": "/home/oc",
        }

    def test_cancels_running_shell_and_subagent_jobs_ignores_terminal_and_rejects_invalid_ids(
        self,
    ):
        jobs = [
            {"id": "sh_run_1", "kind": "shell", "status": "running"},
            {"id": "sub_run_2", "kind": "subagent", "status": "running"},
            {"id": "cm.run-3", "kind": "codemode", "status": "running"},
            # Duplicate running job ID should only be cancelled once.
            {"id": "sh_run_1", "kind": "shell", "status": "running"},
            # Non-running jobs must be ignored.
            {"id": "sh_done", "kind": "shell", "status": "completed"},
            {"id": "sh_can", "kind": "shell", "status": "cancelled"},
            {"id": "sh_err", "kind": "subagent", "status": "error"},
            # Invalid or injection job IDs must be rejected.
            {"id": "../escape", "kind": "shell", "status": "running"},
            {"id": "..", "kind": "shell", "status": "running"},
            {"id": ".", "kind": "shell", "status": "running"},
            {"id": "a/b", "kind": "shell", "status": "running"},
            {"id": "id?force=1", "kind": "shell", "status": "running"},
            {"id": "id#frag", "kind": "shell", "status": "running"},
            {"id": "id\r\nX-Inject: 1", "kind": "shell", "status": "running"},
            {"id": "", "kind": "shell", "status": "running"},
            {"id": "x" * 129, "kind": "shell", "status": "running"},
            {"id": 123, "kind": "shell", "status": "running"},
            # Running jobs without kind or with custom kind must still be cancelled
            # across all OpenCode 2.x versions (only status == "running" and id matter).
            {"id": "no_kind_4", "status": "running"},
            {"id": "custom_kind_5", "kind": "mcp:tool/v2", "status": "running"},
            # Non-dict item must be skipped safely.
            "not-a-job-dict",
            None,
        ]
        recorded = []
        with _MockJobServer(
            get_body=json.dumps({"data": jobs}).encode("utf-8"),
            cancel_statuses={
                "sh_run_1": 204,
                "sub_run_2": 200,
                "cm.run-3": 204,
                "no_kind_4": 204,
                "custom_kind_5": 200,
            },
        ) as srv:
            conn = srv.connection()
            with patch.object(
                service.subprocess,
                "run",
                side_effect=_run_podman_worker_locally(recorded),
            ):
                cancelled = service.cancel_background_jobs_on_exit(
                    box, self.data, conn, timeout=5.0
                )

            self.assertEqual(cancelled, 5)
            self.assertEqual(len(recorded), 1)
            argv, kwargs = recorded[0]
            # Password must NEVER appear in subprocess argv or env (stdin only).
            self.assertNotIn(conn["password"], " ".join(argv))
            self.assertNotIn(conn["password"], repr(kwargs.get("env", {})))
            self.assertNotIn("OPENCODE_PASSWORD", kwargs.get("env", {}))
            stdin_payload = json.loads(kwargs["input"].decode("utf-8"))
            self.assertEqual(stdin_payload["password"], conn["password"])
            self.assertEqual(stdin_payload["url"], conn["url"])

            post_paths = [path for method, path, *_ in srv.requests if method == "POST"]
            self.assertEqual(
                post_paths,
                [
                    "/api/experimental/job/sh_run_1/cancel",
                    "/api/experimental/job/sub_run_2/cancel",
                    "/api/experimental/job/cm.run-3/cancel",
                    "/api/experimental/job/no_kind_4/cancel",
                    "/api/experimental/job/custom_kind_5/cancel",
                ],
            )
            for _method, _path, auth, content_type in srv.requests:
                self.assertEqual(auth, srv.expected_auth)
                self.assertEqual(content_type, "application/json")

    def test_caps_cancelled_jobs_at_128(self):
        jobs = [
            {"id": f"sh_job_{i:03d}", "kind": "shell", "status": "running"}
            for i in range(140)
        ]
        with _MockJobServer(
            get_body=json.dumps({"data": jobs}).encode("utf-8"),
            default_cancel_status=204,
        ) as srv:
            with patch.object(
                service.subprocess, "run", side_effect=_run_podman_worker_locally()
            ):
                cancelled = service.cancel_background_jobs_on_exit(
                    box, self.data, srv.connection(), timeout=8.0
                )
            self.assertEqual(cancelled, 128)
            posts = [r for r in srv.requests if r[0] == "POST"]
            self.assertEqual(len(posts), 128)

    def test_gracefully_noops_on_unsupported_get_status_redirects_and_schema_errors(
        self,
    ):
        cases = [
            ("404", 404, b'{"error":"not found"}', {}),
            ("405", 405, b"", {}),
            ("501", 501, b"", {}),
            ("500", 500, b"boom", {}),
            ("302-redirect", 302, b"", {"Location": "/api/experimental/other"}),
            ("invalid-json", 200, b"{not json", {}),
            ("non-dict-json", 200, b"[]", {}),
            ("bad-data-type", 200, b'{"data":{}}', {}),
            ("missing-data", 200, b'{"items":[]}', {}),
        ]
        for label, status, body, headers in cases:
            with self.subTest(case=label):
                with _MockJobServer(
                    get_status=status, get_body=body, get_headers=headers
                ) as srv:
                    with patch.object(
                        service.subprocess,
                        "run",
                        side_effect=_run_podman_worker_locally(),
                    ):
                        cancelled = service.cancel_background_jobs_on_exit(
                            box, self.data, srv.connection(), timeout=5.0
                        )
                    self.assertEqual(cancelled, 0)
                    # Only the two GETs should have been made (never follow redirects or POST).
                    self.assertEqual(
                        [(m, p) for m, p, *_ in srv.requests],
                        [
                            ("GET", "/api/session/active"),
                            ("GET", "/api/experimental/job"),
                        ],
                    )

    def test_stops_immediately_when_cancel_endpoint_returns_404_405_or_501(self):
        jobs = [
            {"id": "sh_1", "kind": "shell", "status": "running"},
            {"id": "sh_2", "kind": "shell", "status": "running"},
            {"id": "sh_3", "kind": "shell", "status": "running"},
        ]
        for status in (404, 405, 501):
            with self.subTest(cancel_status=status):
                with _MockJobServer(
                    get_body=json.dumps({"data": jobs}).encode("utf-8"),
                    default_cancel_status=status,
                ) as srv:
                    with patch.object(
                        service.subprocess,
                        "run",
                        side_effect=_run_podman_worker_locally(),
                    ):
                        cancelled = service.cancel_background_jobs_on_exit(
                            box, self.data, srv.connection(), timeout=5.0
                        )
                    self.assertEqual(cancelled, 0)
                    posts = [p for m, p, *_ in srv.requests if m == "POST"]
                    self.assertEqual(posts, ["/api/experimental/job/sh_1/cancel"])

        # A 404 after a prior cancel means that single job already disappeared —
        # continue cancelling remaining running jobs instead of aborting early.
        with _MockJobServer(
            get_body=json.dumps({"data": jobs}).encode("utf-8"),
            cancel_statuses={"sh_1": 204, "sh_2": 404, "sh_3": 204},
        ) as srv:
            with patch.object(
                service.subprocess,
                "run",
                side_effect=_run_podman_worker_locally(),
            ):
                cancelled = service.cancel_background_jobs_on_exit(
                    box, self.data, srv.connection(), timeout=5.0
                )
            self.assertEqual(cancelled, 2)
            posts = [p for m, p, *_ in srv.requests if m == "POST"]
            self.assertEqual(
                posts,
                [
                    "/api/experimental/job/sh_1/cancel",
                    "/api/experimental/job/sh_2/cancel",
                    "/api/experimental/job/sh_3/cancel",
                ],
            )

        # 405/501 after a prior cancel still stops immediately.
        with _MockJobServer(
            get_body=json.dumps({"data": jobs}).encode("utf-8"),
            cancel_statuses={"sh_1": 204, "sh_2": 405, "sh_3": 204},
        ) as srv:
            with patch.object(
                service.subprocess,
                "run",
                side_effect=_run_podman_worker_locally(),
            ):
                cancelled = service.cancel_background_jobs_on_exit(
                    box, self.data, srv.connection(), timeout=5.0
                )
            self.assertEqual(cancelled, 1)
            posts = [p for m, p, *_ in srv.requests if m == "POST"]
            self.assertEqual(
                posts,
                [
                    "/api/experimental/job/sh_1/cancel",
                    "/api/experimental/job/sh_2/cancel",
                ],
            )

        # Transient non-404/405/501 status (e.g. 409/500) continues cancelling later jobs.
        with _MockJobServer(
            get_body=json.dumps({"data": jobs}).encode("utf-8"),
            cancel_statuses={"sh_1": 409, "sh_2": 500, "sh_3": 204},
        ) as srv:
            with patch.object(
                service.subprocess,
                "run",
                side_effect=_run_podman_worker_locally(),
            ):
                cancelled = service.cancel_background_jobs_on_exit(
                    box, self.data, srv.connection(), timeout=5.0
                )
            self.assertEqual(cancelled, 1)
            posts = [p for m, p, *_ in srv.requests if m == "POST"]
            self.assertEqual(
                posts,
                [
                    "/api/experimental/job/sh_1/cancel",
                    "/api/experimental/job/sh_2/cancel",
                    "/api/experimental/job/sh_3/cancel",
                ],
            )

    def test_cancel_200_negative_replies_do_not_increment_or_trigger_second_pass_and_preserve_support(
        self,
    ):
        jobs = [
            {"id": "sh_1", "kind": "shell", "status": "running"},
            {"id": "sh_2", "kind": "shell", "status": "running"},
            {"id": "sh_3", "kind": "shell", "status": "running"},
        ]
        negative_replies = [
            ("cancelled-false", {"cancelled": False}),
            ("ok-false", {"ok": False}),
            ("error-string", {"error": "already finished"}),
            ("error-true", {"error": True}),
        ]
        for label, reply in negative_replies:
            with self.subTest(case=label):
                # 1. Does NOT increment cancelled and does NOT trigger Step 3's
                #    150ms sleep / second GET /api/session/active pass.
                status_out = {}
                with _MockJobServer(
                    active_status=200,
                    active_body=json.dumps({"data": {}}).encode("utf-8"),
                    get_body=json.dumps({"data": [jobs[0]]}).encode("utf-8"),
                    cancel_statuses={"sh_1": 200},
                    cancel_replies={"sh_1": reply},
                ) as srv:
                    with patch.object(
                        service.subprocess,
                        "run",
                        side_effect=_run_podman_worker_locally(),
                    ):
                        cancelled = service.cancel_background_jobs_on_exit(
                            box,
                            self.data,
                            srv.connection(),
                            timeout=5.0,
                            status_out=status_out,
                        )
                    self.assertEqual(cancelled, 0)
                    self.assertEqual(
                        status_out,
                        {"supported": True, "cancelled": 0, "interrupted": 0},
                    )
                    active_gets = [
                        p
                        for m, p, *_ in srv.requests
                        if m == "GET" and p == "/api/session/active"
                    ]
                    self.assertEqual(len(active_gets), 1)

                # 2. DOES set seen_any_cancel so a subsequent empty 404 neither
                #    marks jobs_supported=False nor aborts remaining jobs.
                #    active_status=404 forces status_out["supported"] == jobs_supported.
                status_out = {}
                with _MockJobServer(
                    active_status=404,
                    get_body=json.dumps({"data": jobs}).encode("utf-8"),
                    cancel_statuses={"sh_1": 200, "sh_2": 404, "sh_3": 204},
                    cancel_replies={"sh_1": reply},
                ) as srv:
                    with patch.object(
                        service.subprocess,
                        "run",
                        side_effect=_run_podman_worker_locally(),
                    ):
                        cancelled = service.cancel_background_jobs_on_exit(
                            box,
                            self.data,
                            srv.connection(),
                            timeout=5.0,
                            status_out=status_out,
                        )
                    self.assertEqual(cancelled, 1)
                    self.assertEqual(
                        status_out,
                        {"supported": True, "cancelled": 1, "interrupted": 0},
                    )
                    posts = [p for m, p, *_ in srv.requests if m == "POST"]
                    self.assertEqual(
                        posts,
                        [
                            "/api/experimental/job/sh_1/cancel",
                            "/api/experimental/job/sh_2/cancel",
                            "/api/experimental/job/sh_3/cancel",
                        ],
                    )

                # 3. Even when no later job succeeds (cancelled remains 0),
                #    a subsequent empty 404 or 405 keeps jobs_supported=True.
                for tail_status in (404, 405):
                    status_out = {}
                    with _MockJobServer(
                        active_status=404,
                        get_body=json.dumps({"data": jobs[:2]}).encode("utf-8"),
                        cancel_statuses={"sh_1": 200, "sh_2": tail_status},
                        cancel_replies={"sh_1": reply},
                    ) as srv:
                        with patch.object(
                            service.subprocess,
                            "run",
                            side_effect=_run_podman_worker_locally(),
                        ):
                            cancelled = service.cancel_background_jobs_on_exit(
                                box,
                                self.data,
                                srv.connection(),
                                timeout=5.0,
                                status_out=status_out,
                            )
                        self.assertEqual(cancelled, 0)
                        self.assertEqual(
                            status_out,
                            {"supported": True, "cancelled": 0, "interrupted": 0},
                        )

    def test_resource_json_404_on_first_job_continues_cancelling_remaining_jobs(self):
        jobs = [
            {"id": "sh_1", "kind": "shell", "status": "running"},
            {"id": "sh_2", "kind": "shell", "status": "running"},
            {"id": "sh_3", "kind": "shell", "status": "running"},
        ]
        # active_status=404 ensures status_out["supported"] strictly reflects jobs_supported.
        status_out = {}
        with _MockJobServer(
            active_status=404,
            get_body=json.dumps({"data": jobs}).encode("utf-8"),
            cancel_statuses={"sh_1": 404, "sh_2": 204, "sh_3": 200},
            cancel_404_bodies={"sh_1": {"error": "Job not found"}},
        ) as srv:
            with patch.object(
                service.subprocess,
                "run",
                side_effect=_run_podman_worker_locally(),
            ):
                cancelled = service.cancel_background_jobs_on_exit(
                    box,
                    self.data,
                    srv.connection(),
                    timeout=5.0,
                    status_out=status_out,
                )
            self.assertEqual(cancelled, 2)
            self.assertEqual(
                status_out,
                {"supported": True, "cancelled": 2, "interrupted": 0},
            )
            posts = [p for m, p, *_ in srv.requests if m == "POST"]
            self.assertEqual(
                posts,
                [
                    "/api/experimental/job/sh_1/cancel",
                    "/api/experimental/job/sh_2/cancel",
                    "/api/experimental/job/sh_3/cancel",
                ],
            )

        # Plain-text or empty-dict 404 on first job is still treated as missing route.
        for label, bad_body in (
            ("plain-text", b"Not Found"),
            ("empty-dict", {}),
            ("empty-bytes", b""),
        ):
            with self.subTest(body=label):
                status_out = {}
                with _MockJobServer(
                    active_status=404,
                    get_body=json.dumps({"data": jobs}).encode("utf-8"),
                    cancel_statuses={"sh_1": 404, "sh_2": 204, "sh_3": 204},
                    cancel_404_bodies={"sh_1": bad_body},
                ) as srv:
                    with patch.object(
                        service.subprocess,
                        "run",
                        side_effect=_run_podman_worker_locally(),
                    ):
                        cancelled = service.cancel_background_jobs_on_exit(
                            box,
                            self.data,
                            srv.connection(),
                            timeout=5.0,
                            status_out=status_out,
                        )
                    self.assertEqual(cancelled, 0)
                    self.assertEqual(
                        status_out,
                        {"supported": False, "cancelled": 0, "interrupted": 0},
                    )
                    posts = [p for m, p, *_ in srv.requests if m == "POST"]
                    self.assertEqual(posts, ["/api/experimental/job/sh_1/cancel"])

    def test_resource_json_404_on_first_active_session_continues_interrupting_remaining_sessions(
        self,
    ):
        active_data = {
            "ses_fg_1": {"type": "running"},
            "ses_fg_2": {"type": "running"},
            "ses_fg_3": {"type": "running"},
        }
        # get_status=404 ensures status_out["supported"] strictly reflects active_supported.
        status_out = {}
        with _MockJobServer(
            active_body=json.dumps({"data": active_data}).encode("utf-8"),
            get_status=404,
            interrupt_statuses={"ses_fg_1": 404, "ses_fg_2": 200, "ses_fg_3": 204},
            interrupt_404_bodies={"ses_fg_1": {"error": "Session not found"}},
        ) as srv:
            with patch.object(
                service.subprocess,
                "run",
                side_effect=_run_podman_worker_locally(),
            ):
                stopped = service.cancel_background_jobs_on_exit(
                    box,
                    self.data,
                    srv.connection(),
                    timeout=5.0,
                    status_out=status_out,
                )
            self.assertEqual(stopped, 2)
            self.assertEqual(
                status_out,
                {"supported": True, "cancelled": 0, "interrupted": 2},
            )
            posts = [p for m, p, *_ in srv.requests if m == "POST"]
            self.assertEqual(
                posts,
                [
                    "/api/session/ses_fg_1/interrupt",
                    "/api/session/ses_fg_2/interrupt",
                    "/api/session/ses_fg_3/interrupt",
                ],
            )

        # Plain-text or empty 404 on first session is still treated as missing route.
        for label, bad_body in (("plain-text", b"Not Found"), ("empty-bytes", b"")):
            with self.subTest(body=label):
                status_out = {}
                with _MockJobServer(
                    active_body=json.dumps({"data": active_data}).encode("utf-8"),
                    get_status=404,
                    interrupt_statuses={
                        "ses_fg_1": 404,
                        "ses_fg_2": 200,
                        "ses_fg_3": 204,
                    },
                    interrupt_404_bodies={"ses_fg_1": bad_body},
                ) as srv:
                    with patch.object(
                        service.subprocess,
                        "run",
                        side_effect=_run_podman_worker_locally(),
                    ):
                        stopped = service.cancel_background_jobs_on_exit(
                            box,
                            self.data,
                            srv.connection(),
                            timeout=5.0,
                            status_out=status_out,
                        )
                    self.assertEqual(stopped, 0)
                    self.assertEqual(
                        status_out,
                        {"supported": False, "cancelled": 0, "interrupted": 0},
                    )
                    posts = [p for m, p, *_ in srv.requests if m == "POST"]
                    self.assertEqual(posts, ["/api/session/ses_fg_1/interrupt"])

    def test_handles_connection_errors_timeouts_oversized_body_and_keepalive_drop(self):
        # 1. Connection refused on an unused ephemeral port.
        with _MockJobServer() as closed_srv:
            unused_conn = closed_srv.connection()
        with patch.object(
            service.subprocess, "run", side_effect=_run_podman_worker_locally()
        ):
            self.assertEqual(
                service.cancel_background_jobs_on_exit(
                    box, self.data, unused_conn, timeout=2.0
                ),
                0,
            )

        # 2. Server hanging past strict timeout.
        with _MockJobServer(delay_get=2.0) as slow_srv:
            started = time.monotonic()
            with patch.object(
                service.subprocess, "run", side_effect=_run_podman_worker_locally()
            ):
                result = service.cancel_background_jobs_on_exit(
                    box, self.data, slow_srv.connection(), timeout=0.4
                )
            elapsed = time.monotonic() - started
            self.assertEqual(result, 0)
            self.assertLess(elapsed, 1.5)

        # 3. Oversized GET body (> 4 MiB) is rejected cleanly.
        huge = b'{"data":["' + (b"a" * (4 * 1024 * 1024 + 1024)) + b'"]}'
        with _MockJobServer(get_body=huge) as huge_srv:
            with patch.object(
                service.subprocess, "run", side_effect=_run_podman_worker_locally()
            ):
                self.assertEqual(
                    service.cancel_background_jobs_on_exit(
                        box, self.data, huge_srv.connection(), timeout=5.0
                    ),
                    0,
                )

        # 4. Keep-alive socket dropped between GET and POST reconnects cleanly.
        jobs = [{"id": "sh_reconnect", "kind": "shell", "status": "running"}]
        with _MockJobServer(
            get_body=json.dumps({"data": jobs}).encode("utf-8"),
            drop_before_first_post=True,
        ) as drop_srv:
            with patch.object(
                service.subprocess, "run", side_effect=_run_podman_worker_locally()
            ):
                self.assertEqual(
                    service.cancel_background_jobs_on_exit(
                        box, self.data, drop_srv.connection(), timeout=5.0
                    ),
                    1,
                )

    def test_worker_script_rejects_non_loopback_and_malformed_inputs(self):
        bad_payloads = [
            b"not-json",
            b"[]",
            json.dumps({"url": "http://localhost:1234", "password": "pw"}).encode(),
            json.dumps({"url": "https://127.0.0.1:1234", "password": "pw"}).encode(),
            json.dumps({"url": "http://127.0.0.1:1234/api", "password": "pw"}).encode(),
            json.dumps({"url": "http://u:p@127.0.0.1:1234", "password": "pw"}).encode(),
            json.dumps({"url": "http://@127.0.0.1:1234", "password": "pw"}).encode(),
            json.dumps(
                {"url": "http://127.0.0.1:1234/;p=1", "password": "pw"}
            ).encode(),
            json.dumps({"url": "http://127.0.0.1:0", "password": "pw"}).encode(),
            json.dumps({"url": "http://127.0.0.1:1234?a=1", "password": "pw"}).encode(),
            json.dumps({"url": "http://127.0.0.1:1234#f", "password": "pw"}).encode(),
            json.dumps({"url": "http://127.0.0.1:1234", "password": ""}).encode(),
            json.dumps(
                {"url": "http://127.0.0.1:1234", "password": "pw", "timeout": True}
            ).encode(),
        ]
        for payload in bad_payloads:
            with self.subTest(payload=payload[:60]):
                proc = subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        "-S",
                        "-B",
                        "-c",
                        service._EXIT_JOB_CANCEL_WORKER,
                    ],
                    input=payload,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
                    timeout=5.0,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0)
                self.assertEqual(
                    json.loads(proc.stdout.decode("utf-8")),
                    {"supported": False, "cancelled": 0, "interrupted": 0},
                )

    def test_interrupts_active_foreground_sessions_before_cancelling_jobs_with_validation_and_caps(
        self,
    ):
        active_data = {
            "ses_fg_1": {"type": "running"},
            "ses_fg_already_idle": {"type": "running"},
            "../escape": {"type": "running"},
            "not_a_session": {"type": "running"},
            "ses_fg_2": {"type": "running"},
        }
        jobs = [
            {"id": "sh_run_1", "kind": "shell", "status": "running"},
            {"id": "sh_done_2", "kind": "shell", "status": "completed"},
        ]
        with _MockJobServer(
            active_body=json.dumps({"data": active_data}).encode("utf-8"),
            get_body=json.dumps({"data": jobs}).encode("utf-8"),
            interrupt_replies={
                "ses_fg_1": {"interrupted": True},
                "ses_fg_already_idle": {"interrupted": False},
                "ses_fg_2": {"interrupted": True},
            },
        ) as srv:
            with patch.object(
                service.subprocess, "run", side_effect=_run_podman_worker_locally()
            ):
                stopped = service.cancel_background_jobs_on_exit(
                    box, self.data, srv.connection(), timeout=5.0
                )
            # 2 actually interrupted foreground sessions + 1 cancelled running job = 3.
            self.assertEqual(stopped, 3)
            # Interrupts MUST precede job cancellations; invalid session IDs skipped!
            posts = [p for m, p, *_ in srv.requests if m == "POST"]
            self.assertEqual(
                posts,
                [
                    "/api/session/ses_fg_1/interrupt",
                    "/api/session/ses_fg_already_idle/interrupt",
                    "/api/session/ses_fg_2/interrupt",
                    "/api/experimental/job/sh_run_1/cancel",
                ],
            )

        # Unsupported /api/session/active or /interrupt MUST still cancel background jobs!
        for act_status, int_status in ((404, 200), (500, 200), (200, 405), (200, 404)):
            with self.subTest(act_status=act_status, int_status=int_status):
                with _MockJobServer(
                    active_status=act_status,
                    active_body=json.dumps(
                        {"data": {"ses_fg_x": {"type": "running"}}}
                    ).encode("utf-8"),
                    default_interrupt_status=int_status,
                    get_body=json.dumps({"data": jobs}).encode("utf-8"),
                ) as srv:
                    with patch.object(
                        service.subprocess,
                        "run",
                        side_effect=_run_podman_worker_locally(),
                    ):
                        stopped = service.cancel_background_jobs_on_exit(
                            box, self.data, srv.connection(), timeout=5.0
                        )
                    self.assertEqual(stopped, 1)

        # Caps interrupted foreground sessions at 128.
        many = {f"ses_cap_{i:04d}": {"type": "running"} for i in range(140)}
        with _MockJobServer(
            active_body=json.dumps({"data": many}).encode("utf-8"),
            get_body=json.dumps({"data": []}).encode("utf-8"),
        ) as srv:
            with patch.object(
                service.subprocess, "run", side_effect=_run_podman_worker_locally()
            ):
                stopped = service.cancel_background_jobs_on_exit(
                    box, self.data, srv.connection(), timeout=8.0
                )
            self.assertEqual(stopped, 128)
            posts = [p for m, p, *_ in srv.requests if m == "POST"]
            self.assertEqual(len(posts), 128)

        # Keep-alive drop right after GET /api/session/active MUST still reconnect and cancel jobs!
        with _MockJobServer(
            active_body=json.dumps({"data": {}}).encode("utf-8"),
            get_body=json.dumps({"data": jobs}).encode("utf-8"),
        ) as srv:
            # Close the persistent socket immediately after /api/session/active
            orig_do_get = srv.server.RequestHandlerClass.do_GET

            def _drop_after_active(handler_self):
                orig_do_get(handler_self)
                if handler_self.path == "/api/session/active":
                    handler_self.close_connection = True

            with (
                patch.object(
                    srv.server.RequestHandlerClass, "do_GET", _drop_after_active
                ),
                patch.object(
                    service.subprocess, "run", side_effect=_run_podman_worker_locally()
                ),
            ):
                stopped = service.cancel_background_jobs_on_exit(
                    box, self.data, srv.connection(), timeout=5.0
                )
            self.assertEqual(stopped, 1)

    def test_bounded_passes_interrupt_ancestors_woken_by_job_cancel_and_record_journal(
        self,
    ):
        from oc_box import activity_log, lifecycle_output

        jobs = [
            {
                "id": "job_sub_wake_1",
                "sessionID": "ses_parent_wake_1",
                "kind": "subagent",
                "status": "running",
            }
        ]
        # Cancelling the child's job wakes its parent. Interrupting the parent
        # wakes the root on the next activity read.
        woken = set()
        with _MockJobServer(
            active_body=json.dumps(
                {"data": {"ses_child_1": {"type": "running"}}}
            ).encode("utf-8"),
            get_body=json.dumps({"data": jobs}).encode("utf-8"),
        ) as srv:
            orig_do_get = srv.server.RequestHandlerClass.do_GET
            orig_do_post = srv.server.RequestHandlerClass.do_POST

            def _dynamic_get(handler_self):
                if handler_self.path == "/api/session/active" and woken:
                    body = json.dumps(
                        {
                            "data": {
                                "ses_child_1": {"type": "running"},
                                **{sid: {"type": "running"} for sid in sorted(woken)},
                            }
                        }
                    ).encode("utf-8")
                    srv.requests.append(("GET", handler_self.path, None))
                    handler_self.send_response(200)
                    handler_self.send_header("Content-Type", "application/json")
                    handler_self.send_header("Content-Length", str(len(body)))
                    handler_self.end_headers()
                    handler_self.wfile.write(body)
                    return
                orig_do_get(handler_self)

            def _track_cancel(handler_self):
                if handler_self.path.endswith("/cancel"):
                    woken.add("ses_parent_wake_1")
                if handler_self.path == "/api/session/ses_parent_wake_1/interrupt":
                    woken.add("ses_root_wake_1")
                orig_do_post(handler_self)

            with tempfile.TemporaryDirectory() as tmp_root:
                root = Path(tmp_root)
                with (
                    patch.object(
                        srv.server.RequestHandlerClass, "do_GET", _dynamic_get
                    ),
                    patch.object(
                        srv.server.RequestHandlerClass, "do_POST", _track_cancel
                    ),
                    patch.object(
                        service.subprocess,
                        "run",
                        side_effect=_run_podman_worker_locally(),
                    ),
                    lifecycle_output.invocation("start", root, verbose=False),
                ):
                    lifecycle_output.bind_workspace(self.data["id"])
                    stopped = service.cancel_background_jobs_on_exit(
                        box, self.data, srv.connection(), timeout=6.0
                    )
                self.assertEqual(stopped, 4)
                int_posts = [
                    p
                    for m, p, *_ in srv.requests
                    if m == "POST" and p.endswith("/interrupt")
                ]
                self.assertEqual(
                    int_posts,
                    [
                        "/api/session/ses_child_1/interrupt",
                        "/api/session/ses_parent_wake_1/interrupt",
                        "/api/session/ses_root_wake_1/interrupt",
                    ],
                )
                events = [
                    ev
                    for ev in activity_log.read_events(root)
                    if ev.get("event") == "history.cancel"
                ]
                self.assertEqual(len(events), 1)
                self.assertEqual(events[0]["stage"], "history-cancel")
                self.assertEqual(events[0]["outcome"], "success")
                self.assertEqual(
                    events[0]["metrics"], {"jobs_cancelled": 1, "interrupted": 3}
                )

    def test_wait_history_after_exit_cancel_fast_fails_on_static_retained_jobs_and_foreground(
        self,
    ):
        from oc_box import live_history_sync

        retained_jobs = [
            {
                "id": "job_retained_1",
                "sessionID": "ses_retained_1",
                "kind": "subagent",
                "status": "running",
            }
        ]

        class _StaticWorker:
            def __init__(self, active_data, jobs_data):
                self._active = active_data
                self._jobs = jobs_data
                self.calls = 0

            def start(self):
                pass

            def activity(self, *, timeout=60.0):
                self.calls += 1
                return {
                    "active": {"data": self._active},
                    "jobs": {"data": self._jobs},
                    "foreground_s": 0.001,
                    "background_s": 0.001,
                }

            def close(self):
                pass

        # 1. Retained subagent jobs with foreground=0 and after_exit_cancel=True
        #    MUST fail fast in ~2s instead of waiting 30s, keeping recovery_eligible=True!
        w_jobs = _StaticWorker({}, retained_jobs)
        t0 = time.monotonic()
        with self.assertRaises(box.HistoryWaitTimeout) as exc_jobs:
            live_history_sync.probe_activity_worker(
                box,
                self.data,
                {"url": "http://127.0.0.1:42424", "password": "p" * 32},
                timeout=30.0,
                interval=0.2,
                worker_factory=lambda: w_jobs,
                after_exit_cancel=True,
            )
        elapsed_jobs = time.monotonic() - t0
        self.assertGreaterEqual(w_jobs.calls, 10)
        self.assertLess(elapsed_jobs, 5.0)
        self.assertTrue(exc_jobs.exception.recovery_eligible)
        self.assertFalse(exc_jobs.exception.interrupted_foreground)

        # 2. Stubborn active foreground + retained jobs with after_exit_cancel=True
        #    MUST fail fast in ~3s with recovery_eligible=True and interrupted_foreground=True!
        w_fg = _StaticWorker({"ses_stuck_1": {"type": "running"}}, retained_jobs)
        t1 = time.monotonic()
        with self.assertRaises(box.HistoryWaitTimeout) as exc_fg:
            live_history_sync.probe_activity_worker(
                box,
                self.data,
                {"url": "http://127.0.0.1:42424", "password": "p" * 32},
                timeout=30.0,
                interval=0.2,
                worker_factory=lambda: w_fg,
                after_exit_cancel=True,
            )
        elapsed_fg = time.monotonic() - t1
        self.assertGreaterEqual(w_fg.calls, 15)
        self.assertLess(elapsed_fg, 6.0)
        self.assertTrue(exc_fg.exception.recovery_eligible)
        self.assertTrue(exc_fg.exception.interrupted_foreground)

        # 3. Default after_exit_cancel=False MUST NOT fast-fail early!
        w_default = _StaticWorker({}, retained_jobs)
        t2 = time.monotonic()
        with self.assertRaises(box.HistoryWaitTimeout):
            live_history_sync.probe_activity_worker(
                box,
                self.data,
                {"url": "http://127.0.0.1:42424", "password": "p" * 32},
                timeout=2.6,
                interval=0.2,
                worker_factory=lambda: w_default,
                after_exit_cancel=False,
            )
        self.assertGreaterEqual(time.monotonic() - t2, 2.5)

        # 4. Bug 4 regression: a quiet pair resets static_since/static_pairs so
        #    a reappearing job does NOT immediately trigger fast-fail!
        class _QuietResetWorker:
            def __init__(self):
                self.calls = 0

            def start(self):
                pass

            def activity(self, *, timeout=60.0):
                self.calls += 1
                if self.calls == 9:
                    # Single quiet pair right before 10th poll -> MUST reset static clock!
                    return {
                        "active": {"data": {}},
                        "jobs": {"data": []},
                        "foreground_s": 0.001,
                        "background_s": 0.001,
                    }
                return {
                    "active": {"data": {}},
                    "jobs": {"data": retained_jobs},
                    "foreground_s": 0.001,
                    "background_s": 0.001,
                }

            def close(self):
                pass

        w_reset = _QuietResetWorker()
        t3 = time.monotonic()
        with self.assertRaises(box.HistoryWaitTimeout):
            live_history_sync.probe_activity_worker(
                box,
                self.data,
                {"url": "http://127.0.0.1:42424", "password": "p" * 32},
                timeout=30.0,
                interval=0.2,
                worker_factory=lambda: w_reset,
                after_exit_cancel=True,
            )
        # Must run >= 9 (pre-quiet) + 10 (post-quiet) = 19 polls and >= 3.4s!
        self.assertGreaterEqual(w_reset.calls, 19)
        self.assertGreaterEqual(time.monotonic() - t3, 3.3)


class ExitJobCancelGuardAndWiringTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="oc-box-exit-cancel-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.project = self.root / "project"
        self.project.mkdir()
        self.path = self.root / "workspace.json"
        self.data = {
            "id": "b" * 32,
            "distro": "opensuse",
            "project": str(self.project),
            "home": "/home/oc",
            "container": "oc-box-test-container",
            "opencode_version": "2.5.1",
        }
        self.connection = {
            "url": "http://127.0.0.1:42424",
            "password": "p" * 48,
            "workspace": self.data["id"],
        }

    def test_guards_return_zero_with_zero_subprocess_calls(self):
        bad_cases = [
            ({**self.data, "opencode_version": "1.19.5"}, self.connection, 8.0),
            ({**self.data, "opencode_version": None}, self.connection, 8.0),
            ({**self.data, "opencode_version": "not-a-version"}, self.connection, 8.0),
            ({**self.data, "container": ""}, self.connection, 8.0),
            ({**self.data, "container": None}, self.connection, 8.0),
            ({**self.data, "container": "--flag-inject"}, self.connection, 8.0),
            ("not-a-dict", self.connection, 8.0),
            (self.data, None, 8.0),
            (self.data, {}, 8.0),
            (self.data, {"url": "http://127.0.0.1:42424"}, 8.0),
            (self.data, {"password": "p" * 48}, 8.0),
            (self.data, {"url": "http://localhost:42424", "password": "p" * 48}, 8.0),
            (self.data, {"url": "http://127.0.0.1:0", "password": "p" * 48}, 8.0),
            (self.data, {"url": "http://127.0.0.1:99999", "password": "p" * 48}, 8.0),
            (self.data, {"url": "http://@127.0.0.1:42424", "password": "p" * 48}, 8.0),
            (
                self.data,
                {"url": "http://127.0.0.1:42424/;param", "password": "p" * 48},
                8.0,
            ),
            (
                self.data,
                {"url": "http://127.0.0.1:42424/extra", "password": "p" * 48},
                8.0,
            ),
            (
                self.data,
                {"url": "http://127.0.0.1:42424", "password": "\u2603" * 4000},
                8.0,
            ),
            (
                {**self.data, "devices": ["/dev/kvm"]},
                {**self.connection, "_runtime_container": "d" * 64},
                8.0,
            ),
            (self.data, self.connection, 0.0),
            (self.data, self.connection, -1.0),
            (self.data, self.connection, float("nan")),
            (self.data, self.connection, True),
        ]
        for data, conn, timeout in bad_cases:
            with (
                self.subTest(data=data, conn=conn, timeout=timeout),
                patch.object(service.subprocess, "run") as sub_run,
            ):
                self.assertEqual(
                    service.cancel_background_jobs_on_exit(
                        box, data, conn, timeout=timeout
                    ),
                    0,
                )
                sub_run.assert_not_called()

    def test_uses_pinned_safeguard_engine_env_or_maintenance_host_env(self):
        fake_reply = subprocess.CompletedProcess(
            [], 0, b'{"supported":true,"cancelled":2,"interrupted":0}\n', b""
        )
        # Ordinary unguarded launch: uses box.maintenance_host_env(), no --remote=false.
        maint = {"PATH": "/usr/bin", "HOME": "/home/host"}
        with (
            patch.object(box, "maintenance_host_env", return_value=maint),
            patch.object(box.runtime_safeguard, "current", return_value=None),
            patch.object(service.subprocess, "run", return_value=fake_reply) as sub_run,
        ):
            self.assertEqual(
                service.cancel_background_jobs_on_exit(box, self.data, self.connection),
                2,
            )
        argv = sub_run.call_args.args[0]
        self.assertEqual(
            argv[:14],
            [
                "podman",
                "exec",
                "-i",
                "--workdir",
                "/",
                self.data["container"],
                "/usr/bin/env",
                "-i",
                "PATH=/usr/bin:/bin",
                "LANG=C.UTF-8",
                "/usr/bin/python3",
                "-I",
                "-S",
                "-B",
            ],
        )
        self.assertEqual(argv[14], "-c")
        self.assertEqual(sub_run.call_args.kwargs["env"], maint)
        self.assertNotIn(self.connection["password"], " ".join(argv))
        self.assertNotIn(
            self.connection["password"], repr(sub_run.call_args.kwargs["env"])
        )

        # Guarded launch: uses guarded.engine_env, --remote=false, and guarded container ID.
        pinned = {"PATH": "/usr/bin", "CONTAINERS_CONF": "/tmp/pinned.conf"}
        guarded = SimpleNamespace(
            record=SimpleNamespace(container="c" * 64),
            engine_env=pinned,
        )
        with (
            patch.object(box.runtime_safeguard, "current", return_value=guarded),
            patch.object(service.subprocess, "run", return_value=fake_reply) as sub_run,
        ):
            self.assertEqual(
                service.cancel_background_jobs_on_exit(box, self.data, self.connection),
                2,
            )
        argv = sub_run.call_args.args[0]
        self.assertEqual(
            argv[:7],
            ["podman", "--remote=false", "exec", "-i", "--workdir", "/", "c" * 64],
        )
        self.assertEqual(sub_run.call_args.kwargs["env"], pinned)
        self.assertIsNot(sub_run.call_args.kwargs["env"], pinned)

    def test_wraps_all_errors_and_malformed_worker_outputs_safely(self):
        exceptions = [
            box.BoxError("boom"),
            OSError("no podman"),
            FileNotFoundError("podman missing"),
            ValueError("bad"),
            KeyError("missing"),
            RuntimeError("unexpected"),
            TypeError("bad type"),
            subprocess.TimeoutExpired(["podman"], 8.0),
            subprocess.SubprocessError("subproc"),
        ]
        for exc in exceptions:
            with (
                self.subTest(exc=type(exc).__name__),
                patch.object(service.subprocess, "run", side_effect=exc),
            ):
                self.assertEqual(
                    service.cancel_background_jobs_on_exit(
                        box, self.data, self.connection
                    ),
                    0,
                )

        # Even a MagicMock box (whose BoxError is not a BaseException) must not raise.
        fake_box = MagicMock()
        fake_box.runtime_safeguard.current.side_effect = RuntimeError("broken stub")
        self.assertEqual(
            service.cancel_background_jobs_on_exit(
                fake_box, self.data, self.connection
            ),
            0,
        )

        bad_outputs = [
            subprocess.CompletedProcess(
                [], 1, b'{"supported":true,"cancelled":1}', b""
            ),
            subprocess.CompletedProcess([], 0, b"", b""),
            subprocess.CompletedProcess([], 0, b"not-json", b""),
            subprocess.CompletedProcess(
                [], 0, b'{"supported":false,"cancelled":3}', b""
            ),
            subprocess.CompletedProcess(
                [], 0, b'{"supported":true,"cancelled":-1}', b""
            ),
            subprocess.CompletedProcess(
                [], 0, b'{"supported":true,"cancelled":True}', b""
            ),
            subprocess.CompletedProcess(
                [], 0, b'{"supported":true,"cancelled":999}', b""
            ),
            subprocess.CompletedProcess([], 0, b"x" * (service.MAX_CONTROL + 1), b""),
        ]
        for proc in bad_outputs:
            with (
                self.subTest(stdout=proc.stdout[:40], rc=proc.returncode),
                patch.object(service.subprocess, "run", return_value=proc),
            ):
                self.assertEqual(
                    service.cancel_background_jobs_on_exit(
                        box, self.data, self.connection
                    ),
                    0,
                )

    def test_launch_client_calls_cancel_only_when_closing_zero_clients_v2_and_before_wait_history(
        self,
    ):
        cases = [
            # (label, version, closing, clients, pass_owner, expect_cancel)
            ("closing-zero-v2", "2.5.1", True, 0, True, True),
            ("closing-zero-v2-old", "2.2.6", True, 0, True, True),
            ("not-closing", "2.5.1", False, 0, True, False),
            ("missing-closing", "2.5.1", None, 0, True, False),
            ("attached-client-active", "2.5.1", True, 1, True, False),
            ("clients-bool-false", "2.5.1", True, False, True, False),
            ("clients-none", "2.5.1", True, None, True, False),
            ("opencode-v1-no-owner", "1.19.5", True, 0, False, False),
            ("opencode-v1-with-owner", "1.19.5", True, 0, True, False),
        ]
        for label, version, closing, clients, pass_owner, expect_cancel in cases:
            with self.subTest(case=label):
                events = []
                owner = SimpleNamespace(
                    connection=self.connection,
                    publish=lambda sid: events.append(("publish", sid)),
                    clients=clients,
                )
                if closing is not None:
                    owner.closing = closing

                def do_wait_clients():
                    events.append(("wait_clients", None))

                owner.wait_clients = do_wait_clients
                args = box.parser().parse_args(["start", "--resume"])

                with (
                    patch.object(
                        box, "refresh_sessions", return_value={"last": "ses_demo"}
                    ),
                    patch.object(
                        service, "client_command", return_value=["native-tui"]
                    ),
                    patch.object(box, "exec_command", return_value=["native-v1"]),
                    patch.object(
                        box,
                        "run_native_tui",
                        side_effect=lambda *_a, **_kw: (
                            events.append(("tui", None)) or 0
                        ),
                    ),
                    patch.object(
                        service,
                        "cancel_background_jobs_on_exit",
                        side_effect=lambda *_a, **_kw: (
                            events.append(("cancel", None)) or 1
                        ),
                    ) as cancel_mock,
                    patch.object(
                        service,
                        "wait_history",
                        side_effect=lambda *_a, **_kw: events.append(
                            ("wait_history", None)
                        ),
                    ) as wait_mock,
                    patch.object(
                        box,
                        "sync_sessions",
                        side_effect=lambda *_a, **_kw: events.append(("sync", None)),
                    ),
                    contextlib.redirect_stdout(io.StringIO()),
                    contextlib.redirect_stderr(io.StringIO()),
                ):
                    actual_owner = owner if pass_owner else None
                    code = box.launch_client(
                        self.path,
                        {**self.data, "opencode_version": version},
                        args,
                        version,
                        None,
                        actual_owner,
                    )
                self.assertEqual(code, 0)
                if expect_cancel:
                    cancel_mock.assert_called_once_with(
                        box,
                        {**self.data, "opencode_version": version},
                        owner.connection,
                    )
                    self.assertEqual(
                        events,
                        [
                            ("publish", "ses_demo"),
                            ("tui", None),
                            ("wait_clients", None),
                            ("cancel", None),
                            ("wait_history", None),
                            ("sync", None),
                        ],
                    )
                else:
                    cancel_mock.assert_not_called()
                if pass_owner:
                    wait_mock.assert_called_once()

    def test_wait_history_remains_pure_read_only(self):
        calls = []

        def fake_api(_box, _data, _conn, method, target, *, timeout):
            calls.append((method, target))
            if target == "/api/session/active":
                return {"data": {}}
            return {
                "data": [
                    {
                        "id": "sh_still_running",
                        "sessionID": "ses_test",
                        "kind": "shell",
                        "status": "running",
                    }
                ]
            }

        clock = [0.0]
        with (
            patch.object(service, "api", side_effect=fake_api),
            patch.object(service, "cancel_background_jobs_on_exit") as cancel_mock,
            patch.object(service.time, "monotonic", side_effect=lambda: clock[0]),
            patch.object(
                service.time,
                "sleep",
                side_effect=lambda s: clock.__setitem__(0, clock[0] + s),
            ),
            self.assertRaises(box.HistoryWaitTimeout),
        ):
            service.wait_history(
                box, self.data, self.connection, timeout=0.5, interval=0.2
            )
        cancel_mock.assert_not_called()
        self.assertTrue(all(method == "GET" for method, _target in calls))


class _BackgroundShellProvider:
    """Offline OpenAI-compatible SSE server that invokes one background shell tool."""

    def __init__(self, command, project):
        self.command = command
        self.project = project
        self.requests = 0
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_POST(self):
                size = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(size))
                if not body.get("tools"):
                    delta, finish = {"content": "Title"}, "stop"
                else:
                    outer.requests += 1
                    if outer.requests == 1:
                        delta = {
                            "tool_calls": [
                                {
                                    "index": 0,
                                    "id": "call_bg_cancel_test",
                                    "type": "function",
                                    "function": {
                                        "name": "shell",
                                        "arguments": json.dumps(
                                            {
                                                "command": outer.command,
                                                "workdir": str(outer.project),
                                                "background": True,
                                            }
                                        ),
                                    },
                                }
                            ]
                        }
                        finish = "tool_calls"
                    else:
                        delta, finish = {"content": "Background job started."}, "stop"
                chunks = [
                    {
                        "id": "chunk_1",
                        "object": "chat.completion.chunk",
                        "created": 1,
                        "model": "gpt-exit-cancel",
                        "choices": [
                            {"index": 0, "delta": delta, "finish_reason": None}
                        ],
                    },
                    {
                        "id": "chunk_1",
                        "object": "chat.completion.chunk",
                        "created": 1,
                        "model": "gpt-exit-cancel",
                        "choices": [{"index": 0, "delta": {}, "finish_reason": finish}],
                        "usage": {
                            "prompt_tokens": 1,
                            "completion_tokens": 1,
                            "total_tokens": 2,
                        },
                    },
                ]
                payload = (
                    "".join("data: " + json.dumps(c) + "\n\n" for c in chunks)
                    + "data: [DONE]\n\n"
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def port(self):
        return self.server.server_port

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)


def _start_real_opencode_serve(root, password, *, config=None):
    env = {
        "PATH": "/opt/oc-box/runtime/bin:/usr/bin:/bin",
        "HOME": str(root / "home"),
        "LANG": "C.UTF-8",
        "TMPDIR": str(root / "tmp"),
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_SYSTEM": "/dev/null",
        "OPENCODE_DB": "test-exit-cancel.db",
        "OPENCODE_PASSWORD": password,
        "OPENCODE_DISABLE_MODELS_FETCH": "1",
        "OPENCODE_DISABLE_PROJECT_CONFIG": "1",
        "XDG_CONFIG_HOME": str(root / "config"),
        "XDG_DATA_HOME": str(root / "data"),
        "XDG_STATE_HOME": str(root / "state"),
        "XDG_CACHE_HOME": str(root / "cache"),
    }
    for key in (
        "HOME",
        "TMPDIR",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
        "XDG_CACHE_HOME",
    ):
        Path(env[key]).mkdir(parents=True, exist_ok=True)
    if config is not None:
        env["OPENCODE_CONFIG_CONTENT"] = json.dumps(config)

    proc = subprocess.Popen(
        [
            str(STOCK_OPENCODE),
            "serve",
            "--hostname",
            "127.0.0.1",
            "--port",
            "0",
        ],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        start_new_session=True,
    )
    url = None
    deadline = time.monotonic() + 20.0
    while time.monotonic() < deadline:
        line = proc.stdout.readline()
        if not line:
            break
        if "http://127.0.0.1:" in line:
            for token in line.split():
                if token.startswith("http://127.0.0.1:"):
                    url = token.rstrip("/")
                    break
            if url:
                break
    if not url:
        proc.kill()
        proc.wait(timeout=5)
        raise RuntimeError("Stock opencode serve failed to publish loopback URL.")
    return proc, url, env


def _loopback_json(url, password, method, path, body=None):
    import http.client

    parsed = urlparse(url)
    auth = "Basic " + base64.b64encode(("opencode:" + password).encode("utf-8")).decode(
        "ascii"
    )
    conn = http.client.HTTPConnection("127.0.0.1", parsed.port, timeout=10)
    try:
        headers = {"Authorization": auth, "Content-Type": "application/json"}
        raw = json.dumps(body).encode("utf-8") if body is not None else None
        conn.request(method, path, body=raw, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, (json.loads(data) if data else None)
    finally:
        conn.close()


@unittest.skipUnless(
    STOCK_OPENCODE.exists(),
    "Stock OpenCode binary not present at /opt/oc-box/runtime/bin/opencode",
)
class ExitJobCancelLiveOpenCodeTests(unittest.TestCase):
    def test_real_stock_opencode_v251_empty_jobs_and_live_background_shell_cancellation(
        self,
    ):
        version_out = subprocess.check_output(
            [str(STOCK_OPENCODE), "--version"], text=True, timeout=10
        ).strip()
        release = box.opencode_compat.version(version_out)
        self.assertEqual(box.opencode_compat.major(release), 2)

        with tempfile.TemporaryDirectory(prefix="oc-box-exit-cancel-live-") as tmp:
            root = Path(tmp)
            project = root / "project"
            project.mkdir()
            started_marker = root / "bg-started"
            provider = _BackgroundShellProvider(
                f"touch {shlex.quote(str(started_marker))} && sleep 60", project
            )
            config = {
                "snapshots": False,
                "formatter": False,
                "update": "disable",
                "plugins": [],
                "default_agent": "build",
                "model": "fixture/gpt-exit-cancel",
                "providers": {
                    "fixture": {
                        "package": "aisdk:@ai-sdk/openai-compatible",
                        "settings": {
                            "baseURL": f"http://127.0.0.1:{provider.port}/v1",
                            "apiKey": "synthetic-not-a-credential",
                        },
                        "models": {
                            "gpt-exit-cancel": {
                                "name": "gpt-exit-cancel",
                                "limit": {"context": 32000, "output": 2000},
                            }
                        },
                    }
                },
                "policies": [
                    {"action": "plugin.use", "resource": "*", "effect": "deny"},
                    {"action": "provider.use", "resource": "*", "effect": "deny"},
                    {
                        "action": "provider.use",
                        "resource": "fixture",
                        "effect": "allow",
                    },
                ],
            }
            password = "live-opencode-test-password-0123456789abcdef"
            srv, url, env = _start_real_opencode_serve(root, password, config=config)
            run_proc = None
            try:
                data = {
                    "id": "e" * 32,
                    "container": "oc-box-live-test",
                    "opencode_version": release,
                    "project": str(project),
                    "home": env["HOME"],
                }
                connection = {"url": url, "password": password}

                # 1. Idle server: GET /api/experimental/job returns 200 {"data": []};
                #    cancel_background_jobs_on_exit cleanly returns 0.
                with patch.object(
                    service.subprocess,
                    "run",
                    side_effect=_run_podman_worker_locally(),
                ):
                    self.assertEqual(
                        service.cancel_background_jobs_on_exit(
                            box, data, connection, timeout=8.0
                        ),
                        0,
                    )

                # 2. Spawn a real background shell job via stock OpenCode v2.5.1.
                status, created = _loopback_json(
                    url,
                    password,
                    "POST",
                    "/api/session",
                    {"location": {"directory": str(project)}},
                )
                self.assertEqual(status, 200)
                session_id = created["data"]["id"]

                run_proc = subprocess.Popen(
                    [
                        str(STOCK_OPENCODE),
                        "run",
                        "--auto",
                        "--server",
                        url,
                        "--session",
                        session_id,
                        "--model",
                        "fixture/gpt-exit-cancel",
                        "--agent",
                        "build",
                        "Start background shell",
                    ],
                    env=env,
                    cwd=str(project),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )

                deadline = time.monotonic() + 20.0
                running_jobs = []
                while time.monotonic() < deadline:
                    _, active = _loopback_json(
                        url, password, "GET", "/api/session/active"
                    )
                    _, jobs = _loopback_json(
                        url, password, "GET", "/api/experimental/job"
                    )
                    if (
                        started_marker.exists()
                        and active["data"] == {}
                        and any(j.get("status") == "running" for j in jobs["data"])
                    ):
                        running_jobs = jobs["data"]
                        break
                    time.sleep(0.15)
                self.assertTrue(
                    running_jobs,
                    "Expected stock OpenCode to expose a running background shell job.",
                )
                self.assertEqual(running_jobs[0]["kind"], "shell")
                self.assertEqual(running_jobs[0]["status"], "running")

                # 3. Cancel via our production cancel_background_jobs_on_exit worker!
                with patch.object(
                    service.subprocess,
                    "run",
                    side_effect=_run_podman_worker_locally(),
                ):
                    cancelled = service.cancel_background_jobs_on_exit(
                        box, data, connection, timeout=8.0
                    )
                self.assertEqual(cancelled, 1)

                # 4. Verify live server drains completely to two quiet pairs (idle + zero jobs).
                settle_deadline = time.monotonic() + 10.0
                quiet_pairs = 0
                while time.monotonic() < settle_deadline:
                    _, active = _loopback_json(
                        url, password, "GET", "/api/session/active"
                    )
                    _, jobs = _loopback_json(
                        url, password, "GET", "/api/experimental/job"
                    )
                    if active["data"] == {} and jobs["data"] == []:
                        quiet_pairs += 1
                        if quiet_pairs >= 2:
                            break
                    else:
                        quiet_pairs = 0
                    time.sleep(0.15)
                self.assertGreaterEqual(
                    quiet_pairs,
                    2,
                    "Stock OpenCode server did not settle to two quiet pairs after job cancellation.",
                )

                # 5. Verify SQLite job table has zero stranded status='running' rows.
                db_path = root / "data" / "opencode" / "test-exit-cancel.db"
                self.assertTrue(db_path.exists())
                con = sqlite3.connect(str(db_path))
                try:
                    stranded = con.execute(
                        "SELECT id, kind, status FROM job WHERE status = 'running'"
                    ).fetchall()
                finally:
                    con.close()
                self.assertEqual(stranded, [])
            finally:
                for proc in (run_proc, srv):
                    if proc is None:
                        continue
                    if proc.poll() is None:
                        try:
                            os.killpg(proc.pid, signal.SIGTERM)
                        except ProcessLookupError:
                            pass
                        try:
                            proc.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            try:
                                os.killpg(proc.pid, signal.SIGKILL)
                            except ProcessLookupError:
                                pass
                            proc.wait(timeout=5)
                if srv.stdout is not None:
                    srv.stdout.close()
                provider.close()

    def test_real_stock_opencode_v251_interrupts_live_foreground_turn_and_settles_immediately(
        self,
    ):
        release = (
            subprocess.check_output(
                [str(STOCK_OPENCODE), "--version"], text=True, timeout=10
            )
            .strip()
            .splitlines()[-1]
            .strip()
        )
        hold_release = threading.Event()
        entered = threading.Event()

        class _HoldingForegroundHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def log_message(self, *_args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                if length:
                    self.rfile.read(length)
                entered.set()
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.end_headers()
                try:
                    self.wfile.write(
                        b'data: {"id":"chatcmpl-hold","object":"chat.completion.chunk",'
                        b'"created":1,"model":"gpt-hold",'
                        b'"choices":[{"index":0,"delta":{"role":"assistant","content":"working..."},"finish_reason":null}]}\n\n'
                    )
                    self.wfile.flush()
                    # Hold the foreground LLM turn open until released or client disconnects.
                    hold_release.wait(timeout=30.0)
                except OSError:
                    pass

        provider_srv = _QuietThreadingHTTPServer(
            ("127.0.0.1", 0), _HoldingForegroundHandler
        )
        provider_srv.daemon_threads = True
        provider_thread = threading.Thread(
            target=provider_srv.serve_forever, daemon=True
        )
        provider_thread.start()
        provider_url = f"http://127.0.0.1:{provider_srv.server_port}/v1"

        with tempfile.TemporaryDirectory(prefix="oc-box-live-fg-int-") as tmp:
            root = Path(tmp)
            project = root / "project"
            project.mkdir()
            config = {
                "snapshots": False,
                "formatter": False,
                "update": "disable",
                "plugins": [],
                "default_agent": "build",
                "model": "fixture/gpt-hold",
                "providers": {
                    "fixture": {
                        "package": "aisdk:@ai-sdk/openai-compatible",
                        "settings": {
                            "baseURL": provider_url,
                            "apiKey": "synthetic-not-a-credential",
                        },
                        "models": {
                            "gpt-hold": {
                                "name": "gpt-hold",
                                "limit": {"context": 32000, "output": 2000},
                            }
                        },
                    }
                },
                "policies": [
                    {"action": "plugin.use", "resource": "*", "effect": "deny"},
                    {"action": "provider.use", "resource": "*", "effect": "deny"},
                    {
                        "action": "provider.use",
                        "resource": "fixture",
                        "effect": "allow",
                    },
                ],
            }
            password = "live-opencode-fg-interrupt-password-0123456789abcdef"
            srv, url, env = _start_real_opencode_serve(root, password, config=config)
            run_proc = None
            try:
                data = {
                    "id": "d" * 32,
                    "container": "oc-box-live-fg-test",
                    "opencode_version": release,
                    "project": str(project),
                    "home": env["HOME"],
                }
                connection = {"url": url, "password": password}
                status, created = _loopback_json(
                    url,
                    password,
                    "POST",
                    "/api/session",
                    {"location": {"directory": str(project)}},
                )
                self.assertEqual(status, 200)
                session_id = created["data"]["id"]

                run_proc = subprocess.Popen(
                    [
                        str(STOCK_OPENCODE),
                        "run",
                        "--auto",
                        "--server",
                        url,
                        "--session",
                        session_id,
                        "--model",
                        "fixture/gpt-hold",
                        "--agent",
                        "build",
                        "Hold foreground turn open",
                    ],
                    env=env,
                    cwd=str(project),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )

                deadline = time.monotonic() + 15.0
                active_seen = False
                while time.monotonic() < deadline:
                    if entered.is_set():
                        _, active = _loopback_json(
                            url, password, "GET", "/api/session/active"
                        )
                        if session_id in active.get("data", {}):
                            active_seen = True
                            break
                    time.sleep(0.1)
                self.assertTrue(
                    active_seen,
                    "Expected stock OpenCode to report an active foreground session.",
                )

                # Interrupt via production cancel_background_jobs_on_exit worker!
                started_int = time.monotonic()
                with patch.object(
                    service.subprocess,
                    "run",
                    side_effect=_run_podman_worker_locally(),
                ):
                    stopped = service.cancel_background_jobs_on_exit(
                        box, data, connection, timeout=8.0
                    )
                self.assertGreaterEqual(stopped, 1)

                # Live server MUST settle cleanly to two quiet pairs in < 5s (not 30s timeout!).
                settle_deadline = time.monotonic() + 8.0
                quiet_pairs = 0
                while time.monotonic() < settle_deadline:
                    _, active = _loopback_json(
                        url, password, "GET", "/api/session/active"
                    )
                    _, jobs = _loopback_json(
                        url, password, "GET", "/api/experimental/job"
                    )
                    if active["data"] == {} and jobs["data"] == []:
                        quiet_pairs += 1
                        if quiet_pairs >= 2:
                            break
                    else:
                        quiet_pairs = 0
                    time.sleep(0.1)
                self.assertGreaterEqual(
                    quiet_pairs,
                    2,
                    "Stock OpenCode server did not settle after foreground session interrupt.",
                )
                self.assertLess(time.monotonic() - started_int, 5.0)
            finally:
                hold_release.set()
                for proc in (run_proc, srv):
                    if proc is None:
                        continue
                    if proc.poll() is None:
                        try:
                            os.killpg(proc.pid, signal.SIGTERM)
                        except ProcessLookupError:
                            pass
                        try:
                            proc.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            try:
                                os.killpg(proc.pid, signal.SIGKILL)
                            except ProcessLookupError:
                                pass
                            proc.wait(timeout=5)
                if srv.stdout is not None:
                    srv.stdout.close()
                provider_srv.shutdown()
                provider_srv.server_close()


if __name__ == "__main__":
    unittest.main()

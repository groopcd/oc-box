"""Unit tests for per-session direct-HTTP host archive writer and reader."""

import contextlib
import json
import os
from pathlib import Path
import signal
import socket
import stat
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from oc_box import host_archive_service as has


SECRET_TEXT = "super-secret-transcript-never-in-error-message"
SECRET_TOKEN = "super-secret-ambient-provider-key"

# Real loopback HTTP/1.1 stdio fake OpenCode server used to exercise _Child,
# pidfd_open, waitid(P_PIDFD), /proc/<pid>/net/tcp + /fd socket ownership,
# killpg ESRCH, keep-alive, and S_write -> S_read sequential separation.
FAKE_SERVER_BODY = r"""
import base64, json, os, select, socket, struct, subprocess, sys, threading, time
from urllib.parse import parse_qs, urlparse

data_home = os.environ["XDG_DATA_HOME"]
state_path = os.path.join(data_home, "db.json")
trace_path = os.path.join(data_home, "trace.jsonl")
behavior_path = os.path.join(data_home, "behavior.json")
lock_path = os.path.join(data_home, "active.pid")

behavior = {}
if os.path.exists(behavior_path):
    with open(behavior_path, "r", encoding="utf-8") as fh:
        behavior = json.load(fh)

def load_db():
    if not os.path.exists(state_path):
        return {"sessions": {}, "children": {}}
    with open(state_path, "r", encoding="utf-8") as fh:
        return json.load(fh)

def save_db(db):
    tmp = state_path + f".{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(db, fh)
    os.replace(tmp, state_path)

def log_event(kind, **fields):
    rec = {"event": kind, "pid": os.getpid(), "ts": time.monotonic(), **fields}
    with open(trace_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec) + "\n")

password = os.environ.get("OPENCODE_PASSWORD", "")
expected_auth = "Basic " + base64.b64encode(("opencode:" + password).encode()).decode()

# Track overlap: record whether another server left active.pid behind!
concurrent = os.path.exists(lock_path)
with open(lock_path, "w", encoding="utf-8") as fh:
    fh.write(str(os.getpid()))

log_event(
    "start",
    concurrent=concurrent,
    password_hash=hash(password),
    has_secret_env="OPENAI_API_KEY" in os.environ,
    disable_auto=os.environ.get("OPENCODE_DISABLE_AUTOUPDATE"),
    config_present="OPENCODE_CONFIG_CONTENT" in os.environ,
)

if behavior.get("startup_delay"):
    time.sleep(float(behavior["startup_delay"]))

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 0))
srv.listen(8)
port = srv.getsockname()[1]

sys.stdout.buffer.write((json.dumps({"url": f"http://127.0.0.1:{port}"}) + "\n").encode())
sys.stdout.buffer.flush()

stop_flag = threading.Event()
saw_post = False
saw_export = False

def send_response(conn, status, body_obj=None, *, extra_headers=None, close=False, empty_204=False):
    conn_hdr = "close" if close else "keep-alive"
    lines = [f"HTTP/1.1 {status}"]
    if extra_headers:
        for k, v in extra_headers.items():
            lines.append(f"{k}: {v}")
    if empty_204:
        lines.append(f"Connection: {conn_hdr}")
        raw = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
        conn.sendall(raw)
        return
    if body_obj is None:
        body = b""
    else:
        body = json.dumps(body_obj, separators=(",", ":")).encode("utf-8")
        lines.append("Content-Type: application/json")
    lines.append(f"Content-Length: {len(body)}")
    lines.append(f"Connection: {conn_hdr}")
    raw = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body
    conn.sendall(raw)

def handle(conn):
    global saw_post, saw_export
    conn.settimeout(5.0)
    buf = bytearray()
    try:
        while not stop_flag.is_set():
            while b"\r\n\r\n" not in buf:
                chunk = conn.recv(65536)
                if not chunk:
                    return
                buf.extend(chunk)
            head, rest = buf.split(b"\r\n\r\n", 1)
            lines = head.decode("ascii").split("\r\n")
            method, target, _ = lines[0].split(" ", 2)
            headers = {}
            for line in lines[1:]:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
            cl = int(headers.get("content-length", "0"))
            while len(rest) < cl:
                chunk = conn.recv(65536)
                if not chunk:
                    return
                rest += chunk
            body = bytes(rest[:cl])
            buf = bytearray(rest[cl:])
            close = headers.get("connection", "").lower() == "close"
            auth = headers.get("authorization")

            log_event("request", method=method, target=target, auth=bool(auth))

            if behavior.get("request_delay"):
                time.sleep(float(behavior["request_delay"]))

            if not auth:
                if behavior.get("skip_401"):
                    send_response(conn, "200 OK", {"version": "2.5.0", "pid": os.getpid()}, close=close)
                else:
                    send_response(
                        conn,
                        "401 Unauthorized",
                        {"_tag": "UnauthorizedError", "message": "Authentication required"},
                        extra_headers={"www-authenticate": 'Basic realm="Secure Area"'},
                        close=close,
                    )
                if close:
                    return
                continue

            if auth != expected_auth:
                send_response(conn, "401 Unauthorized", {"_tag": "UnauthorizedError", "message": "Bad auth"}, close=True)
                return

            parsed = urlparse(target)
            path = parsed.path
            qs = parse_qs(parsed.query)

            if method == "GET" and path == "/api/info":
                info_pid = int(behavior.get("spoof_pid", os.getpid()))
                info_ver = behavior.get("version", "2.5.0")
                send_response(
                    conn,
                    "200 OK",
                    {
                        "version": info_ver,
                        "pid": info_pid,
                        "hostname": socket.gethostname(),
                        "urls": [f"http://127.0.0.1:{port}"],
                        "paths": {"tmp": os.environ.get("TMPDIR", "/tmp") + "/opencode"},
                        "capabilities": {"persistentPty": True},
                    },
                    close=close,
                )
            elif method == "GET" and path == "/api/experimental/migration/v1":
                send_response(conn, "200 OK", behavior.get("migration", {"status": "completed"}), close=close)
            elif method == "GET" and path == "/api/session" and "parentID" in qs:
                pid_q = qs["parentID"][0]
                if behavior.get("bad_children_cursor"):
                    send_response(conn, "200 OK", {"data": [], "cursor": {"previous": None, "next": "bad"}}, close=close)
                else:
                    db = load_db()
                    kids = db.get("children", {}).get(pid_q, [])
                    send_response(
                        conn,
                        "200 OK",
                        {"data": kids[:1], "cursor": {"previous": None, "next": None}},
                        close=close,
                    )
            elif method == "DELETE" and path.startswith("/api/session/"):
                sid = path.rsplit("/", 1)[1]
                db = load_db()
                existed = sid in db["sessions"]
                db["sessions"].pop(sid, None)
                save_db(db)
                del_mode = behavior.get("delete_mode", "204")
                if del_mode == "500":
                    send_response(conn, "500 Internal Server Error", {"error": "boom"}, close=close)
                elif not existed:
                    send_response(conn, "404 Not Found", {"_tag": "SessionNotFoundError", "sessionID": sid}, close=close)
                elif del_mode == "200_empty":
                    send_response(conn, "200 OK", None, close=close)
                elif del_mode == "200_json":
                    send_response(conn, "200 OK", {"deleted": True}, close=close)
                else:
                    send_response(conn, "204 No Content", close=close, empty_204=True)
            elif method == "POST" and path == "/api/experimental/session/import":
                saw_post = True
                payload = json.loads(body.decode("utf-8"))
                info = payload["info"]
                sid = info["id"]
                loc = payload["location"]
                db = load_db()
                if sid in db["sessions"]:
                    send_response(
                        conn,
                        "409 Conflict",
                        {"_tag": "ConflictError", "message": "Session already exists: " + sid, "resource": sid},
                        close=close,
                    )
                else:
                    stored_info = dict(info)
                    stored_info["location"] = loc
                    db["sessions"][sid] = {"info": stored_info, "messages": payload["messages"]}
                    save_db(db)
                    send_response(
                        conn,
                        "200 OK",
                        {"data": {"id": sid, "location": loc, "title": stored_info.get("title", "")}},
                        close=close,
                    )
            elif method == "GET" and path.startswith("/api/experimental/session/") and path.endswith("/export"):
                saw_export = True
                time.sleep(float(behavior.get("export_delay", 0)))
                if behavior.get("export_reset"):
                    conn.setsockopt(
                        socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)
                    )
                    return
                sid = path[len("/api/experimental/session/") : -len("/export")]
                db = load_db()
                if sid not in db["sessions"]:
                    send_response(conn, "404 Not Found", {"_tag": "SessionNotFoundError"}, close=close)
                else:
                    send_response(conn, "200 OK", {"data": db["sessions"][sid]}, close=close)
            else:
                send_response(conn, "404 Not Found", {"error": "unknown"}, close=close)

            if close:
                return
    except Exception:
        return
    finally:
        conn.close()

def serve_loop():
    srv.settimeout(0.1)
    while not stop_flag.is_set():
        try:
            conn, _ = srv.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        threading.Thread(target=handle, args=(conn,), daemon=True).start()

t = threading.Thread(target=serve_loop, daemon=True)
t.start()

# Wait until stdin EOF
while True:
    r, _, _ = select.select([0], [], [], 0.1)
    if r:
        data = os.read(0, 64)
        if not data:
            break

stop_flag.set()
srv.close()
t.join(timeout=1.0)

try:
    os.unlink(lock_path)
except FileNotFoundError:
    pass

phase = "write" if saw_post else ("read" if saw_export else "other")
log_event("exit", phase=phase)

if behavior.get("dirty_stdout_phase") == phase:
    sys.stdout.buffer.write(b"X")
    sys.stdout.buffer.flush()
if behavior.get("nonzero_exit_phase") == phase:
    sys.exit(3)
if behavior.get("linger_pgrp_phase") == phase:
    pid_file = os.path.join(data_home, "linger.pid")
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"])
    with open(pid_file, "w", encoding="utf-8") as fh:
        fh.write(str(child.pid))
sys.exit(0)
"""


def _sample_payload(archive_id, cwd, title="Unit Test Session", messages=None):
    return {
        "info": {
            "id": archive_id,
            "projectID": "60553daf96b5e7f395efb22c7af4cb4f923a16b3",
            "cost": 0,
            "tokens": {
                "input": 1,
                "output": 2,
                "reasoning": 0,
                "cache": {"read": 0, "write": 0},
            },
            "time": {"created": 1700000000000, "updated": 1700000001000},
            "title": title,
            "location": {"directory": str(cwd)},
        },
        "messages": (
            messages
            if messages is not None
            else [
                {
                    # Archive message IDs carry their conversation's namespace.
                    "id": "msg_" + archive_id.split("_")[1] + "_test_001",
                    "type": "user",
                    "text": SECRET_TEXT,
                    "time": {"created": 1700000000100},
                }
            ]
        ),
    }


class WireTests(unittest.TestCase):
    def _decode(self, wire, *, close=True, allow_empty_status=(), max_body=65536):
        left, right = socket.socketpair()
        with left, right:
            right.sendall(wire)
            right.shutdown(socket.SHUT_WR)
            return has._Exchange(left, 1234, "pw-secret", time.monotonic() + 5).receive(
                close=close, allow_empty_status=allow_empty_status, max_body=max_body
            )

    def test_valid_json_and_204_and_200_empty(self):
        code, _, body = self._decode(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            b'Content-Length: 11\r\nConnection: close\r\n\r\n{"ok":true}'
        )
        self.assertEqual((code, body), (200, {"ok": True}))

        code, _, body = self._decode(
            b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n", close=False
        )
        self.assertEqual((code, body), (204, None))

        code, _, body = self._decode(
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
            close=False,
            allow_empty_status=(200, 204),
        )
        self.assertEqual((code, body), (200, None))

    def test_rejects_malformed_and_disallowed_wire(self):
        bad = (
            b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:9/\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nSet-Cookie: a=b\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{"a":1,"a":2}',
            b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 10\r\nConnection: close\r\n\r\n{"a":NaN}',
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}x",
            b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\nextra",
        )
        for wire in bad:
            with self.subTest(wire=wire[:45]):
                with self.assertRaises(has.DirectArchiveError) as ctx:
                    self._decode(wire)
                self.assertEqual(ctx.exception.category, "request")

    def test_chunked_404_surfaces_as_unsupported_when_opted_in(self):
        wire = (
            b"HTTP/1.1 404 Not Found\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Connection: close\r\n\r\n0\r\n\r\n"
        )
        server, client = socket.socketpair()
        try:
            server.sendall(wire)
            server.shutdown(socket.SHUT_WR)
            exchange = has._Exchange(
                client, 1, "pw", time.monotonic() + 5, operation="write"
            )
            code, _, body = exchange.receive(
                close=True, unsupported_statuses=(404, 405, 501)
            )
            self.assertEqual((code, body), (404, None))
        finally:
            server.close()
            client.close()


class DirectArchiveServiceTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        for name in (
            "home",
            "config",
            "state",
            "cache",
            "data",
            "runtime",
            "tmp",
            "controller",
        ):
            (self.root / name).mkdir(mode=0o700)
        self.cwd = self.root / "controller"
        self.data_home = self.root / "data"
        self.server_bin = self.root / "fake-opencode"
        self.server_bin.write_text(
            f"#!{sys.executable}\n{FAKE_SERVER_BODY}", encoding="utf-8"
        )
        os.chmod(self.server_bin, 0o700)
        self.env = {
            "HOME": str(self.root / "home"),
            "OPENCODE_TEST_HOME": str(self.root / "home"),
            "XDG_CONFIG_HOME": str(self.root / "config"),
            "OPENCODE_CONFIG_DIR": str(self.root / "config" / "opencode"),
            "XDG_STATE_HOME": str(self.root / "state"),
            "XDG_CACHE_HOME": str(self.root / "cache"),
            "XDG_DATA_HOME": str(self.data_home),
            "XDG_RUNTIME_DIR": str(self.root / "runtime"),
            "TMPDIR": str(self.root / "tmp"),
            "PATH": "/usr/bin:/bin",
            "LANG": "C.UTF-8",
            "OPENAI_API_KEY": SECRET_TOKEN,
            "OPENCODE_PASSWORD": "stale-ambient-password",
        }
        self.addCleanup(self._cleanup_linger)

    def _cleanup_linger(self):
        pid_file = self.data_home / "linger.pid"
        if pid_file.exists():
            try:
                pid = int(pid_file.read_text().strip())
                os.kill(pid, signal.SIGKILL)
            except (OSError, ValueError):
                pass

    def _set_behavior(self, **kwargs):
        (self.data_home / "behavior.json").write_text(
            json.dumps(kwargs), encoding="utf-8"
        )

    def _trace(self):
        path = self.data_home / "trace.jsonl"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text().splitlines() if line]

    def test_sequential_two_server_separation_and_fencing(self):
        aid = "ses_direct_sep_001"
        payload = _sample_payload(aid, self.cwd, title="First")
        readback = has.archive_session_direct(
            self.server_bin,
            self.env,
            self.cwd,
            aid,
            json.dumps(payload).encode("utf-8"),
            replace=False,
            expected_version="2.5.0",
        )
        self.assertEqual(readback["info"]["id"], aid)
        self.assertEqual(readback["info"]["title"], "First")
        self.assertEqual(readback["messages"], payload["messages"])

        events = self._trace()
        starts = [e for e in events if e["event"] == "start"]
        exits = [e for e in events if e["event"] == "exit"]
        self.assertEqual(len(starts), 2)
        self.assertEqual(len(exits), 2)
        # Distinct processes, distinct ephemeral passwords, zero concurrency!
        self.assertNotEqual(starts[0]["pid"], starts[1]["pid"])
        self.assertNotEqual(starts[0]["password_hash"], starts[1]["password_hash"])
        self.assertFalse(starts[0]["concurrent"])
        self.assertFalse(starts[1]["concurrent"])
        # S_write exited strictly BEFORE S_read started!
        self.assertEqual(exits[0]["phase"], "write")
        self.assertEqual(exits[1]["phase"], "read")
        self.assertLessEqual(exits[0]["ts"], starts[1]["ts"])
        # Fenced env stripped ambient secrets and applied native fences.
        for s in starts:
            self.assertFalse(s["has_secret_env"])
            self.assertEqual(s["disable_auto"], "1")
            self.assertTrue(s["config_present"])

    def test_replace_and_child_cascade_refusal(self):
        aid = "ses_direct_rep_001"
        p1 = _sample_payload(aid, self.cwd, title="V1")
        has.archive_session_direct(
            self.server_bin,
            self.env,
            self.cwd,
            aid,
            json.dumps(p1).encode("utf-8"),
            replace=False,
            expected_version="2.5.0",
        )

        # Replace succeeds for 204, 200_empty, and 200_json delete responses!
        for mode, title in (("204", "V2"), ("200_empty", "V3"), ("200_json", "V4")):
            self._set_behavior(delete_mode=mode)
            px = _sample_payload(aid, self.cwd, title=title)
            rb = has.archive_session_direct(
                self.server_bin,
                self.env,
                self.cwd,
                aid,
                json.dumps(px).encode("utf-8"),
                replace=True,
                expected_version="2.5.0",
            )
            self.assertEqual(rb["info"]["title"], title)

        # Now add a linked child session -> replace=True MUST refuse with child-sessions!
        db = json.loads((self.data_home / "db.json").read_text())
        db["children"][aid] = [{"id": "ses_child_linked_001", "parentID": aid}]
        (self.data_home / "db.json").write_text(json.dumps(db))
        (self.data_home / "trace.jsonl").unlink()
        self._set_behavior()

        p5 = _sample_payload(aid, self.cwd, title="V5-should-not-write")
        with self.assertRaises(has.DirectArchiveError) as ctx:
            has.archive_session_direct(
                self.server_bin,
                self.env,
                self.cwd,
                aid,
                json.dumps(p5).encode("utf-8"),
                replace=True,
                expected_version="2.5.0",
            )
        self.assertEqual(ctx.exception.category, "child-sessions")
        self.assertFalse(ctx.exception.history_destination_cleanup_failed)
        events = self._trace()
        # Only S_write started; NEVER called DELETE or POST import or S_read!
        self.assertEqual(len([e for e in events if e["event"] == "start"]), 1)
        methods = [
            (e["method"], e["target"]) for e in events if e["event"] == "request"
        ]
        self.assertFalse(any(m == "DELETE" for m, _ in methods))
        self.assertFalse(any(m == "POST" for m, _ in methods))
        # Original V4 archive is intact!
        rb_after = has.readback_session_direct(
            self.server_bin, self.env, self.cwd, aid, expected_version="2.5.0"
        )
        self.assertEqual(rb_after["info"]["title"], "V4")

    def test_replace_refuses_bad_child_cursor_and_bad_delete_status(self):
        aid = "ses_direct_badrep_001"
        p1 = _sample_payload(aid, self.cwd, title="Orig")
        has.archive_session_direct(
            self.server_bin, self.env, self.cwd, aid, json.dumps(p1).encode("utf-8")
        )
        self._set_behavior(bad_children_cursor=True)
        with self.assertRaises(has.DirectArchiveError) as ctx:
            has.archive_session_direct(
                self.server_bin,
                self.env,
                self.cwd,
                aid,
                json.dumps(p1).encode("utf-8"),
                replace=True,
            )
        self.assertEqual(ctx.exception.category, "request")

        self._set_behavior(delete_mode="500")
        with self.assertRaises(has.DirectArchiveError) as ctx:
            has.archive_session_direct(
                self.server_bin,
                self.env,
                self.cwd,
                aid,
                json.dumps(p1).encode("utf-8"),
                replace=True,
            )
        self.assertEqual(ctx.exception.category, "request")

    def test_replace_never_deletes_a_copy_holding_a_host_message(self):
        aid = "ses_direct_host_001"
        archive = _sample_payload(aid, self.cwd, title="Mine")

        def write(payload, **options):
            return has.archive_session_direct(
                self.server_bin,
                self.env,
                self.cwd,
                aid,
                json.dumps(payload).encode("utf-8"),
                **options,
            )

        def added(kind, ident):
            extra = {"id": ident, "type": kind, "time": {"created": 1700000000200}}
            copied = json.loads(json.dumps(archive))
            copied["messages"].append(extra)
            return copied

        write(added("user", "msg_typed_on_the_host"))
        before = len(self._trace())
        with self.assertRaises(has.DirectArchiveError) as refused:
            write(archive, replace=True)
        self.assertEqual(
            (refused.exception.category, refused.exception.mutated),
            ("host-content", False),
        )
        self.assertFalse(
            [e for e in self._trace()[before:] if e.get("method") in ("DELETE", "POST")]
        )
        # A switch or end-of-run marker holds nothing anyone typed.
        for marker in (
            "agent-switched",
            "model-switched",
            "location-switched",
            "idle",
        ):
            with self.subTest(marker=marker):
                store = self.data_home / "db.json"
                db = json.loads(store.read_text())
                db["sessions"][aid]["messages"] = added(marker, "msg_marker")[
                    "messages"
                ]
                store.write_text(json.dumps(db))
                result = write(archive, replace=True)
                self.assertEqual(result["messages"], archive["messages"])

    def test_replace_leaves_a_slow_or_far_larger_copy_to_the_command_line(self):
        aid = "ses_direct_large_001"
        archive = _sample_payload(aid, self.cwd, title="Mine")
        larger = json.loads(json.dumps(archive))
        larger["messages"][0]["text"] = "x" * 20_000

        def write(payload, **options):
            return has.archive_session_direct(
                self.server_bin,
                self.env,
                self.cwd,
                aid,
                json.dumps(payload).encode("utf-8"),
                **options,
            )

        write(larger)
        for case, behavior, floor, seconds in (
            ("far-larger", {}, 1024, 30),
            ("slow", {"export_delay": 4}, has.MIN_DYNAMIC_ARCHIVE_BYTES, 3),
            ("dropped", {"export_reset": True}, has.MIN_DYNAMIC_ARCHIVE_BYTES, 30),
        ):
            self._set_behavior(**behavior)
            before = len(self._trace())
            with (
                self.subTest(case=case),
                patch.object(has, "MIN_DYNAMIC_ARCHIVE_BYTES", floor),
                self.assertRaises(has.DirectArchiveError) as refused,
            ):
                write(archive, replace=True, deadline=time.monotonic() + seconds)
            # "unsupported" sends the caller to the command-line path, which
            # holds back only this conversation if it cannot read it either.
            self.assertEqual(
                (refused.exception.category, refused.exception.mutated),
                ("unsupported", False),
            )
            self.assertFalse(
                [
                    event
                    for event in self._trace()[before:]
                    if event.get("method") in ("DELETE", "POST")
                ]
            )

    def test_http_409_conflict_refusal_never_silent_success(self):
        aid = "ses_direct_conflict_001"
        p1 = _sample_payload(aid, self.cwd, title="First")
        has.archive_session_direct(
            self.server_bin, self.env, self.cwd, aid, json.dumps(p1).encode("utf-8")
        )
        (self.data_home / "trace.jsonl").unlink()
        p2 = _sample_payload(aid, self.cwd, title="Duplicate")
        with self.assertRaises(has.DirectArchiveError) as ctx:
            has.archive_session_direct(
                self.server_bin,
                self.env,
                self.cwd,
                aid,
                json.dumps(p2).encode("utf-8"),
                replace=False,
            )
        self.assertEqual(ctx.exception.category, "conflict")
        self.assertFalse(ctx.exception.history_destination_cleanup_failed)
        self.assertNotIn(SECRET_TEXT, str(ctx.exception))
        # S_read must NOT start after a conflict in S_write.
        events = self._trace()
        self.assertEqual(len([e for e in events if e["event"] == "start"]), 1)

    def test_cleanup_uncertainty_dirty_stdout_nonzero_and_lingering_pgrp(self):
        for case, behavior, expect_starts in (
            ("dirty_write_stdout", {"dirty_stdout_phase": "write"}, 1),
            ("nonzero_write_exit", {"nonzero_exit_phase": "write"}, 1),
            ("linger_write_pgrp", {"linger_pgrp_phase": "write"}, 1),
            ("dirty_read_stdout", {"dirty_stdout_phase": "read"}, 2),
            ("nonzero_read_exit", {"nonzero_exit_phase": "read"}, 2),
        ):
            with self.subTest(case=case):
                aid = f"ses_cleanup_{case}"
                trace = self.data_home / "trace.jsonl"
                trace.unlink(missing_ok=True)
                self._set_behavior(**behavior)
                payload = _sample_payload(aid, self.cwd, title=case)
                with self.assertRaises(has.DirectArchiveError) as ctx:
                    has.archive_session_direct(
                        self.server_bin,
                        self.env,
                        self.cwd,
                        aid,
                        json.dumps(payload).encode("utf-8"),
                    )
                self.assertEqual(ctx.exception.category, "cleanup")
                self.assertTrue(ctx.exception.history_destination_cleanup_failed)
                starts = [e for e in self._trace() if e["event"] == "start"]
                self.assertEqual(len(starts), expect_starts)
                self._cleanup_linger()

    def test_thread_safety_from_non_main_worker_thread(self):
        results = {}
        errors = []

        def worker(index):
            try:
                aid = f"ses_bg_thread_{index}"
                p1 = _sample_payload(aid, self.cwd, title=f"Thread {index} v1")
                rb1 = has.archive_session_direct(
                    self.server_bin,
                    self.env,
                    self.cwd,
                    aid,
                    json.dumps(p1).encode("utf-8"),
                    replace=False,
                    expected_version="2.5.0",
                )
                p2 = _sample_payload(aid, self.cwd, title=f"Thread {index} v2")
                rb2 = has.archive_session_direct(
                    self.server_bin,
                    self.env,
                    self.cwd,
                    aid,
                    json.dumps(p2).encode("utf-8"),
                    replace=True,
                    expected_version="2.5.0",
                )
                rb3 = has.readback_session_direct(
                    self.server_bin,
                    self.env,
                    self.cwd,
                    aid,
                    expected_version="2.5.0",
                )
                results[index] = (
                    rb1["info"]["title"],
                    rb2["info"]["title"],
                    rb3["info"]["title"],
                )
            except BaseException as exc:
                errors.append(exc)

        th = threading.Thread(target=worker, args=(1,))
        th.start()
        th.join(timeout=15.0)
        self.assertFalse(th.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(results[1], ("Thread 1 v1", "Thread 1 v2", "Thread 1 v2"))

    def test_deadline_enforcement_pre_spawn_and_in_flight(self):
        aid = "ses_deadline_001"
        payload = json.dumps(_sample_payload(aid, self.cwd)).encode("utf-8")
        with self.assertRaises(has.DirectArchiveError) as ctx:
            has.archive_session_direct(
                self.server_bin,
                self.env,
                self.cwd,
                aid,
                payload,
                deadline=time.monotonic() - 1.0,
            )
        self.assertEqual(ctx.exception.category, "deadline")
        self.assertFalse(ctx.exception.history_destination_cleanup_failed)
        self.assertEqual(self._trace(), [])

        self._set_behavior(request_delay=0.6)
        with self.assertRaises(has.DirectArchiveError) as ctx:
            has.archive_session_direct(
                self.server_bin,
                self.env,
                self.cwd,
                aid,
                payload,
                deadline=time.monotonic() + 0.35,
            )
        self.assertEqual(ctx.exception.category, "deadline")
        self.assertFalse(ctx.exception.history_destination_cleanup_failed)

    def test_identity_admission_binding_and_no_secret_leak(self):
        aid = "ses_guard_001"
        payload = json.dumps(_sample_payload(aid, self.cwd)).encode("utf-8")

        # Wrong expected version -> identity
        with self.assertRaises(has.DirectArchiveError) as ctx:
            has.archive_session_direct(
                self.server_bin,
                self.env,
                self.cwd,
                aid,
                payload,
                expected_version="2.4.9",
            )
        self.assertEqual(ctx.exception.category, "identity")
        self.assertNotIn("2.4.9", str(ctx.exception))
        self.assertNotIn(SECRET_TEXT, str(ctx.exception))
        self.assertNotIn(SECRET_TOKEN, str(ctx.exception))

        # Spoofed PID -> identity
        self._set_behavior(spoof_pid=1)
        with self.assertRaises(has.DirectArchiveError) as ctx:
            has.archive_session_direct(
                self.server_bin, self.env, self.cwd, aid, payload
            )
        self.assertEqual(ctx.exception.category, "identity")

        # Missing 401 challenge -> identity
        self._set_behavior(skip_401=True)
        with self.assertRaises(has.DirectArchiveError) as ctx:
            has.archive_session_direct(
                self.server_bin, self.env, self.cwd, aid, payload
            )
        self.assertEqual(ctx.exception.category, "identity")

        # Refusing gate -> admission
        self._set_behavior()

        @contextlib.contextmanager
        def deny_gate():
            raise RuntimeError("stop requested: " + SECRET_TEXT)
            yield

        with self.assertRaises(has.DirectArchiveError) as ctx:
            has.archive_session_direct(
                self.server_bin, self.env, self.cwd, aid, payload, gate=deny_gate
            )
        self.assertEqual(ctx.exception.category, "admission")
        self.assertNotIn(SECRET_TEXT, str(ctx.exception))

        # Forbidden parentID / permissions in payload -> binding
        bad_payload = _sample_payload(aid, self.cwd)
        bad_payload["info"]["parentID"] = "ses_parent"
        with self.assertRaises(has.DirectArchiveError) as ctx:
            has.archive_session_direct(
                self.server_bin,
                self.env,
                self.cwd,
                aid,
                json.dumps(bad_payload).encode("utf-8"),
            )
        self.assertEqual(ctx.exception.category, "binding")

    def test_dynamic_archive_limit_and_oversize_category(self):
        with patch.object(
            has, "_host_mem_available_bytes", return_value=64 * 1024 * 1024
        ):
            self.assertEqual(has.direct_archive_limit(), has.MIN_DYNAMIC_ARCHIVE_BYTES)
        with patch.object(
            has, "_host_mem_available_bytes", return_value=1024 * 1024 * 1024
        ):
            self.assertEqual(has.direct_archive_limit(), 128 * 1024 * 1024)
        with patch.object(
            has, "_host_mem_available_bytes", return_value=16 * 1024 * 1024 * 1024
        ):
            self.assertEqual(has.direct_archive_limit(), has.MAX_DYNAMIC_ARCHIVE_BYTES)
        with patch.object(has, "_host_mem_available_bytes", return_value=None):
            self.assertEqual(has.direct_archive_limit(), has.MAX_ARCHIVE_BYTES)
        with patch.object(has, "MAX_ARCHIVE_BYTES", 2048):
            self.assertEqual(has.direct_archive_limit(), 2048)
        self.assertEqual(has.direct_archive_limit(4096), 4096)
        with self.assertRaises(has.DirectArchiveError) as ctx:
            has.direct_archive_limit(0)
        self.assertEqual(ctx.exception.category, "binding")

        self.assertEqual(has.scaled_archive_timeout(0, base=12.0), 12.0)
        self.assertEqual(has.scaled_archive_timeout(0, base=True), 60.0)
        self.assertGreater(
            has.scaled_archive_timeout(100 * 1024 * 1024, base=12.0), 60.0
        )
        self.assertEqual(has.scaled_archive_timeout(10**400, base=60.0), 300.0)
        self.assertEqual(
            has.scaled_archive_timeout(200 * 1024 * 1024, base=12.0, maximum=25.0),
            25.0,
        )

        aid = "ses_archive_oversize"
        payload = json.dumps(_sample_payload(aid, self.cwd)).encode("utf-8")
        # Raw payload > limit (bytes & memoryview) -> pre-mutation oversize without spawning a server.
        for candidate in (payload, memoryview(payload)):
            with self.assertRaises(has.DirectArchiveError) as ctx:
                has.archive_session_direct(
                    self.server_bin,
                    self.env,
                    self.cwd,
                    aid,
                    candidate,
                    max_bytes=max(1, len(payload) - 1),
                )
            self.assertEqual(ctx.exception.category, "oversize")
            self.assertFalse(ctx.exception.mutated)
        # Raw payload fits, but wrapped JSON with location exceeds limit -> oversize.
        with self.assertRaises(has.DirectArchiveError) as ctx:
            has.archive_session_direct(
                self.server_bin,
                self.env,
                self.cwd,
                aid,
                payload,
                max_bytes=len(payload),
            )
        self.assertEqual(ctx.exception.category, "oversize")
        self.assertFalse(ctx.exception.mutated)

        # Low-RAM dynamic limit (16..64 MiB) still grants proportional readback headroom.
        seen_max_body = []

        def capture_readback(*args, **kwargs):
            seen_max_body.append(kwargs.get("max_body"))
            return {"info": {"id": aid}, "messages": []}

        with (
            patch.object(
                has, "_host_mem_available_bytes", return_value=256 * 1024 * 1024
            ),
            patch.object(has, "_run_write"),
            patch.object(has, "_run_readback", side_effect=capture_readback),
        ):
            has.archive_session_direct(
                self.server_bin, self.env, self.cwd, aid, payload
            )
        self.assertEqual(len(seen_max_body), 1)
        self.assertGreater(seen_max_body[0], 32 * 1024 * 1024)

        # 9-digit Content-Length header passes regex (proves _read enters body loop,
        # unlike max_body < 100_000_000 which fails before calling _read for body bytes).
        for cap, expect_body_read in ((99_999_999, False), (100_000_000, True)):
            server, client = socket.socketpair()
            try:
                header = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: application/json\r\n"
                    b"Content-Length: 100000000\r\n"
                    b"Connection: close\r\n\r\n"
                )
                server.sendall(header)
                server.shutdown(socket.SHUT_WR)
                exchange = has._Exchange(
                    client, 1, "pw", time.monotonic() + 5, operation="readback"
                )
                reads = []
                orig_read = exchange._read

                def track_read(size):
                    reads.append(size)
                    return orig_read(size)

                exchange._read = track_read
                with self.assertRaises(has.DirectArchiveError) as ctx:
                    exchange.receive(close=True, max_body=cap)
                self.assertEqual(ctx.exception.category, "request")
                # Header read asks for _MAX_HEADER (8192); body loop asks for 262144.
                self.assertEqual(262144 in reads, expect_body_read)
            finally:
                server.close()
                client.close()

    def test_prepare_import_body_matches_json_dumps_and_enforces_exact_oversize(self):
        aid = "ses_archive_body"
        sample = _sample_payload(aid, self.cwd)
        sample["info"]["title"] = "línea \\ 🧪"
        sample["messages"].append(
            {
                "id": "msg_second",
                "type": "user",
                "text": "second message",
                "time": {"created": 1002},
            }
        )
        raw = json.dumps(sample, ensure_ascii=False, separators=(",", ":")).encode(
            "utf-8"
        )
        expected = json.dumps(
            {
                "location": {"directory": str(self.cwd)},
                "info": sample["info"],
                "messages": sample["messages"],
            },
            allow_nan=False,
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        actual = bytes(
            has._prepare_import_body(
                aid, raw, str(self.cwd), max_bytes=len(expected), operation="write"
            )
        )
        self.assertEqual(actual, expected)
        with self.assertRaises(has.DirectArchiveError) as ctx:
            has._prepare_import_body(
                aid, raw, str(self.cwd), max_bytes=len(expected) - 1, operation="write"
            )
        self.assertEqual(ctx.exception.category, "oversize")
        self.assertFalse(ctx.exception.mutated)
        self.assertEqual(has.MAX_DYNAMIC_ARCHIVE_BYTES, 512 * 1024 * 1024)
        # 4 GiB available stays safely at 256 MiB; 6 GiB -> 384 MiB; 8 GiB -> 512 MiB.
        for avail_gib, expected_mib in ((4, 256), (6, 384), (8, 512)):
            with patch.object(
                has,
                "_host_mem_available_bytes",
                return_value=avail_gib * 1024 * 1024 * 1024,
            ):
                self.assertEqual(has.direct_archive_limit(), expected_mib * 1024 * 1024)

    def test_prepare_import_body_from_dict_matches_bytes_path_and_exact_oversize(self):
        aid = "ses_archive_dict_parity"
        cases = (
            (
                "empty_messages",
                _sample_payload(aid, self.cwd, title="Empty", messages=[]),
            ),
            (
                "unicode_multi_message",
                _sample_payload(
                    aid,
                    self.cwd,
                    title='línea \\ "quoted"\n🧪 日本語',
                    messages=[
                        {
                            "id": "msg_archive_1",
                            "type": "user",
                            "text": "café ☕ — line 1\nline 2",
                            "parts": [{"kind": "text", "value": "αβγ"}],
                        },
                        {
                            "id": "msg_archive_2",
                            "type": "assistant",
                            "text": "reply 🚀",
                            "meta": {"ok": True, "count": 0, "empty": None},
                        },
                    ],
                ),
            ),
        )
        for label, sample in cases:
            with self.subTest(case=label):
                snapshot = json.loads(json.dumps(sample))
                raw = json.dumps(
                    sample, ensure_ascii=False, separators=(",", ":")
                ).encode("utf-8")
                expected = json.dumps(
                    {
                        "location": {"directory": str(self.cwd)},
                        "info": sample["info"],
                        "messages": sample["messages"],
                    },
                    allow_nan=False,
                    ensure_ascii=False,
                    separators=(",", ":"),
                ).encode("utf-8")
                from_bytes = bytes(
                    has._prepare_import_body(
                        aid,
                        raw,
                        str(self.cwd),
                        max_bytes=len(expected),
                        operation="write",
                    )
                )
                from_dict = bytes(
                    has._prepare_import_body_from_dict(
                        aid,
                        sample,
                        str(self.cwd),
                        max_bytes=len(expected),
                        operation="write",
                    )
                )
                self.assertEqual(from_dict, expected)
                self.assertEqual(from_dict, from_bytes)
                # Caller dict is never mutated.
                self.assertEqual(sample, snapshot)

                # Exact oversize boundary and mid-body cutoffs.
                prefix_len = expected.index(b'"messages":[') + len(b'"messages":[')
                cutoffs = [1, prefix_len - 1, len(expected) - 1]
                if len(sample["messages"]) >= 2:
                    first_msg = json.dumps(
                        sample["messages"][0],
                        allow_nan=False,
                        ensure_ascii=False,
                        separators=(",", ":"),
                    ).encode("utf-8")
                    # Exactly enough room for first message, fails on b"," separator.
                    cutoffs.append(prefix_len + len(first_msg))
                for cap in cutoffs:
                    with self.assertRaises(has.DirectArchiveError) as ctx:
                        has._prepare_import_body_from_dict(
                            aid,
                            sample,
                            str(self.cwd),
                            max_bytes=cap,
                            operation="write",
                        )
                    self.assertEqual(ctx.exception.category, "oversize")
                    self.assertFalse(ctx.exception.mutated)
                    self.assertEqual(ctx.exception.operation, "write")

    def test_prepare_import_body_from_dict_rejects_invalid_structures_and_values(self):
        aid = "ses_dict_invalid_001"

        class DictSub(dict):
            pass

        class ListSub(list):
            pass

        class StrSub(str):
            pass

        circular = {}
        circular["self"] = circular

        bad_cases = [
            ("non_dict_none", aid, None, str(self.cwd)),
            ("non_dict_list", aid, [], str(self.cwd)),
            ("non_dict_str", aid, "{}", str(self.cwd)),
            (
                "dict_subclass",
                aid,
                DictSub(_sample_payload(aid, self.cwd)),
                str(self.cwd),
            ),
            ("missing_info", aid, {"messages": []}, str(self.cwd)),
            ("non_dict_info", aid, {"info": [], "messages": []}, str(self.cwd)),
            (
                "info_dict_subclass",
                aid,
                {"info": DictSub({"id": aid}), "messages": []},
                str(self.cwd),
            ),
            (
                "mismatched_id",
                aid,
                _sample_payload("ses_other_001", self.cwd),
                str(self.cwd),
            ),
            (
                "non_str_id",
                aid,
                {"info": {"id": 123}, "messages": []},
                str(self.cwd),
            ),
            (
                "str_subclass_id",
                aid,
                {"info": {"id": StrSub(aid)}, "messages": []},
                str(self.cwd),
            ),
            (
                "non_str_info_key",
                aid,
                {"info": {"id": aid, 1: "x"}, "messages": []},
                str(self.cwd),
            ),
            ("missing_messages", aid, {"info": {"id": aid}}, str(self.cwd)),
            (
                "non_list_messages",
                aid,
                {"info": {"id": aid}, "messages": {}},
                str(self.cwd),
            ),
            (
                "list_subclass_messages",
                aid,
                {"info": {"id": aid}, "messages": ListSub()},
                str(self.cwd),
            ),
            (
                "bad_archive_id",
                "not-a-session",
                _sample_payload(aid, self.cwd),
                str(self.cwd),
            ),
            ("non_str_cwd", aid, _sample_payload(aid, self.cwd), 123),
            ("surrogate_cwd", aid, _sample_payload(aid, self.cwd), "/tmp/\ud800"),
            (
                "nan_in_info",
                aid,
                {"info": {"id": aid, "cost": float("nan")}, "messages": []},
                str(self.cwd),
            ),
            (
                "inf_in_info",
                aid,
                {"info": {"id": aid, "cost": float("inf")}, "messages": []},
                str(self.cwd),
            ),
            (
                "ninf_in_messages",
                aid,
                {"info": {"id": aid}, "messages": [{"score": float("-inf")}]},
                str(self.cwd),
            ),
            (
                "nan_in_messages",
                aid,
                {
                    "info": {"id": aid},
                    "messages": [{"text": SECRET_TEXT, "score": float("nan")}],
                },
                str(self.cwd),
            ),
            (
                "surrogate_in_info",
                aid,
                {"info": {"id": aid, "title": "bad \ud800"}, "messages": []},
                str(self.cwd),
            ),
            (
                "surrogate_in_messages",
                aid,
                {"info": {"id": aid}, "messages": [{"text": SECRET_TEXT + "\udfff"}]},
                str(self.cwd),
            ),
            (
                "non_json_bytes",
                aid,
                {"info": {"id": aid}, "messages": [{"blob": b"raw"}]},
                str(self.cwd),
            ),
            (
                "non_json_set",
                aid,
                {"info": {"id": aid}, "messages": [{"tags": {"a"}}]},
                str(self.cwd),
            ),
            (
                "circular_ref",
                aid,
                {"info": {"id": aid}, "messages": [circular]},
                str(self.cwd),
            ),
            (
                "nested_non_str_key_in_info",
                aid,
                {"info": {"id": aid, "meta": {1: "bad"}}, "messages": []},
                str(self.cwd),
            ),
            (
                "nested_non_str_key_in_messages",
                aid,
                {"info": {"id": aid}, "messages": [{"parts": [{2: "bad"}]}]},
                str(self.cwd),
            ),
            (
                "nested_non_str_key_in_tuple",
                aid,
                {"info": {"id": aid, "x": ({1: "a", "1": "b"},)}, "messages": []},
                str(self.cwd),
            ),
            (
                "nested_non_str_key_in_ordered_dict",
                aid,
                {
                    "info": {
                        "id": aid,
                        "x": __import__("collections").OrderedDict(
                            [(1, "a"), ("1", "b")]
                        ),
                    },
                    "messages": [],
                },
                str(self.cwd),
            ),
        ]
        for forbidden in ("parentID", "permission", "permissions", "fork", "revert"):
            bad_info = _sample_payload(aid, self.cwd)
            bad_info["info"][forbidden] = "x"
            bad_cases.append((f"forbidden_{forbidden}", aid, bad_info, str(self.cwd)))

        for label, case_aid, archive, cwd_str in bad_cases:
            with self.subTest(case=label):
                with self.assertRaises(has.DirectArchiveError) as ctx:
                    has._prepare_import_body_from_dict(
                        case_aid, archive, cwd_str, operation="write"
                    )
                self.assertEqual(ctx.exception.category, "binding")
                self.assertFalse(ctx.exception.mutated)
                self.assertEqual(ctx.exception.operation, "write")
                self.assertNotIn(SECRET_TEXT, str(ctx.exception))

        # Deep shared acyclic diamond DAG must finish in linear time (not O(2^N)).
        node = {"leaf": "ok"}
        for _ in range(30):
            node = {"a": node, "b": node}
        started = time.monotonic()
        has._assert_str_dict_keys(node, operation="write")
        self.assertLess(time.monotonic() - started, 1.0)

    def test_archive_session_direct_dict_mode_end_to_end_and_input_exclusivity(self):
        aid = "ses_direct_dict_001"
        sample = _sample_payload(
            aid,
            self.cwd,
            title="Dict First 🧪",
            messages=[
                {
                    "id": "msg_direct_d1",
                    "type": "user",
                    "text": SECRET_TEXT + " — café",
                    "time": {"created": 1700000000100},
                },
                {
                    "id": "msg_direct_d2",
                    "type": "assistant",
                    "text": "response ok",
                    "time": {"created": 1700000000200},
                },
            ],
        )
        raw = json.dumps(sample, ensure_ascii=False, separators=(",", ":")).encode(
            "utf-8"
        )

        # Neither provided and both provided (including falsy empty values) -> binding, no spawn.
        for label, args, kwargs in (
            ("neither_default", (), {}),
            ("neither_explicit", (None,), {"archive_dict": None}),
            ("both_valid", (raw,), {"archive_dict": sample}),
            ("both_empty_bytes", (b"",), {"archive_dict": sample}),
            ("both_empty_dict", (raw,), {"archive_dict": {}}),
        ):
            with self.subTest(case=label):
                with self.assertRaises(has.DirectArchiveError) as ctx:
                    has.archive_session_direct(
                        self.server_bin, self.env, self.cwd, aid, *args, **kwargs
                    )
                self.assertEqual(ctx.exception.category, "binding")
                self.assertFalse(ctx.exception.mutated)
                self.assertEqual(self._trace(), [])

        # Invalid dict and oversize dict fail pre-spawn without leaking secrets.
        bad_nan = _sample_payload(aid, self.cwd)
        bad_nan["messages"][0]["score"] = float("inf")
        with self.assertRaises(has.DirectArchiveError) as ctx:
            has.archive_session_direct(
                self.server_bin,
                self.env,
                self.cwd,
                aid,
                payload_bytes=None,
                archive_dict=bad_nan,
            )
        self.assertEqual(ctx.exception.category, "binding")
        self.assertFalse(ctx.exception.mutated)
        self.assertNotIn(SECRET_TEXT, str(ctx.exception))
        self.assertEqual(self._trace(), [])

        expected_body = bytes(
            has._prepare_import_body_from_dict(aid, sample, str(self.cwd))
        )
        with self.assertRaises(has.DirectArchiveError) as ctx:
            has.archive_session_direct(
                self.server_bin,
                self.env,
                self.cwd,
                aid,
                payload_bytes=None,
                archive_dict=sample,
                max_bytes=len(expected_body) - 1,
            )
        self.assertEqual(ctx.exception.category, "oversize")
        self.assertFalse(ctx.exception.mutated)
        self.assertEqual(self._trace(), [])

        # Full end-to-end S_write + S_read with payload_bytes=None, archive_dict=...
        # Confirm _prepare_import_body (bytes-roundtrip path) is never called.
        with patch.object(
            has,
            "_prepare_import_body",
            side_effect=AssertionError("unexpected bytes path"),
        ):
            readback = has.archive_session_direct(
                self.server_bin,
                self.env,
                self.cwd,
                aid,
                payload_bytes=None,
                archive_dict=sample,
                replace=False,
                expected_version="2.5.0",
            )
        self.assertEqual(readback["info"]["id"], aid)
        self.assertEqual(readback["info"]["title"], "Dict First 🧪")
        self.assertEqual(readback["messages"], sample["messages"])

        events = self._trace()
        starts = [e for e in events if e["event"] == "start"]
        exits = [e for e in events if e["event"] == "exit"]
        self.assertEqual(len(starts), 2)
        self.assertEqual(len(exits), 2)
        self.assertNotEqual(starts[0]["pid"], starts[1]["pid"])
        self.assertNotEqual(starts[0]["password_hash"], starts[1]["password_hash"])
        self.assertFalse(starts[0]["concurrent"])
        self.assertFalse(starts[1]["concurrent"])
        self.assertEqual(exits[0]["phase"], "write")
        self.assertEqual(exits[1]["phase"], "read")
        self.assertLessEqual(exits[0]["ts"], starts[1]["ts"])

        # Replace via archive_dict also succeeds end-to-end.
        sample_v2 = _sample_payload(aid, self.cwd, title="Dict Second")
        rb2 = has.archive_session_direct(
            self.server_bin,
            self.env,
            self.cwd,
            aid,
            payload_bytes=None,
            archive_dict=sample_v2,
            replace=True,
            expected_version="2.5.0",
        )
        self.assertEqual(rb2["info"]["title"], "Dict Second")
        self.assertEqual(rb2["messages"], sample_v2["messages"])


if __name__ == "__main__":
    unittest.main()

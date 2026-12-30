"""Dual-browser (Chromium & Firefox) E2E smoke test for live 3-pane Studio.

Exercises the real browser engine (Blink or Gecko) against an unmodified
OpenCode 2.x server and real `web_studio_attach.run_live_studio(...)` without
optional `pyte`, verifying:
  - Assistant pure-DOM Markdown rendering & XSS safety (javascript:/script blocked)
  - Unclipped long assistant messages (>9 KiB) while preserving literal user text
  - Fallback to an eligible workspace root when the owner remembers another directory
  - Fluid full-width Chat expansion in Chat focus (>1000px) & hidden Refresh button
  - Live Chat auto-refresh when a new turn arrives on the native OpenCode server
  - Live Status renders a fresh sample while a transcript poll response is held
  - The composer queues a prompt while a Status response is held
  - Upward scrolling pages older chat without replacing the visible anchor
  - Live limit controls apply increases and decreases through the signed action
   - Left-rail cleanup (no redundant WORKSPACE MANAGER block) & symmetric Status cards
   - The Factory view replaces Chat, and the Chat draft survives a visit
  - Right-pane Sidebar <-> Inspector toggle with zero duplicate sidebars
  - Attached Terminal zero-scroll viewport fit, Set exact size placement & dynamic
    PTY row adaptation on toggle at both 1600x900 and 1440x900 viewports
  - Read-only and send-only: Chat only, with no embedded native app and no
    native app route answered; the transcript takes the free height and scrolls
  - Zero uncaught browser page errors

Usage:
  uv run --no-project --with playwright python -B \\
    tests/smoke_web_studio_live_browser.py \\
    --opencode /path/to/opencode --browser chromium|firefox
"""

import argparse
import base64
import fcntl
import json
import os
from pathlib import Path
import pty
import re
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import termios
import threading
import time

REPO_ROOT = Path(__file__).resolve().parent.parent


def _child_script(opencode_bin: str, *, read_only: bool, send_only: bool) -> str:
    return f"""
import http.server, json, os, subprocess, sys, tempfile, threading, time
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit
from unittest.mock import patch

sys.path.insert(0, {str(REPO_ROOT / "src")!r})
sys.path.insert(0, {str(REPO_ROOT / "tests")!r})

import oc_box.oc_box as box
import oc_box.workspace_service as ws
import oc_box.tui_limit_apply as limit_apply
import oc_box.tui_limits as limits_model
import oc_box.workspace_control as wc
import oc_box.web_studio_attach as attach
import oc_box.web_named_protocol as wnp
import oc_box.web_guest_duplex_exec as duplex_exec
import oc_box.web_guest_duplex_worker as duplex_worker
from oc_box import factory_client, ui_state
from smoke_web_studio_live_v2 import start_native_server, native_api, seed_studio_history

LONG_MD = (
    "### Unified Assessment — Live Studio Markdown & Unclipped Chat\\n\\n"
    "1. **Root cause** in `src/oc_box/web_manager_studio.css` (`snake_case_var` preserved):\\n"
    "   - Nested bullet with *italic*, ~~old cap~~, and an indented code block:\\n"
    "     ```css\\n"
    '     #studio-terminal[data-reattach="true"] .workspace-manager-terminal-dock {{\\n'
    "       flex: 1 1 0;\\n"
    "       height: auto;\\n"
    "     }}\\n"
    "     ```\\n\\n"
    "| Subsystem | Before | After |\\n"
    "| --- | --- | ---: |\\n"
    "| Chat width | `760px / 66ch` | **100% fluid** |\\n"
    "| Message cap | `4 KiB` | **128 KiB** |\\n\\n"
    "---\\n\\n"
    "> Safe link: [OpenCode Docs](https://opencode.ai) · Blocked: [XSS](javascript:alert(1)) · Raw: <script>window.__xss=1</script>\\n\\n"
    + ("- Unclipped line item validating **Markdown** and `fluid width` wrapping cleanly across the entire chat viewport.\\n" * 95)
    + "\\n**END_UNCLIPPED_SENTINEL_OK**"
)

class MockProvider(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length))
        msgs = body.get("messages", [])
        last_user = next(
            (m.get("content", "") for m in reversed(msgs) if m.get("role") == "user"),
            "",
        )
        u_str = str(last_user)
        delta = None
        finish = "stop"
        if "SLOW_THINK_PROBE" in u_str:
            time.sleep(2.2)
            reply = "SLOW_THINK_ACK_OK"
        elif "BTW_ENTER_PROBE" in u_str:
            time.sleep(0.9)
            reply = "BTW_ENTER_ACK_OK"
        elif "QUEUED_WHILE_THINKING_PROBE" in u_str:
            reply = "QUEUED_WHILE_THINKING_ACK_OK"
        elif "Steer this queued prompt" in u_str:
            reply = "QUEUE_STEER_ACK_OK"
        elif "SECOND_TAB_SEED" in u_str:
            reply = "SECOND_TAB_READY_OK"
        elif "HISTORY_LIVE_REFRESH_PROBE" in u_str:
            reply = "HISTORY_LIVE_REFRESH_ACK_OK"
        elif "ENTER_SEND_PROBE" in u_str:
            reply = "ENTER_SEND_ACK_OK"
        elif "BUTTON_SEND_PROBE" in u_str:
            reply = "BUTTON_SEND_ACK_OK"
        elif "STATUS_HELD_SEND_PROBE" in u_str:
            reply = "STATUS_HELD_SEND_ACK_OK"
        elif "ATTACH_SEND_PROBE" in u_str:
            reply = "ATTACH_SEND_ACK_OK"
        elif "SECOND_TURN_TRIGGER" in u_str:
            reply = "AUTO_POLL_ARRIVED_OK"
        elif "NATIVE_QUESTION_PROBE" in u_str:
            if msgs and msgs[-1].get("role") == "tool":
                reply = "NATIVE_QUESTION_COMPLETED_OK"
            else:
                arguments = {{"questions": [{{"header": "Timeline check", "question": "Which <fixture> value?",
                                "options": [{{"label": "Option A", "description": "First option"}},
                                            {{"label": "Option B", "description": "Second option"}}]}}]}}
                delta = {{"role": "assistant", "tool_calls": [{{"index": 0, "id": "call_studio_fixture_question",
                          "type": "function", "function": {{"name": "question", "arguments": json.dumps(arguments)}}}}]}}
                finish = "tool_calls"
        else:
            reply = LONG_MD
        if delta is None:
            delta = {{"role": "assistant", "content": reply}}
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        for ch in (
            {{
                "id": "c1",
                "object": "chat.completion.chunk",
                "created": 1700000000,
                "model": "mock-model",
                "choices": [{{"index": 0, "delta": delta, "finish_reason": None}}],
            }},
            {{
                "id": "c1",
                "object": "chat.completion.chunk",
                "created": 1700000000,
                "model": "mock-model",
                "choices": [{{"index": 0, "delta": {{}}, "finish_reason": finish}}],
            }},
        ):
            self.wfile.write(f"data: {{json.dumps(ch)}}\\n\\n".encode())
        self.wfile.write(b"data: [DONE]\\n\\n")
        self.wfile.flush()

prov = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockProvider)
prov_port = prov.server_address[1]
threading.Thread(target=prov.serve_forever, daemon=True).start()

with tempfile.TemporaryDirectory(prefix="studio-e2e-") as td:
    root = Path(td)
    home = root / "home"
    proj = root / "oc-box"
    state = root / "state"
    for d in (home / ".config/opencode", proj, state):
        d.mkdir(parents=True, mode=0o700)
    (proj / "src/oc_box").mkdir(parents=True, exist_ok=True)
    (proj / "src/oc_box/web_manager_studio.css").write_text("/* preview line 1 */\\n.ok {{ color: cyan; }}\\n")
    (home / ".config/opencode/opencode.json").write_text(json.dumps({{
        "provider": {{
            "mockprov": {{
                "npm": "@ai-sdk/openai-compatible",
                "name": "Mock",
                "options": {{"baseURL": f"http://127.0.0.1:{{prov_port}}/v1", "apiKey": "test-key"}},
                "models": {{"mock-model": {{"name": "Mock Model"}},
                           "mock-other": {{"name": "Mock Other"}}}},
            }}
        }},
        "model": "mockprov/mock-model",
    }}))
    srv, url, pw = start_native_server({opencode_bin!r}, home, proj)
    try:
        version = native_api(url, pw, "GET", "/api/info")["version"]
        print(f"Native version: {{version}}", flush=True)
        env_run = {{
            **os.environ,
            "HOME": str(home),
            "XDG_CONFIG_HOME": str(home / ".config"),
            "XDG_DATA_HOME": str(home / ".local/share"),
            "XDG_STATE_HOME": str(home / ".local/state"),
            "XDG_CACHE_HOME": str(home / ".cache"),
            "OPENCODE_SERVER_USERNAME": "opencode",
            "OPENCODE_SERVER_PASSWORD": pw,
        }}
        s1 = native_api(url, pw, "POST", "/api/session", {{
            "location": {{"directory": str(proj)}},
            "title": "web studio",
        }})["data"]["id"]
        s2 = seed_studio_history(url, pw, proj, "ses_studio_history_tab", "second studio tab", count=240)
        subprocess.run(
            [{opencode_bin!r}, "--server", url, "run", "--auto", "--session", s2,
             "--model", "mockprov/mock-model", "SECOND_TAB_SEED"],
            cwd=str(proj), env=env_run, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=45, check=True,
        )
        subprocess.run(
            [{opencode_bin!r}, "--server", url, "run", "--auto", "--session", s1,
             "--model", "mockprov/mock-model", "**keep user literal** please review"],
            cwd=str(proj), env=env_run, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=45, check=True,
        )
        for text in ("Undo this <queued> prompt", "Delete this queued prompt", "Steer this queued prompt"):
            native_api(url, pw, "POST", f"/api/session/{{s1}}/prompt", {{
                "text": text, "delivery": "queue", "resume": False,
            }})

        # A live owner can remember a root from a different native location.
        # The attached Studio should choose a root for the registered workspace.
        other_project = root / "other-project"
        other_project.mkdir()
        remembered = native_api(url, pw, "POST", "/api/session", {{
            "location": {{"directory": str(other_project)}},
            "title": "Other fixture project",
        }})["data"]["id"]

        def verify_questions():
            forms = f"/api/session/{{s1}}/form"
            def seed_question(route, title, *, multiple=False):
                return native_api(url, pw, "POST", route, {{
                    "title": "Questions", "metadata": {{"kind": "question"}},
                    "fields": [{{"key": "q0", "title": title, "description": "Choose an answer.",
                                "type": "multiselect" if multiple else "string", "custom": True,
                                "options": [{{"label": "Option A", "value": "a"}},
                                            {{"label": "Option B", "value": "b"}}]}}],
                }})["data"]["id"]

            answer_id = seed_question(forms, "Browser answer", multiple=True)
            external_id = seed_question(forms, "Native client dismissal")
            seed_question(forms, "Browser dismissal")
            seed_question(f"/api/session/{{s2}}/form", "Other session question")
            assert len(native_api(url, pw, "GET", forms)["data"]) == 3, "Fixture questions did not remain pending"

            deadline = time.monotonic() + 75
            while time.monotonic() < deadline:
                detail = native_api(url, pw, "GET", f"{{forms}}/{{answer_id}}")
                if detail["data"]["state"].get("answer") == {{"q0": ["a", "typed answer"]}}:
                    native_api(url, pw, "DELETE", f"{{forms}}/{{external_id}}")
                    return
                time.sleep(0.2)

        # Inject a second turn shortly after Studio starts so auto-refresh is verified live.
        def inject_second():
            # Keep the synthetic queued prompts pending until the browser acts on them.
            deadline = time.monotonic() + 85
            while time.monotonic() < deadline:
                if not native_api(url, pw, "GET", f"/api/session/{{s1}}/inbox")["data"]:
                    break
                time.sleep(0.1)
            else:
                raise RuntimeError("The browser did not complete the queue actions")
            subprocess.run(
                [{opencode_bin!r}, "--server", url, "run", "--auto", "--session", s1,
                 "--model", "mockprov/mock-model", "SECOND_TURN_TRIGGER"],
                cwd=str(proj), env=env_run, stdin=subprocess.DEVNULL,
                capture_output=True, text=True, timeout=45, check=True,
            )
            if int(version.split(".")[1]) >= 6:
                verify_questions()
        threading.Thread(target=inject_second, daemon=True).start()

        with patch.dict(os.environ, {{"OC_BOX_STATE_HOME": str(state), "OC_BOX_CONTAINER": ""}}):
            ws_path, ws_data = box.create_workspace(proj, "tumbleweed")
            ws_data.update(ready=True, opencode_version=version, container_project=str(proj))
            box.atomic_json(ws_path, ws_data)
            wc.capture(ws_path)
            # Host opening is on but there is no desktop, so previews say why.
            from oc_box import workspace_preferences as _preferences
            _preferences.set_preferences(ws_path, ws_data["id"], host_file_open=True)
            os.environ.pop("DISPLAY", None)
            os.environ.pop("WAYLAND_DISPLAY", None)
            import oc_box.activity_log as _al
            _al.record_event(
                "history.pass",
                workspace=ws_data["id"],
                outcome="success",
                stage="history-sync",
                duration_ms=34,
                metrics={{
                    "sessions": 2,
                    "inventory_ms": 12,
                    "db_hash_ms": 4,
                    "archive_check_ms": 2,
                    "export_ms": 8,
                    "archive_ms": 5,
                    "destination_ms": 3,
                    "db_fastpath_hits": 1,
                }},
                root=state,
            )
            conn = {{"url": url, "password": pw, "workspace": ws_data["id"], "version": version, "session": remembered}}
            conn["ui_state"] = {{"available": True, "generation": "b" * 32, "ownerClient": "c" * 32}}

            def local_api(_b, _d, c, m, p, v=None, *, timeout=None):
                if p == ui_state._target("tabAction", str(proj)):
                    assert m == "POST" and v == {{"input": {{
                        "generation": "b" * 32, "ownerClient": "c" * 32,
                        "action": "open", "sessionID": s2,
                    }}}}
                    return {{"output": {{"accepted": True}}}}
                return native_api(c["url"], c["password"], m, p, v)

            def local_duplex_command(b):
                return box.ContainerCommand(
                    [sys.executable, "-I", "-S", "-B", "-c",
                     Path(duplex_worker.__file__).read_text(),
                     str(urlsplit(b.identity.endpoint).port)],
                    {{"PATH": "/usr/bin:/bin"}},
                )

            def local_client_cmd(*_a, **_kw):
                return box.ContainerCommand(
                    ["/bin/sh", "-c", "printf 'OC_BOX_TERM_READY\\r\\n'; exec /bin/sh"],
                    {{"TERM": "xterm-256color", "PATH": "/usr/bin:/bin"}},
                )

            def local_exec_cmd(_d, args):
                cmd = [sys.executable, *args[1:]] if (args and args[0] == "python3") else list(args)
                return box.ContainerCommand(cmd, {{"PATH": "/usr/bin:/bin"}})

            def fake_sidebar(self, active_session=None, *, deadline=None, check=None):
                return {{
                    "session_id": active_session or s1,
                    "title": "web studio",
                    "running": False,
                    "model": "mockprov/mock-model",
                    "cost": 0.012,
                    "context": {{"used": 42000, "limit": 200000, "percent": 21.0}},
                    "tokens": {{"input": 42000, "output": 3800, "reasoning": 0, "cache_read": 0, "cache_write": 0, "total": 45800}},
                    "todos": [{{"content": "Dual-browser smoke", "status": "in_progress"}}],
                    "diff": [{{"file": "src/oc_box/web_manager_live_panels.mjs", "additions": 20, "deletions": 2}}],
                    "jobs": [],
                    "mcp": [{{"name": "duckduckgo", "status": "connected"}}],
                    "plugins": [{{"id": "oc-box.ui-state", "status": "active"}}],
                    "features": [{{"label": "Host drop", "enabled": True}}],
                }}

            effective = {{"cpu_cores": 4.25, "memory_bytes": 17 * limits_model.GIB // 2, "pids": 4096}}

            def fake_workspace_report(self, *, sample_metrics=True, deadline=None, check=None):
                if check is not None:
                    check()
                return {{
                    "sampled_at": datetime.now(timezone.utc).isoformat(),
                    "workspaces": [{{
                        "workspace_id": ws_data["id"], "state": "running", "project_status": "present",
                        "container_id": "a" * 64, "started_at": "2026-12-13T00:00:00Z",
                        "effective_limits": effective.copy(),
                        "metrics": {{"cpu_percent": 62.5, "memory_bytes": 2 * limits_model.GIB, "pids": 308}},
                    }}],
                }}

            def fake_apply(_box, draft, *, read_only, demo, deadline, check):
                assert draft.valid() and read_only is False and demo is False
                assert deadline > time.monotonic() + 10
                assert draft.target.container == "a" * 64
                check()
                for key, value in (("cpu_cores", draft.cpu / limits_model.CPU_UNIT if draft.cpu is not None else None),
                                   ("memory_bytes", draft.memory), ("pids", draft.pids)):
                    if value is not None:
                        effective[key] = value

            with patch.object(wnp, "_running_instance", return_value=("a" * 64, "2026-12-13T00:00:00Z")), \\
                 patch.object(attach, "_probe_live_info", return_value=(srv.pid, version)), \\
                 patch.object(attach.AttachedStudioOwner, "live_session_sidebar", fake_sidebar), \\
                 patch.object(attach.AttachedStudioOwner, "_collect_workspace_report", fake_workspace_report), \\
                 patch.object(limit_apply, "apply", fake_apply), \\
                 patch.object(ws, "api", side_effect=local_api), \\
                 patch.object(ws, "client_command", side_effect=local_client_cmd), \\
                 patch.object(box, "exec_command", side_effect=local_exec_cmd), \\
                 patch.object(duplex_exec, "_command", side_effect=local_duplex_command):
                attach.run_live_studio(
                    box, ws_path, ws_data, conn, owning=False, no_open=True,
                    read_only={read_only!r}, send_only={send_only!r},
                    requested_session=s1 if {read_only or send_only!r} else None,
                )
    finally:
        srv.terminate()
        srv.wait(timeout=5)
        prov.shutdown()
"""


def _native_app_replies(native_origin: str, cookies: list, session: str) -> dict:
    """Ask the native origin, with its own cookie, for what the native app needs."""
    host, port = native_origin.split("//", 1)[1].rsplit(":", 1)
    cookie = "; ".join(
        f"{item['name']}={item['value']}" for item in cookies if item["domain"] == host
    )
    assert cookie, "The native origin issued no cookie"
    server = base64.urlsafe_b64encode(native_origin.encode()).rstrip(b"=").decode()
    root = f"/api/session/{session}"
    routes = [
        ("GET", path)
        for path in (
            "/",
            "/oc-box/studio/original-frame",
            "/oc-box/studio/original-bootstrap.mjs",
            "/api/info",
            "/api/event",
            "/api/project",
            root,
            root + "/message?limit=40&order=desc",
        )
    ] + [
        ("POST", path)
        for path in (
            "/",
            f"/server/{server}/session/{session}",
            root + "/prompt",
            root + "/model",
        )
    ]
    replies = {}
    for method, path in routes:
        body = b"{}" if method == "POST" else b""
        head = [
            f"{method} {path} HTTP/1.1",
            f"Host: {host}:{port}",
            f"Origin: {native_origin}",
            f"Cookie: {cookie}",
        ]
        if body:
            head += ["Content-Type: application/json", f"Content-Length: {len(body)}"]
        with socket.create_connection(("127.0.0.1", int(port)), timeout=30) as peer:
            peer.sendall("\r\n".join([*head, "", ""]).encode("ascii") + body)
            replies[f"{method} {path}"] = peer.recv(64)
    return replies


def _measure_terminal(page) -> dict:
    return page.evaluate(
        """() => {
          const term = document.getElementById("studio-terminal");
          const card = term.querySelector(".workspace-manager-card");
          const dock = term.querySelector(".workspace-manager-terminal-dock");
          const vp = term.querySelector(".workspace-manager-terminal-viewport");
          return {
            exactSizeAbsent: term.querySelector("details") === null,
            docScrollH: document.documentElement.scrollHeight,
            innerH: window.innerHeight,
            termScrollH: term.scrollHeight,
            termClientH: term.clientHeight,
            cardScrollH: card.scrollHeight,
            cardClientH: card.clientHeight,
            dockScrollH: dock.scrollHeight,
            dockClientH: dock.clientHeight,
            vpScrollH: vp.scrollHeight,
            vpClientH: vp.clientHeight,
            rows: vp.querySelectorAll(".workspace-manager-terminal-line").length,
            termNoVScroll: term.scrollHeight <= term.clientHeight + 1,
            cardNoVScroll: card.scrollHeight <= card.clientHeight + 1,
            docNoVScroll: document.documentElement.scrollHeight <= window.innerHeight + 1,
          };
        }"""
    )


def run_browser_smoke(
    opencode_bin: Path, browser_name: str, executable: Path | None, *,
    read_only=False, send_only=False,
) -> dict:
    from playwright.sync_api import TimeoutError as PlaywrightTimeoutError
    from playwright.sync_api import expect, sync_playwright

    restricted = read_only or send_only
    master, slave = pty.openpty()

    def preexec():
        os.setsid()
        fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

    # The fixture server and its clients must never reach this session's OpenCode state.
    env = {
        k: v
        for k, v in os.environ.items()
        if k != "OC_BOX_CONTAINER" and not k.startswith("OPENCODE")
    }
    proc = subprocess.Popen(
        [
            sys.executable,
            "-B",
            "-c",
            _child_script(str(opencode_bin), read_only=read_only, send_only=send_only),
        ],
        stdin=slave,
        stdout=slave,
        stderr=slave,
        env=env,
        preexec_fn=preexec,
        close_fds=True,
    )
    os.close(slave)

    out = bytearray()
    studio_url = None
    stop_pump = threading.Event()
    approved = [0]

    def pump_tty():
        buf = ""
        while not stop_pump.is_set():
            r, _, _ = select.select([master], [], [], 0.1)
            if not r:
                continue
            try:
                chunk = os.read(master, 4096)
            except OSError:
                break
            if not chunk:
                break
            out.extend(chunk)
            txt = chunk.decode("utf-8", errors="replace")
            buf = (buf + txt)[-2000:]
            if (
                "Type APPROVE and press Enter" in buf
                if restricted
                else "[y/N]" in buf or "Approve" in buf
            ):
                if approved[0] == 0:
                    approved[0] += 1
                    time.sleep(0.15)
                    try:
                        os.write(master, b"APPROVE\n" if restricted else b"y\n")
                    except OSError:
                        pass
                    buf = ""

    try:
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            r, _, _ = select.select([master], [], [], 0.1)
            if r:
                try:
                    chunk = os.read(master, 4096)
                except OSError:
                    break
                if chunk:
                    out.extend(chunk)
                    m = re.search(
                        r"http://manager\.[0-9a-f]+\.localhost:\d+/studio#[A-Za-z0-9_-]+",
                        out.decode("utf-8", errors="replace"),
                    )
                    if m:
                        studio_url = m.group(0)
                        break
        if not studio_url:
            raise AssertionError(
                f"Live Studio URL did not appear:\n{out.decode('utf-8', errors='replace')[-2000:]}"
            )
        native_version = re.search(rb"Native version: (2\.([0-9]+)\.[0-9]+)\r?\n", out)
        assert native_version, "Missing native OpenCode release in the fixture"
        expects_questions = int(native_version[2]) >= 6
        threading.Thread(target=pump_tty, daemon=True).start()

        page_errors: list[str] = []
        with sync_playwright() as pw:
            launch_kwargs: dict = {"headless": True}
            if executable is not None:
                launch_kwargs["executable_path"] = str(executable)
            if browser_name == "chromium":
                launch_kwargs["args"] = [
                    "--no-sandbox",
                    "--disable-gpu",
                    "--disable-dev-shm-usage",
                ]
                if executable is None:
                    launch_kwargs["channel"] = "chromium"
                browser = pw.chromium.launch(**launch_kwargs)
            elif browser_name == "firefox":
                launch_kwargs["firefox_user_prefs"] = {
                    "network.proxy.type": 0,
                }
                browser = pw.firefox.launch(**launch_kwargs)
            else:
                raise ValueError(f"Unsupported browser: {browser_name}")

            browser_version = browser.version
            try:
                context = browser.new_context(viewport={"width": 1600, "height": 900})
                page = context.new_page()
                page.on("pageerror", lambda err: page_errors.append(str(err)))
                if restricted:
                    page.goto(studio_url, wait_until="domcontentloaded", timeout=30_000)
                    approval = page.locator("#studio-approval-check")
                    expect(approval).to_be_visible(timeout=15_000)
                    expect(page.locator("#studio-chat")).to_be_hidden()
                    # The terminal approval can land after the first check.
                    chat = page.locator("#studio-chat")
                    deadline = time.monotonic() + 30
                    while not chat.is_visible():
                        assert time.monotonic() < deadline, "The read approval never arrived"
                        if approval.is_visible() and approval.is_enabled():
                            try:
                                approval.click(timeout=1_000)
                            except PlaywrightTimeoutError:
                                pass
                        page.wait_for_timeout(500)
                    transcript = page.locator("#workspace-studio-transcript")
                    expect(
                        transcript.get_by_text(
                            "**keep user literal** please review", exact=True
                        )
                    ).to_be_visible(timeout=15_000)
                    expect(
                        transcript.get_by_text("Unified Assessment", exact=False)
                    ).to_be_visible()
                    expect(
                        transcript.get_by_text("Message clipped.", exact=True)
                    ).to_be_visible()
                    expect(transcript.locator("time, a, script")).to_have_count(0)
                    expect(page.locator("#studio-factory")).to_have_count(0)
                    # Chat only: no view switcher and no native app, anywhere.
                    for selector in (
                        "#studio-open-chat",
                        "#studio-open-stock",
                        "#studio-view-status",
                        "iframe",
                    ):
                        expect(page.locator(selector)).to_have_count(0)
                    assert len(page.frames) == 1, [item.url for item in page.frames]
                    expect(page.locator("#studio-chat-choice")).to_be_hidden()
                    replies = _native_app_replies(
                        page.locator("#studio-frame").get_attribute("data-native-origin"),
                        context.cookies(),
                        page.locator("#studio-chat-choice").get_attribute("data-session"),
                    )
                    assert set(replies.values()) == {b""}, replies
                    if send_only:
                        page.locator("#workspace-studio-composer textarea").fill("BUTTON_SEND_PROBE")
                        page.locator("#workspace-studio-composer button.send").click()
                        # The page reads once after a Send; a slower reply needs Refresh.
                        reply = transcript.get_by_text("BUTTON_SEND_ACK_OK")
                        refresh = page.locator("#studio-refresh-chat")
                        deadline = time.monotonic() + 30
                        while not reply.is_visible() and time.monotonic() < deadline:
                            page.wait_for_timeout(1_000)
                            if not reply.is_visible() and refresh.is_enabled():
                                refresh.click()
                        expect(reply).to_be_visible()
                    else:
                        expect(page.locator("#workspace-studio-composer")).to_have_count(0)
                        page.locator("#studio-refresh-chat").click()
                        expect(page.locator("#studio-refresh-chat")).to_be_enabled()
                        expect(
                            transcript.get_by_text("Unified Assessment", exact=False)
                        ).to_be_visible()
                    # The conversation gets the free height, and a long transcript
                    # scrolls inside it.
                    layout = transcript.evaluate(
                        """el => ({ height: el.clientHeight, content: el.scrollHeight,
                          cardBottom: el.closest("section").getBoundingClientRect().bottom })"""
                    )
                    assert 400 <= layout["height"] < layout["content"], (
                        f"The restricted transcript does not fill its column: {layout}"
                    )
                    assert layout["cardBottom"] <= 900, layout
                    assert not page_errors, page_errors
                    # Only the gap between the columns resizes them.
                    column = page.locator("#studio-chat").bounding_box()
                    cursor = "document.querySelector('main').style.cursor"
                    page.mouse.move(
                        column["x"] + column["width"] / 2,
                        column["y"] + column["height"] / 2,
                    )
                    assert page.evaluate(cursor) == ""
                    page.mouse.move(
                        column["x"] + column["width"] + 8,
                        column["y"] + column["height"] / 2,
                    )
                    assert page.evaluate(cursor) == "col-resize"
                    assert not page_errors, page_errors
                    return {
                        "browser": browser_name,
                        "version": browser_version,
                        "native_version": native_version[1].decode("ascii"),
                        "restricted_completed_transcript": True,
                    }
                # Gate or drop replies only after the server handles the browser's
                # real signed requests, preserving native transport and Origin checks.
                page.add_init_script("""(() => {
                  const fetchNative = window.fetch.bind(window);
                  window.studioFixtureLostReceipt = { action: 0, count: 0 };
                  const transcript = window.studioFixtureHeldTranscript = {
                    armed: true, release: null, statusStampBeforeReply: null,
                  };
                  const rail = window.studioFixtureRail = {
                    armed: true, release: null, replies: 0,
                  };
                  const status = window.studioFixtureHeldStatus = {
                    armed: false, release: null, queued: false,
                  };
                  window.studioFixtureHistoryRequests = 0;
                  window.fetch = async (url, options) => {
                    const fixture = window.studioFixtureLostReceipt;
                    const opcode = url === `${location.origin}/oc-box/studio/chat`
                      ? options?.body?.[4] : undefined;
                    if (opcode === 19) window.studioFixtureHistoryRequests += 1;
                    const drop = fixture.action !== 0 && opcode === fixture.action;
                    const holdTranscript = opcode === 1 && transcript.armed;
                    const holdRail = opcode === 5 && rail.armed;
                    const holdStatus = opcode === 6 && status.armed;
                    const statusDuringHold = opcode === 6 && transcript.release !== null;
                    const sendDuringHold = opcode === 2 && status.release !== null;
                    const response = await fetchNative(url, options);
                    if (drop && response.ok) {
                      await response.arrayBuffer();
                      fixture.count += 1;
                      throw new TypeError("Synthetic lost Studio response");
                    }
                    if (holdTranscript && response.ok && transcript.armed) {
                      transcript.armed = false;
                      await new Promise(resolve => { transcript.release = resolve; });
                      transcript.release = null;
                    }
                    if (holdRail && response.ok && rail.armed) {
                      rail.armed = false;
                      await new Promise(resolve => { rail.release = resolve; });
                      rail.release = null;
                    }
                    if (opcode === 5 && response.ok) rail.replies += 1;
                    if (holdStatus && response.ok && status.armed) {
                      status.armed = false;
                      await new Promise(resolve => { status.release = resolve; });
                      status.release = null;
                    }
                    if (sendDuringHold && response.ok && status.release !== null) {
                      status.queued = (await response.clone().json()).status === "queued";
                    }
                    if (statusDuringHold && response.ok && transcript.release !== null &&
                        transcript.statusStampBeforeReply === null) {
                      transcript.statusStampBeforeReply = document.querySelector(
                        "#studio-live-status .studio-live-stamp"
                      )?.textContent ?? "";
                    }
                    return response;
                  };
                })();""")
                page.goto(studio_url, wait_until="domcontentloaded", timeout=30_000)

                # The first tab read must render independently of the transcript.
                rail = page.locator("#studio-sessions-rail")
                try:
                    page.wait_for_function(
                        """() => window.studioFixtureHeldTranscript.release !== null &&
                                 window.studioFixtureRail.release !== null""",
                        timeout=15_000,
                    )
                    expect(rail).to_have_attribute("aria-busy", "true")
                    expect(
                        rail.get_by_text("Checking tabs…", exact=True)
                    ).to_be_visible()
                    expect(rail.locator("button.studio-rail-item")).to_have_count(0)
                    page.evaluate("() => window.studioFixtureRail.release()")
                    expect(rail).to_have_attribute("aria-busy", "false")
                    assert page.evaluate(
                        "() => window.studioFixtureHeldTranscript.release !== null"
                    )
                finally:
                    page.evaluate("""() => {
                      window.studioFixtureRail.release?.();
                      window.studioFixtureHeldTranscript.release?.();
                    }""")

                recent_history = rail.locator("details.studio-rail-history")
                expect(recent_history).to_have_js_property("open", False)
                recent_history.locator("summary").click()
                expect(recent_history).to_have_js_property("open", True)

                # 1. Wait for initial unclipped Markdown transcript & sidebar
                page.wait_for_function(
                    """() => {
                      const tr = document.getElementById("workspace-studio-transcript")?.textContent || "";
                      const sb = document.getElementById("studio-session-sidebar")?.textContent || "";
                      return tr.includes("END_UNCLIPPED_SENTINEL_OK") && sb.includes("42.0k");
                    }""",
                    timeout=30_000,
                )

                # The default header has no view switcher and embeds no native app.
                for selector in (
                    "#studio-open-chat",
                    "#studio-open-stock",
                    "#studio-view-status",
                ):
                    assert page.locator(selector).count() == 0, selector
                assert page.locator("#studio-frame iframe").count() == 0

                # The Factory view replaces only the conversation pane, and the
                # Chat draft survives a visit. No coordinator runs here.
                factory_tab = page.locator("#studio-factory-tabs").get_by_role(
                    "button", name="Factory"
                )
                expect(factory_tab).to_be_visible(timeout=12_000)
                composer_input = page.locator("#workspace-studio-composer textarea")
                composer_input.fill("Keep this native-session draft")
                chat_session = page.locator("#studio-chat-choice").get_attribute(
                    "data-session"
                )
                factory_tab.click()
                expect(composer_input).to_be_hidden()
                expect(
                    page.locator("#studio-factory [data-orch-connection]")
                ).to_have_text("Not running", timeout=12_000)
                page.locator("#studio-factory-tabs").get_by_role(
                    "button", name="Chat"
                ).click()
                expect(composer_input).to_be_visible()
                expect(composer_input).to_have_value("Keep this native-session draft")
                expect(page.locator("#studio-chat-choice")).to_have_attribute(
                    "data-session", chat_session
                )
                composer_input.fill("")
                page.evaluate(
                    "Object.assign(window.studioFixtureLostReceipt, {action: 0, count: 0})"
                )

                queue = page.locator(".studio-queue")
                expect(queue.get_by_role("heading", name="3 queued")).to_be_visible(
                    timeout=12_000
                )
                unavailable = queue.get_by_text(
                    "Queue unavailable in Studio.", exact=False
                )
                page.evaluate("window.studioFixtureLostReceipt.action = 17")
                expect(unavailable).to_be_visible(timeout=12_000)
                page.evaluate(
                    "Object.assign(window.studioFixtureLostReceipt, {action: 0, count: 0})"
                )
                expect(unavailable).to_be_hidden(timeout=12_000)
                page.evaluate("window.studioFixtureHeldTranscript.armed = true")
                page.wait_for_function(
                    "() => window.studioFixtureHeldTranscript.release !== null",
                    timeout=12_000,
                )
                try:
                    undo_row = queue.locator(
                        "details", has_text="Undo this <queued> prompt"
                    )
                    undo_row.locator("summary").click()
                    editor = page.get_by_role("textbox", name="Message")
                    undo = undo_row.get_by_role("button", name="Undo to draft")
                    editor.fill("Keep my unsent draft")
                    expect(undo).to_be_disabled()
                    editor.fill("")
                    undo.click()
                    expect(editor).to_have_value(
                        "Undo this <queued> prompt", timeout=12_000
                    )
                    expect(
                        queue.get_by_role("heading", name="2 queued")
                    ).to_be_visible()
                    editor.fill("")

                    delete_row = queue.locator(
                        "details", has_text="Delete this queued prompt"
                    )
                    delete_row.locator("summary").click()
                    delete_row.get_by_role("button", name="Delete").click()
                    expect(
                        queue.get_by_role("heading", name="1 queued")
                    ).to_be_visible()

                    steer_row = queue.locator(
                        "details", has_text="Steer this queued prompt"
                    )
                    steer_row.locator("summary").click()
                    steer_row.get_by_role("button", name="Steer").click()
                    expect(queue).to_be_hidden(timeout=12_000)
                    assert page.evaluate(
                        "window.studioFixtureHeldTranscript.release !== null"
                    )
                finally:
                    page.evaluate("window.studioFixtureHeldTranscript.release?.()")
                expect(
                    page.get_by_text("QUEUE_STEER_ACK_OK", exact=True)
                ).to_be_visible(timeout=20_000)
                transcript_text = page.locator(
                    "#workspace-studio-transcript"
                ).inner_text()
                assert "Undo this <queued> prompt" not in transcript_text
                assert "Delete this queued prompt" not in transcript_text

                if expects_questions:
                    questions = page.get_by_role("region", name="Questions")
                    answer = questions.get_by_role("group", name="Browser answer")
                    answer.wait_for(state="visible", timeout=12_000)
                    assert not questions.get_by_text("Other session question").count()
                    answer.get_by_role("checkbox", name="Option A").check()
                    answer.get_by_role("textbox", name="Type your own answer").fill(
                        "typed answer"
                    )
                    submit = answer.locator("xpath=ancestor::form").get_by_role(
                        "button", name="Submit answers"
                    )
                    page.evaluate("window.studioFixtureLostReceipt.action = 1")
                    try:
                        expect(submit).to_be_disabled(timeout=20_000)
                    except AssertionError as error:
                        raise AssertionError(
                            f"Questions refresh did not suspend controls; lost receipts: {page.evaluate('window.studioFixtureLostReceipt.count')}"
                        ) from error
                    expect(
                        answer.get_by_role("textbox", name="Type your own answer")
                    ).to_have_value("typed answer")
                    assert page.evaluate("window.studioFixtureLostReceipt.count > 0")
                    page.evaluate("window.studioFixtureLostReceipt.action = 0")
                    expect(submit).to_be_enabled(timeout=12_000)
                    submit.click()
                    # The other native client cancels its form only after observing
                    # the exact answer; Studio must remove both cards without a reload.
                    questions.get_by_role(
                        "group", name="Native client dismissal"
                    ).wait_for(state="detached", timeout=15_000)
                    answer.wait_for(state="detached", timeout=15_000)
                    dismiss = questions.get_by_role("group", name="Browser dismissal")
                    dismiss.locator("xpath=ancestor::form").get_by_role(
                        "button", name="Dismiss"
                    ).click()
                    dismiss.wait_for(state="detached", timeout=15_000)

                    editor = page.get_by_role("textbox", name="Message")
                    editor.fill("NATIVE_QUESTION_PROBE")
                    editor.press("Enter")
                    native_question = questions.get_by_role(
                        "group", name="Timeline check"
                    )
                    native_question.get_by_role("radio", name="Option B").check(
                        timeout=20_000
                    )
                    native_question.locator("xpath=ancestor::form").get_by_role(
                        "button", name="Submit answers"
                    ).click()
                    saved_question = page.locator(
                        "#workspace-studio-transcript .studio-answered-questions"
                    )
                    expect(
                        saved_question.get_by_text("Which <fixture> value?", exact=True)
                    ).to_be_visible(timeout=20_000)
                    expect(
                        saved_question.get_by_text("Option B", exact=True)
                    ).to_be_visible()
                    expect(
                        page.get_by_text("NATIVE_QUESTION_COMPLETED_OK", exact=True)
                    ).to_be_visible(timeout=20_000)
                    # The card comes from native transcript data, so it remains when a
                    # fresh session snapshot replaces the entire browser transcript DOM.
                    for title in ("second studio tab", "web studio"):
                        page.locator(
                            "#studio-sessions-rail button.studio-rail-item",
                            has_text=title,
                        ).click()
                        marker = (
                            "SECOND_TAB_READY_OK"
                            if title == "second studio tab"
                            else "NATIVE_QUESTION_COMPLETED_OK"
                        )
                        expect(page.get_by_text(marker, exact=True)).to_be_visible(
                            timeout=20_000
                        )
                    expect(
                        saved_question.get_by_text("Option B", exact=True)
                    ).to_be_visible()

                md_check = page.evaluate(
                    """() => {
                      const tr = document.getElementById("workspace-studio-transcript");
                      const md = tr.querySelector(".studio-md");
                      const userP = tr.querySelector("article.message.you p");
                      return {
                        hasMd: !!md,
                        hasHeading: !!md?.querySelector("h5.studio-md-h3"),
                        hasPreCode: !!md?.querySelector("pre.studio-md-pre code"),
                        hasTable: !!md?.querySelector("table.studio-md-table"),
                        hasHr: !!md?.querySelector("hr.studio-md-hr"),
                        hasQuote: !!md?.querySelector("blockquote.studio-md-quote"),
                        linkHrefs: [...(md?.querySelectorAll("a") || [])].map(a => a.href),
                        xssFlag: !!window.__xss,
                        clippedCount: tr.querySelectorAll(".transcript-clipped").length,
                        hasSentinel: (tr.textContent || "").includes("END_UNCLIPPED_SENTINEL_OK"),
                        userLiteral: (userP?.textContent || "").includes("**keep user literal**"),
                        refreshHidden: document.getElementById("studio-refresh-chat")?.hidden === true,
                        railNavGone: document.querySelector(".studio-rail-nav") === null,
                        railTabsGone: document.querySelector(".studio-rail-tabs") === null,
                        studioMdW: Math.round(md.getBoundingClientRect().width),
                      };
                    }"""
                )
                assert (
                    md_check["hasMd"]
                    and md_check["hasHeading"]
                    and md_check["hasPreCode"]
                ), md_check
                assert (
                    md_check["hasTable"] and md_check["hasHr"] and md_check["hasQuote"]
                ), md_check
                assert md_check["linkHrefs"] == ["https://opencode.ai/"], md_check
                assert not md_check["xssFlag"] and md_check["clippedCount"] == 0, (
                    md_check
                )
                assert md_check["hasSentinel"] and md_check["userLiteral"], md_check
                assert (
                    md_check["refreshHidden"]
                    and md_check["railNavGone"]
                    and md_check["railTabsGone"]
                ), md_check

                # 3. Verify Chat focus fluid width > 1000px
                page.locator(
                    ".studio-layout-picker button", has_text="Chat focus"
                ).click()
                page.wait_for_timeout(150)
                focus_md_w = page.evaluate(
                    """() => Math.round(document.querySelector("#workspace-studio-transcript .studio-md").getBoundingClientRect().width)"""
                )
                assert focus_md_w > 1000, (
                    f"Expected fluid chat width >1000px, got {focus_md_w}"
                )

                # 4. Wait for live Chat auto-refresh (second turn injected in background)
                page.wait_for_function(
                    """() => (document.getElementById("workspace-studio-transcript")?.textContent || "").includes("AUTO_POLL_ARRIVED_OK")""",
                    timeout=30_000,
                )

                # 4b. Composer Shift+Enter newline + Enter key send + Send button click + PNG/text file attachment send!
                editor = page.locator("#workspace-studio-composer textarea")
                editor.click()
                editor.type("ENTER_SEND_PROBE line1")
                editor.press("Shift+Enter")
                editor.type("line2")
                assert "\n" in editor.input_value(), (
                    "Shift+Enter must insert a newline without sending"
                )
                editor.press("Enter")
                try:
                    page.wait_for_function(
                        """() => (document.getElementById("workspace-studio-transcript")?.textContent || "").includes("ENTER_SEND_ACK_OK")""",
                        timeout=30_000,
                    )
                except Exception as exc:
                    diag = page.evaluate(
                        """() => ({
                          val: document.querySelector("#workspace-studio-composer textarea")?.value,
                          status: document.querySelector("#workspace-studio-composer .composition-status")?.textContent,
                          chatNotice: document.getElementById("studio-chat-status")?.textContent,
                          btnDisabled: document.querySelector("#workspace-studio-composer button.send")?.disabled,
                        })"""
                    )
                    raise AssertionError(f"Enter send timed out: {diag}") from exc

                editor.click()
                editor.type("BUTTON_SEND_PROBE")
                page.locator("#workspace-studio-composer button.send").click()
                page.wait_for_function(
                    """() => (document.getElementById("workspace-studio-transcript")?.textContent || "").includes("BUTTON_SEND_ACK_OK")""",
                    timeout=30_000,
                )

                import struct as _struct
                import zlib as _zlib

                # Genuine >200 KiB valid PNG (>128 KiB Linux MAX_ARG_STRLEN &
                # >100k JS array-spread limit) + 40 KiB text file exercising both
                # browser concatBytes() HMAC signing and container api_post_stdin().
                def _png_chunk(tag: bytes, data: bytes) -> bytes:
                    return (
                        _struct.pack(">I", len(data))
                        + tag
                        + data
                        + _struct.pack(">I", _zlib.crc32(tag + data) & 0xFFFFFFFF)
                    )

                raw_scan = b"".join(
                    b"\x00" + bytes((x * 37 + y * 13) & 0xFF for x in range(256 * 3))
                    for y in range(280)
                )
                png_bytes = (
                    b"\x89PNG\r\n\x1a\n"
                    + _png_chunk(
                        b"IHDR", _struct.pack(">IIBBBBB", 256, 280, 8, 2, 0, 0, 0)
                    )
                    + _png_chunk(b"IDAT", _zlib.compress(raw_scan, level=0))
                    + _png_chunk(b"IEND", b"")
                )
                assert len(png_bytes) > 200_000, len(png_bytes)
                large_txt = (b"attached comparison row 0123456789abcdef\n") * 1024
                with page.expect_file_chooser() as fc_info:
                    page.locator(
                        "#workspace-studio-composer .studio-attach-btn"
                    ).click()
                fc_info.value.set_files(
                    [
                        {
                            "name": "large_shot.png",
                            "mimeType": "image/png",
                            "buffer": png_bytes,
                        },
                        {
                            "name": "notes.txt",
                            "mimeType": "text/plain",
                            "buffer": large_txt,
                        },
                    ]
                )
                page.wait_for_function(
                    """() => document.querySelectorAll("#workspace-studio-composer .studio-attach-chip").length === 2""",
                    timeout=10_000,
                )
                # Files must NOT auto-send before explicit user Send
                assert (
                    "ATTACH_SEND_ACK_OK"
                    not in page.locator("#workspace-studio-transcript").inner_text()
                )
                editor.click()
                editor.type("ATTACH_SEND_PROBE")
                page.locator("#workspace-studio-composer button.send").click()
                page.wait_for_function(
                    """() => {
                      const tr = document.getElementById("workspace-studio-transcript")?.textContent || "";
                      return tr.includes("ATTACH_SEND_ACK_OK") && tr.includes("large_shot.png") && tr.includes("notes.txt");
                    }""",
                    timeout=30_000,
                )
                # Upload progress bar must exist and reset to hidden after upload settles
                assert page.evaluate(
                    """() => {
                      const bar = document.querySelector("#workspace-studio-composer .studio-upload-bar");
                      return bar !== null && bar.hidden === true;
                    }"""
                )

                # 4c. Delayed LLM turn: verify live Thinking indicator appears while working,
                #     composer stays UNLOCKED and accepts & queues another message mid-flight,
                #     and thinking bar hides once both turns settle!
                editor.click()
                editor.type("SLOW_THINK_PROBE")
                editor.press("Enter")
                page.wait_for_function(
                    """() => {
                      const bar = document.getElementById("studio-thinking-bar");
                      const ta = document.querySelector("#workspace-studio-composer textarea");
                      const curTab = document.querySelector("#studio-sessions-rail button.studio-rail-item[aria-current='true']");
                      return bar !== null && bar.hidden === false && ta !== null && ta.disabled === false &&
                        curTab !== null && !curTab.classList.contains("is-talking") && !curTab.classList.contains("is-blink");
                    }""",
                    timeout=10_000,
                )
                editor.click()
                editor.type("QUEUED_WHILE_THINKING_PROBE")
                editor.press("Enter")
                page.wait_for_function(
                    """() => {
                      const tr = document.getElementById("workspace-studio-transcript")?.textContent || "";
                      const bar = document.getElementById("studio-thinking-bar");
                      return tr.includes("SLOW_THINK_ACK_OK") && tr.includes("QUEUED_WHILE_THINKING_ACK_OK") &&
                        bar !== null && bar.hidden === true;
                    }""",
                    timeout=35_000,
                )

                # 4d. First-click session switching: 1 click immediately highlights & focuses (no 2x click!)
                page.evaluate(
                    """() => {
                      window.__tab2Node = [...document.querySelectorAll("#studio-sessions-rail button.studio-rail-item")]
                        .find(b => (b.textContent || "").includes("second studio tab")) || null;
                    }"""
                )
                # 4d. First-click session switching + Option A per-session composer draft preservation
                editor.click()
                editor.type("UNSENT_TAB1_DRAFT")
                rail_replies = page.evaluate("() => window.studioFixtureRail.replies")
                page.wait_for_function(
                    "count => window.studioFixtureRail.replies > count",
                    arg=rail_replies,
                    timeout=12_000,
                )
                expect(
                    rail.locator('button.studio-rail-item[aria-current="true"]')
                ).to_contain_text("web studio")
                expect(editor).to_have_value("UNSENT_TAB1_DRAFT")
                second_tab = page.locator(
                    "#studio-sessions-rail button.studio-rail-item",
                    has_text="second studio tab",
                )

                page.evaluate(
                    "window.studioFixtureLostReceipt = { action: 4, count: 0 }"
                )
                second_tab.click()
                page.get_by_text(
                    "Session switch could not be confirmed.", exact=False
                ).wait_for(timeout=12_000)
                assert page.evaluate("window.studioFixtureLostReceipt.count === 1")
                assert page.locator(
                    "#workspace-studio-composer button.send"
                ).is_disabled()
                assert editor.input_value() == "UNSENT_TAB1_DRAFT"
                page.evaluate("window.studioFixtureLostReceipt.action = 0")
                second_tab.click()
                one_click_check = page.evaluate(
                    """() => {
                      const cur = [...document.querySelectorAll("#studio-sessions-rail button.studio-rail-item")]
                        .find(b => (b.textContent || "").includes("second studio tab")) || null;
                      return {
                        ariaCurrent: cur?.getAttribute("aria-current"),
                        sameNode: cur !== null && cur === window.__tab2Node,
                      };
                    }"""
                )
                assert one_click_check["ariaCurrent"] == "true", one_click_check
                page.wait_for_function(
                    """() => (document.getElementById("workspace-studio-transcript")?.textContent || "").includes("SECOND_TAB_READY_OK")""",
                    timeout=20_000,
                )
                assert editor.input_value() == "", editor.input_value()

                # Earlier messages are loaded on demand, even while the next
                # live transcript reply is waiting on its own request slot.
                timeline = page.locator("#workspace-studio-transcript")
                first_history = timeline.get_by_text(
                    "History fixture message 001", exact=True
                )
                older = timeline.get_by_role("button", name="Load earlier messages")
                expect(first_history).to_have_count(0)
                expect(older).to_be_enabled()
                page.evaluate("""() => {
                  const probe = window.studioFixtureHeldTranscript;
                  probe.armed = true;
                  probe.statusStampBeforeReply = null;
                }""")
                page.wait_for_function(
                    "() => window.studioFixtureHeldTranscript.release !== null",
                    timeout=12_000,
                )
                try:
                    page.evaluate("""async () => {
                      const timeline = document.getElementById("workspace-studio-transcript");
                      timeline.addEventListener("wheel", event => {
                        window.studioFixtureLastWheel = event.timeStamp;
                      }, { passive: true });
                      timeline.scrollTop = 0;
                      await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
                      const row = timeline.querySelector("article.message");
                      window.studioHistoryAnchor = { row, top: row.getBoundingClientRect().top };
                    }""")
                    assert page.evaluate("window.studioFixtureHistoryRequests === 0")
                    timeline.hover()
                    page.mouse.wheel(0, -600)
                    expect(
                        timeline.get_by_text("History fixture message 140", exact=True)
                    ).to_have_count(1, timeout=15_000)
                    expect(first_history).to_have_count(0)
                    assert page.evaluate("window.studioFixtureHistoryRequests === 1")
                    assert page.evaluate("""() => {
                      const anchor = window.studioHistoryAnchor;
                      return window.studioFixtureHeldTranscript.release !== null && anchor.row.isConnected &&
                        Math.abs(anchor.row.getBoundingClientRect().top - anchor.top) <= 4;
                    }"""), (
                        "Loading earlier history moved the reader's viewport or replaced the current rows"
                    )
                    page.evaluate("""async () => {
                      document.getElementById("workspace-studio-transcript").scrollTop = 0;
                      await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
                    }""")
                    assert page.evaluate("window.studioFixtureHistoryRequests === 1")
                    # The next wheel represents a new gesture, not wheel momentum.
                    page.wait_for_function(
                        "() => performance.now() - window.studioFixtureLastWheel >= 200"
                    )
                    page.mouse.wheel(0, -600)
                    expect(
                        timeline.get_by_text("History fixture message 040", exact=True)
                    ).to_have_count(1, timeout=15_000)
                    assert page.evaluate("window.studioFixtureHistoryRequests === 2")
                    older.click()
                    expect(first_history).to_have_count(1, timeout=15_000)
                finally:
                    page.evaluate("window.studioFixtureHeldTranscript.release?.()")
                editor.fill("HISTORY_LIVE_REFRESH_PROBE")
                editor.press("Enter")
                expect(
                    timeline.get_by_text("HISTORY_LIVE_REFRESH_ACK_OK", exact=True)
                ).to_be_visible(timeout=20_000)
                expect(first_history).to_have_count(1)

                page.locator(
                    "#studio-sessions-rail button.studio-rail-item",
                    has_text="web studio",
                ).click()
                one_click_back = page.evaluate(
                    """() => {
                      const cur = [...document.querySelectorAll("#studio-sessions-rail button.studio-rail-item")]
                        .find(b => (b.textContent || "").includes("web studio")) || null;
                      return cur?.getAttribute("aria-current");
                    }"""
                )
                assert one_click_back == "true", one_click_back
                page.wait_for_function(
                    """() => {
                      const el = document.getElementById("workspace-studio-transcript");
                      if (!el || !(el.textContent || "").includes("SLOW_THINK_ACK_OK")) return false;
                      const overflow = el.scrollHeight - el.clientHeight;
                      return overflow > 40 && el.scrollTop > 0 && (el.scrollHeight - el.scrollTop - el.clientHeight) <= 4;
                    }""",
                    timeout=20_000,
                )
                assert editor.input_value() == "UNSENT_TAB1_DRAFT", editor.input_value()
                expect(first_history).to_have_count(0)
                editor.fill("")

                # 5. Switch back to Studio -> verify Status, Settings, Logs, Storage + Measure usage!
                page.locator(".studio-layout-picker button", has_text="Studio").click()
                page.wait_for_function(
                    """() => document.querySelectorAll("#studio-live-status .studio-dash-card").length >= 6""",
                    timeout=15_000,
                )
                # Require a fresh visible Status sample from a request started
                # after the transcript response is already waiting at the gate.
                try:
                    page.evaluate(
                        "() => { Object.assign(window.studioFixtureHeldTranscript, { armed: true, statusStampBeforeReply: null }); }"
                    )
                    page.wait_for_function(
                        "() => window.studioFixtureHeldTranscript.release !== null",
                        timeout=15_000,
                    )
                    try:
                        page.wait_for_function(
                            """() => {
                              const probe = window.studioFixtureHeldTranscript;
                              const stamp = document.querySelector("#studio-live-status .studio-live-stamp");
                              return probe.release !== null && probe.statusStampBeforeReply !== null &&
                                !!stamp?.textContent && stamp.textContent !== probe.statusStampBeforeReply;
                            }""",
                            timeout=15_000,
                        )
                    except PlaywrightTimeoutError as exc:
                        raise AssertionError(
                            "Studio Status did not render a fresh sample while the transcript response was held"
                        ) from exc
                    expect(
                        page.locator("#studio-live-status .studio-live-stamp")
                    ).to_be_visible()
                finally:
                    page.evaluate("""() => {
                      const probe = window.studioFixtureHeldTranscript;
                      probe.armed = false;
                      probe.release?.();
                    }""")
                # The composer should be able to submit without waiting for a
                # background metrics reply to reach the inspector.
                try:
                    page.evaluate(
                        "() => { window.studioFixtureHeldStatus.armed = true; }"
                    )
                    page.wait_for_function(
                        "() => window.studioFixtureHeldStatus.release !== null",
                        timeout=15_000,
                    )
                    editor.fill("STATUS_HELD_SEND_PROBE")
                    expect(editor).to_have_value("STATUS_HELD_SEND_PROBE")
                    editor.press("Enter")
                    page.wait_for_function(
                        """() => window.studioFixtureHeldStatus.release !== null &&
                                  window.studioFixtureHeldStatus.queued""",
                        timeout=15_000,
                    )
                    expect(editor).to_have_value("")
                finally:
                    page.evaluate("""() => {
                      const probe = window.studioFixtureHeldStatus;
                      probe.armed = false;
                      probe.release?.();
                    }""")
                live_status = page.locator("#studio-live-status")
                live_status.get_by_role("button", name="Pause", exact=True).click()
                for card_id, unit, increased, decreased in (
                    ("ws-cpu", "0.5", "Quota: 4.75 cores", "Quota: 3.75 cores"),
                    ("ws-mem", "1 GiB", "/ 9.50 GiB", "/ 7.50 GiB"),
                    ("ws-limits", "512 PIDs", "Limit 4608", "Limit 3584"),
                ):
                    card = live_status.locator(f'[data-card-id="{card_id}"]')
                    plus = card.locator(".studio-stepper button", has_text=f"+ {unit}")
                    minus = card.locator(".studio-stepper button", has_text=f"− {unit}")
                    apply = card.locator("button.studio-apply-btn")
                    observed = card.locator(".studio-metric-row > span")
                    plus.click()
                    apply.click()
                    expect(observed).to_contain_text(increased)
                    minus.click()
                    minus.click()
                    apply.click()
                    expect(observed).to_contain_text(decreased)
                live_status.get_by_role("button", name="Resume", exact=True).click()
                # Verify Backup/Restore tab is removed in live Studio
                tab_labels = page.evaluate(
                    """() => [...document.querySelectorAll("#studio-approved-panels button")].map(b => b.textContent.trim())"""
                )
                assert all("Backup" not in t for t in tab_labels), tab_labels

                # Verify Settings loads cleanly on first click (never starved by pollers)
                page.locator(
                    "#studio-approved-panels button", has_text="Settings"
                ).click()
                page.wait_for_function(
                    """() => document.querySelectorAll("#studio-live-settings .studio-settings-card").length >= 4""",
                    timeout=15_000,
                )
                # Verify Logs refresh renders real history.pass phase metrics (inventory_ms, db_fastpath_hits)
                page.locator("#studio-approved-panels button", has_text="Logs").click()
                page.locator("#studio-status button", has_text="Refresh logs").click()
                page.wait_for_function(
                    """() => {
                      const t = document.getElementById("studio-status")?.textContent || "";
                      return t.includes("history.pass") && t.includes("inventory_ms=12") && t.includes("db_fastpath_hits=1");
                    }""",
                    timeout=20_000,
                )
                page.locator(
                    "#studio-approved-panels button", has_text="Storage"
                ).click()
                page.locator(
                    "#studio-status button", has_text="Refresh storage"
                ).click()
                page.wait_for_function(
                    """() => {
                      const t = document.getElementById("studio-status")?.textContent || "";
                      return t.includes("Snapshot returned.") || t.includes("Workspace snapshot could not be verified.");
                    }""",
                    timeout=20_000,
                )
                page.locator("#studio-status button", has_text="Measure usage").click()
                page.wait_for_function(
                    """() => {
                      const t = document.getElementById("studio-status")?.textContent || "";
                      return t.includes("Storage measurement returned.") || t.includes("Storage measurement could not be verified.");
                    }""",
                    timeout=20_000,
                )
                # Critical resilience check: Logs & Terminals MUST STILL WORK after a Storage/Measure error!
                page.locator("#studio-approved-panels button", has_text="Logs").click()
                page.locator("#studio-status button", has_text="Refresh logs").click()
                page.wait_for_function(
                    """() => {
                      const t = document.getElementById("studio-status")?.textContent || "";
                      return !t.includes("Workspace snapshot could not be verified.") && !t.includes("Reading workspace snapshot");
                    }""",
                    timeout=20_000,
                )
                page.locator(
                    "#studio-approved-panels button", has_text="Status"
                ).click()
                page.wait_for_function(
                    """() => document.querySelectorAll("#studio-live-status .studio-dash-card").length >= 6""",
                    timeout=15_000,
                )
                status_check = page.evaluate(
                    """() => {
                      const deck = document.querySelector("#studio-live-status .studio-status-deck");
                      const cards = [...deck.querySelectorAll(".studio-dash-card")].map(c => {
                        const r = c.getBoundingClientRect();
                        return { top: Math.round(r.top), w: Math.round(r.width), h: Math.round(r.height) };
                      });
                      const byRow = new Map();
                      for (const c of cards) {
                        const key = [...byRow.keys()].find(k => Math.abs(k - c.top) <= 4) ?? c.top;
                        if (!byRow.has(key)) byRow.set(key, []);
                        byRow.get(key).push(c);
                      }
                      const equalHeights = [...byRow.values()].every(row =>
                        row.every(c => Math.abs(c.h - row[0].h) <= 2)
                      );
                      return { count: cards.length, equalHeights, alignItems: getComputedStyle(deck).alignItems };
                    }"""
                )
                assert status_check["count"] >= 6 and status_check["equalHeights"], (
                    status_check
                )
                assert status_check["alignItems"] == "stretch", status_check

                # 6. Sidebar <-> Inspector toggle (zero duplication)
                page.locator("#studio-toggle-sidebar").click()
                page.wait_for_timeout(150)
                sb_right = page.evaluate(
                    """() => {
                      const sb = document.getElementById("studio-session-sidebar");
                      const rail = document.getElementById("studio-sessions-rail");
                      const chat = document.getElementById("studio-chat").getBoundingClientRect();
                      const sbr = sb.getBoundingClientRect();
                      return {
                        railHasSidebar: rail.contains(sb),
                        sbRightOfChat: sbr.left >= chat.right - 2,
                        inspectorHidden: getComputedStyle(document.getElementById("studio-inspector-head")).display === "none",
                        sidebarCountTotal: document.querySelectorAll("#studio-session-sidebar").length,
                      };
                    }"""
                )
                assert not sb_right["railHasSidebar"] and sb_right["sbRightOfChat"], (
                    sb_right
                )
                assert (
                    sb_right["inspectorHidden"] and sb_right["sidebarCountTotal"] == 1
                ), sb_right

                page.locator("#studio-toggle-inspector").click()
                page.wait_for_timeout(150)
                sb_back = page.evaluate(
                    """() => ({
                      railHasSidebar: document.getElementById("studio-sessions-rail").contains(document.getElementById("studio-session-sidebar")),
                      inspectorVisible: getComputedStyle(document.getElementById("studio-inspector-head")).display !== "none",
                    })"""
                )
                assert sb_back["railHasSidebar"] and sb_back["inspectorVisible"], (
                    sb_back
                )

                # 7. Terminals: attach, zero-scroll fit, Set exact size placement & dynamic resize
                page.locator(
                    "#studio-approved-panels button", has_text="Terminals"
                ).click()
                page.wait_for_timeout(200)
                page.locator(
                    "#studio-terminal button", has_text="Request terminal attachment"
                ).click()
                page.wait_for_function(
                    """() => (document.querySelector(".workspace-manager-terminal-viewport")?.textContent || "").includes("OC_BOX_TERM_READY")""",
                    timeout=30_000,
                )
                page.wait_for_timeout(500)
                term_1600 = _measure_terminal(page)

                page.set_viewport_size({"width": 1440, "height": 900})
                page.wait_for_timeout(450)
                term_1440 = _measure_terminal(page)

                # A status message must never resize the terminal: a resize
                # blanks the screen and keys typed meanwhile are lost.
                heights = page.evaluate(
                    """() => {
                      const term = document.getElementById("studio-terminal");
                      const dock = term.querySelector(".workspace-manager-terminal-dock");
                      const line = term.querySelector(".workspace-manager-terminal-action-status");
                      const shown = line.textContent;
                      const long = "Local resize and viewport confirmed; native size was not verified. ";
                      const result = ["", long, long.repeat(3)].map(text => {
                        line.textContent = text;
                        return dock.getBoundingClientRect().height;
                      });
                      line.textContent = shown;
                      return result;
                    }"""
                )
                assert len(set(heights)) == 1, (
                    "terminal height follows status",
                    heights,
                )

                for label, t in (
                    ("term_1600", term_1600),
                    ("term_1440", term_1440),
                ):
                    assert t["exactSizeAbsent"], (label, t)
                    assert (
                        t["termNoVScroll"] and t["cardNoVScroll"] and t["docNoVScroll"]
                    ), (label, t)

                # 8. Verify new Live Studio UX: OpenCode-only inline timestamps,
                #    vertical composer resizer drag/reset, slash popover + /rename
                #    + /settings inspector title + persistent dashboard prefs,
                #    lazy + new-chat draft & × close-tab.
                ts_check = page.evaluate(
                    """() => {
                      const tr = document.getElementById("workspace-studio-transcript");
                      const all = [...tr.querySelectorAll("article.message time.studio-msg-time")];
                      const user = [...tr.querySelectorAll("article.message.you time.studio-msg-time")];
                      const asst = [...tr.querySelectorAll("article.message:not(.you) time.studio-msg-time")];
                      const utcRe = /^\\d{4}-\\d{2}-\\d{2} \\d{2}:\\d{2}:\\d{2} \\+00:00$/;
                      const ta = document.querySelector("#workspace-studio-composer textarea");
                      ta?.focus();
                      return {
                        attr: tr.dataset.inlineTimestamps,
                        asst: asst.length,
                        user: user.length,
                        visible: all.every(el => getComputedStyle(el).display !== "none"),
                        allUtc: all.every(el => utcRe.test((el.textContent || "").trim())),
                        taOutline: ta ? getComputedStyle(ta).outlineStyle : "",
                      };
                    }"""
                )
                assert (
                    ts_check["attr"] == "true"
                    and ts_check["asst"] >= 1
                    and ts_check["user"] >= 1
                    and ts_check["visible"]
                    and ts_check["allUtc"]
                    and ts_check["taOutline"] == "none"
                ), ts_check

                # Clickable workspace file link opens pure-DOM preview modal & closes cleanly
                page.locator(
                    "#workspace-studio-transcript button.studio-file-link[data-file-path='src/oc_box/web_manager_studio.css']"
                ).first.click()
                page.wait_for_function(
                    """() => {
                      const m = document.getElementById("studio-file-preview-modal");
                      return m && !m.hidden && (m.textContent || "").includes("preview line 1");
                    }""",
                    timeout=15_000,
                )
                preview_modal = page.locator("#studio-file-preview-modal")
                expect(
                    preview_modal.locator(".studio-fp-note:not(.studio-fp-truncated)")
                ).to_contain_text("needs a desktop session")
                expect(
                    preview_modal.get_by_role("button", name="Open on Host")
                ).to_have_count(0)
                page.locator("#studio-file-preview-modal .studio-fp-close").click()
                page.wait_for_function(
                    """() => document.getElementById("studio-file-preview-modal")?.hidden === true""",
                    timeout=5_000,
                )

                h0 = page.evaluate(
                    """() => Math.round(document.querySelector("#workspace-studio-composer .compose").getBoundingClientRect().height)"""
                )
                div_box = page.locator("#studio-divider-composer").bounding_box()
                cx, cy = (
                    div_box["x"] + div_box["width"] / 2,
                    div_box["y"] + div_box["height"] / 2,
                )
                page.mouse.move(cx, cy)
                page.mouse.down()
                page.mouse.move(cx, cy - 100, steps=6)
                page.mouse.up()
                page.wait_for_timeout(120)
                h1 = page.evaluate(
                    """() => Math.round(document.querySelector("#workspace-studio-composer .compose").getBoundingClientRect().height)"""
                )
                assert h1 >= h0 + 60, (h0, h1)
                page.locator("#studio-divider-composer").dblclick()
                page.wait_for_timeout(100)
                h2 = page.evaluate(
                    """() => Math.round(document.querySelector("#workspace-studio-composer .compose").getBoundingClientRect().height)"""
                )
                assert h2 < h1 - 40, (h1, h2)

                page.locator("#studio-slash-trigger").click()
                page.wait_for_function(
                    """() => {
                      const p = document.getElementById("studio-slash-popover");
                      return p && !p.hidden && p.textContent.includes("/compact") && p.textContent.includes("/btw");
                    }""",
                    timeout=15_000,
                )
                # Char-by-char /btw Enter submission + Send spinning wheel until acknowledged!
                page.locator(".studio-slash-option", has_text="/btw").click()
                page.keyboard.type("BTW_ENTER_PROBE")
                page.keyboard.press("Enter")
                page.wait_for_function(
                    """() => {
                      const btn = document.querySelector("#workspace-studio-composer button.send");
                      return btn !== null && btn.classList.contains("is-sending") && btn.getAttribute("aria-busy") === "true";
                    }""",
                    timeout=10_000,
                )
                page.wait_for_function(
                    """() => {
                      const card = document.getElementById("studio-slash-card");
                      const btn = document.querySelector("#workspace-studio-composer button.send");
                      return card && !card.hidden && (card.textContent || "").includes("BTW_ENTER_ACK_OK") &&
                        btn && !btn.classList.contains("is-sending") && btn.getAttribute("aria-busy") === "false";
                    }""",
                    timeout=25_000,
                )
                page.locator("#studio-slash-card .studio-slash-card-close").click()

                editor.fill("/rename Smoke Renamed Chat")
                editor.press("Enter")
                page.wait_for_function(
                    """() => (document.getElementById("studio-conversation-title")?.textContent || "").includes("Smoke Renamed Chat")""",
                    timeout=15_000,
                )
                editor.fill("/settings")
                editor.press("Enter")
                page.wait_for_function(
                    """() => document.getElementById("studio-inspector-title")?.textContent === "Settings" && !!document.getElementById("studio-pref-web-inline-timestamps") && !!document.getElementById("studio-pref-web-session-blink")""",
                    timeout=15_000,
                )
                page.locator("#studio-pref-web-inline-timestamps").uncheck()
                page.wait_for_function(
                    """() => {
                      const t = document.querySelector("#workspace-studio-transcript time.studio-msg-time");
                      return t && getComputedStyle(t).display === "none";
                    }""",
                    timeout=10_000,
                )
                page.locator("#studio-pref-web-session-blink").uncheck()
                page.wait_for_function(
                    """() => document.getElementById("studio-sessions-rail")?.dataset?.sessionBlink === "false" """,
                    timeout=10_000,
                )
                page.locator("#studio-live-settings select").first.select_option(
                    "slate"
                )
                page.wait_for_function(
                    """() => document.documentElement.dataset.studioTheme === "slate" && (document.getElementById("studio-live-settings")?.textContent || "").includes("Saved dashboard preferences.")""",
                    timeout=15_000,
                )

                # Preference controls come from the host's list. Saving writes the
                # edits, and reopening Settings reads them back from the host.
                settings = page.locator("#studio-live-settings")
                factory = settings.get_by_label("Factory (/factory")
                file_open = settings.get_by_label("Host file open")
                save_preferences = settings.get_by_role(
                    "button", name="Save workspace preferences"
                )
                for value in ("true", "inherit"):
                    if value == "true":
                        factory.uncheck()
                    file_open.select_option(value)
                    save_preferences.click()
                    expect(save_preferences).to_be_enabled(timeout=15_000)
                    expect(settings).to_contain_text("Saved workspace preferences")
                    page.evaluate(
                        """() => { window.__settingsGrid = document.querySelector("#studio-live-settings .studio-settings-grid"); }"""
                    )
                    for panel in ("Status", "Settings"):
                        page.locator(
                            "#studio-approved-panels button", has_text=panel
                        ).click()
                    page.wait_for_function(
                        """() => { const grid = document.querySelector("#studio-live-settings .studio-settings-grid"); return grid && grid !== window.__settingsGrid; }""",
                        timeout=15_000,
                    )
                    expect(factory).not_to_be_checked()
                    expect(file_open).to_have_value(value)
                expect(settings).to_contain_text(
                    "A deliberately hostile container can give a false answer"
                )

                # Eager + creates a real new ses... session immediately and switches to it;
                # closing that active tab via × sends close_tab and returns cleanly!
                prev_sid = page.evaluate(
                    """() => document.getElementById("studio-chat-choice")?.dataset?.session || "" """
                )
                page.locator("#studio-rail-new-chat").click()
                page.wait_for_function(
                    """(prev) => {
                      const cur = document.getElementById("studio-chat-choice")?.dataset?.session || "";
                      const activeBtn = document.querySelector("#studio-sessions-rail button.studio-rail-item[aria-current='true']");
                      return cur.startsWith("ses") && cur !== prev && activeBtn?.dataset?.sessionId === cur;
                    }""",
                    arg=prev_sid,
                    timeout=20_000,
                )
                new_sid = page.evaluate(
                    """() => document.getElementById("studio-chat-choice")?.dataset?.session || "" """
                )
                assert new_sid.startswith("ses") and new_sid != prev_sid, (
                    prev_sid,
                    new_sid,
                )
                page.locator(
                    f"#studio-sessions-rail .studio-rail-row:has(button[data-session-id='{new_sid}']) .studio-rail-close"
                ).click()
                page.wait_for_function(
                    """(closed) => {
                      const cur = document.getElementById("studio-chat-choice")?.dataset?.session || "";
                      return cur.startsWith("ses") && cur !== closed &&
                        !document.querySelector(`#studio-sessions-rail button[data-session-id="${closed}"]`);
                    }""",
                    arg=new_sid,
                    timeout=20_000,
                )

                assert page_errors == [], f"Uncaught browser page errors: {page_errors}"

                return {
                    "browser": browser_name,
                    "version": browser_version,
                    "native_version": native_version[1].decode("ascii"),
                    "workspace_root_fallback": True,
                    "scroll_loads_earlier_messages": True,
                    "live_limits_increase_and_decrease": True,
                    "questions_checked": expects_questions,
                    "original_view_absent": True,
                    "factory_view_keeps_chat_draft": True,
                    "focus_md_w": focus_md_w,
                    "status_cards": status_check["count"],
                    "status_refresh_while_transcript_held": True,
                    "send_while_status_held": True,
                    "term_rows_1600": term_1600["rows"],
                    "term_rows_1440": term_1440["rows"],
                    "page_errors": page_errors,
                }
            finally:
                browser.close()
    finally:
        stop_pump.set()
        try:
            os.write(master, b"\n")
        except OSError:
            pass
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        os.close(master)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--opencode",
        type=Path,
        default=Path(shutil.which("opencode") or "/opt/oc-box/runtime/bin/opencode"),
        help="Path to unmodified OpenCode 2.x executable.",
    )
    parser.add_argument(
        "--browser",
        choices=("chromium", "firefox"),
        required=True,
        help="Browser engine to verify.",
    )
    parser.add_argument(
        "--executable",
        type=Path,
        default=None,
        help="Optional explicit browser executable path.",
    )
    parser.add_argument(
        "--read-only",
        action="store_true",
        help="Check the scoped read-only transcript.",
    )
    parser.add_argument(
        "--send-only",
        action="store_true",
        help="Check the scoped transcript and one Send.",
    )
    args = parser.parse_args()
    if args.read_only and args.send_only:
        parser.error("--read-only and --send-only cannot be combined")
    opencode_bin = args.opencode.resolve(strict=True)
    executable = args.executable.resolve(strict=True) if args.executable else None
    summary = run_browser_smoke(
        opencode_bin, args.browser, executable,
        read_only=args.read_only, send_only=args.send_only,
    )
    print("PASS:", json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

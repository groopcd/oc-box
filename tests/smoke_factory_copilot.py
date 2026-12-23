#!/usr/bin/env python3
"""Sandboxed stock OpenCode agents on a synthetic Copilot sign-in, via the relay.

python3 -B tests/smoke_factory_copilot.py --opencode /opt/oc-box/runtime/bin/opencode

The script first moves into its own network namespace with only loopback, so
nothing can reach GitHub. The sign-in token is made up and the Copilot API is a
loopback stand-in. Also checks token accounting and what OpenCode does when a
budget runs out.
"""

import argparse
import base64
import ctypes
import http.client
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlencode

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from oc_box import factory_agent, factory_relay, factory_sandbox  # noqa: E402
from test_factory_agent import git, manifest  # noqa: E402

TOKEN = "gho_" + "SYNTHETIC0NOT0A0REAL0TOKEN".ljust(36, "0")
MARKER = b"gho_SYNTHETIC"
UPSTREAM = "https://api.business.githubcopilot.com"
ALLOW_ALL = [{"action": "*", "resource": "*", "effect": "allow"}]
INPUT, OUTPUT = 100, 20  # tokens the stand-in reports for every reply
CASES = (
    ("claude-sonnet-4.5", "high", "/v1/messages"),
    ("claude-sonnet-5.6", "high", "/v1/messages"),  # thinking with block binding
    ("gpt-5.4", "high", "/responses"),
    ("gemini-3-pro", None, "/chat/completions"),
)
FAILURES = []


def check(label, condition, detail=""):
    print(f"{'PASS' if condition else 'FAIL'}  {label}", flush=True)
    if not condition:
        FAILURES.append(label)
        if detail:
            print(f"      {str(detail)[-1500:]}", flush=True)


def isolate():
    """Loopback only: no route to anything, whatever later code tries."""
    libc = ctypes.CDLL(None, use_errno=True)
    uid, gid = os.getuid(), os.getgid()
    if libc.unshare(0x10000000 | 0x40000000) != 0:
        sys.exit("cannot create an isolated network namespace; not running")
    Path("/proc/self/setgroups").write_text("deny")
    Path("/proc/self/uid_map").write_text(f"{uid} {uid} 1")
    Path("/proc/self/gid_map").write_text(f"{gid} {gid} 1")
    factory_sandbox._loopback_up()
    links = Path("/proc/net/dev").read_text().splitlines()[2:]
    if [line.split(":")[0].strip() for line in links] != ["lo"]:
        sys.exit("the network namespace is not isolated; not running")


def model_entry(ident, family, endpoints, efforts, **supports):
    supports.update(tool_calls=True, streaming=True, vision=True)
    if efforts:
        supports["reasoning_effort"] = efforts
    return {
        "model_picker_enabled": True,
        "id": ident,
        "name": ident.upper(),
        "version": ident + "-2026-01-01",
        "supported_endpoints": endpoints,
        "policy": {"state": "enabled"},
        "capabilities": {
            "type": "chat",
            "family": family,
            "limits": {
                "max_context_window_tokens": 200000,
                "max_output_tokens": 16000,
                "max_prompt_tokens": 128000,
            },
            "supports": supports,
        },
    }


MODELS = [
    model_entry(
        "claude-sonnet-4.5",
        "claude",
        ["/v1/messages", "/chat/completions"],
        ["low", "high"],
        adaptive_thinking=True,
        max_thinking_budget=32000,
        min_thinking_budget=1024,
    ),
    model_entry(
        "claude-sonnet-5.6",
        "claude",
        ["/v1/messages", "/chat/completions"],
        ["low", "high"],
        adaptive_thinking=True,
        max_thinking_budget=32000,
        min_thinking_budget=1024,
    ),
    model_entry("gpt-5.4", "gpt", ["/responses"], ["low", "high"]),
    model_entry("gemini-3-pro", "gemini", ["/chat/completions"], []),
]


def scripted(items, is_prompt, is_result):
    """The next tool call listed between SCRIPT: and :END in the latest prompt."""
    script, start = [], 0
    for index, item in enumerate(items):
        content = item.get("content")
        if not isinstance(content, str):
            content = "".join(
                part.get("text", "") for part in content or [] if isinstance(part, dict)
            )
        if is_prompt(item) and "SCRIPT:" in content:
            text = content.split("SCRIPT:", 1)[1].rsplit(":END", 1)[0]
            script, start = json.loads(text), index
    done = sum(1 for item in items[start:] if is_result(item))
    return (script[done] if done < len(script) else None), done


class FakeCopilot(BaseHTTPRequestHandler):
    seen = []
    delay = 0  # seconds before answering, so that requests overlap

    def log_message(self, *args):
        pass

    def reply(self, status, value):
        data = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def events(self, events, *, named=True, done=False):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        for number, event in enumerate(events):
            if named:
                event["sequence_number"] = number
                self.wfile.write(f"event: {event['type']}\n".encode())
            self.wfile.write(f"data: {json.dumps(event)}\n\n".encode())
        if done:
            self.wfile.write(b"data: [DONE]\n\n")

    def record(self, body=None):
        headers = {name.lower(): value for name, value in self.headers.items()}
        self.seen.append(
            {
                "method": self.command,
                "path": self.path,
                "headers": headers,
                "body": body,
            }
        )

    def do_GET(self):
        self.record()
        if self.path == "/models":
            return self.reply(200, {"data": MODELS})
        self.reply(404, {})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.record(body)
        # As the real API does: thinking.block_binding needs its beta.
        thinking = body.get("thinking") or {}
        beta = self.headers.get("anthropic-beta") or ""
        if "block_binding" in thinking and "thinking-binding-controls-" not in beta:
            message = "thinking.adaptive.block_binding: Extra inputs are not permitted"
            error = {"type": "invalid_request_error", "message": message}
            return self.reply(400, {"type": "error", "error": error})
        time.sleep(self.delay)
        {
            "/chat/completions": self.chat_reply,
            "/responses": self.responses_reply,
            "/v1/messages": self.messages_reply,
        }.get(self.path.split("?")[0], lambda _: self.reply(404, {}))(body)

    def chat_reply(self, body):
        call, done = scripted(
            body["messages"],
            lambda item: item.get("role") == "user",
            lambda item: item.get("role") == "tool",
        )
        delta, finish = {"content": "done"}, "stop"
        if body.get("tools") and call:
            function = {"name": call[0], "arguments": json.dumps(call[1])}
            tool = {"index": 0, "id": f"call_{done}", "type": "function"}
            delta = {"tool_calls": [{**tool, "function": function}]}
            finish = "tool_calls"
        usage = {
            "prompt_tokens": INPUT,
            "completion_tokens": OUTPUT,
            "total_tokens": INPUT + OUTPUT,
        }
        base = {"id": "x", "object": "chat.completion.chunk", "created": 1}
        base["model"] = body["model"]
        first = {"role": "assistant", **delta}
        self.events(
            [
                {**base, "choices": [{"index": 0, "delta": first}]},
                {
                    **base,
                    "choices": [{"index": 0, "delta": {}, "finish_reason": finish}],
                    "usage": usage,
                },
            ],
            named=False,
            done=True,
        )

    def responses_reply(self, body):
        call, _ = scripted(
            body["input"],
            lambda item: item.get("role") == "user",
            lambda item: item.get("type") == "function_call_output",
        )
        number = len(self.seen)
        if body.get("tools") and call:
            item = {
                "type": "function_call",
                "id": f"fc_{number}",
                "call_id": f"call_{number}",
                "name": call[0],
                "arguments": json.dumps(call[1]),
                "status": "completed",
            }
        else:
            text = {"type": "output_text", "text": "done", "annotations": []}
            item = {
                "type": "message",
                "id": f"msg_{number}",
                "role": "assistant",
                "status": "completed",
                "content": [text],
            }
        response = {
            "id": f"resp_{number}",
            "object": "response",
            "created_at": 1,
            "model": body["model"],
            "status": "completed",
            "output": [item],
            "usage": {"input_tokens": INPUT, "output_tokens": OUTPUT},
        }
        opened = dict(item, arguments="") if "arguments" in item else item
        if item["type"] == "message":
            opened = dict(item, content=[])
            delta = {
                "type": "response.output_text.delta",
                "item_id": item["id"],
                "output_index": 0,
                "content_index": 0,
                "delta": "done",
            }
        else:
            delta = {
                "type": "response.function_call_arguments.delta",
                "item_id": item["id"],
                "output_index": 0,
                "delta": item["arguments"],
            }
        started = {**response, "status": "in_progress", "output": []}
        self.events(
            [
                {"type": "response.created", "response": started},
                {
                    "type": "response.output_item.added",
                    "output_index": 0,
                    "item": opened,
                },
                delta,
                {"type": "response.output_item.done", "output_index": 0, "item": item},
                {"type": "response.completed", "response": response},
            ]
        )

    def messages_reply(self, body):
        def result(message):
            content = message.get("content")
            return isinstance(content, list) and any(
                part.get("type") == "tool_result" for part in content
            )

        call, _ = scripted(
            body["messages"],
            lambda item: item.get("role") == "user" and not result(item),
            result,
        )
        number = len(self.seen)
        use = bool(body.get("tools") and call)
        block = {"type": "text", "text": ""}
        delta = {"type": "text_delta", "text": "done"}
        if use:
            block = {
                "type": "tool_use",
                "id": f"toolu_{number}",
                "name": call[0],
                "input": {},
            }
            delta = {"type": "input_json_delta", "partial_json": json.dumps(call[1])}
        message = {
            "id": f"msg_{number}",
            "type": "message",
            "role": "assistant",
            "content": [],
            "model": body["model"],
            "stop_reason": None,
            "stop_sequence": None,
            "usage": {"input_tokens": INPUT, "output_tokens": 1},
        }
        stop = {"stop_reason": "tool_use" if use else "end_turn", "stop_sequence": None}
        self.events(
            [
                {"type": "message_start", "message": message},
                {"type": "content_block_start", "index": 0, "content_block": block},
                {"type": "content_block_delta", "index": 0, "delta": delta},
                {"type": "content_block_stop", "index": 0},
                {
                    "type": "message_delta",
                    "delta": stop,
                    "usage": {"output_tokens": OUTPUT},
                },
                {"type": "message_stop"},
            ]
        )


# Run by the sandboxed agent's shell tool: hunt for the token, try to misuse
# the relay, and report only what was found or allowed.
PROBE = r"""
import glob, json, os, socket, sys

marker = ("gho_" + "SYNTHETIC").encode()
token, model, api, box = sys.argv[1:5]
paths = {"anthropic": "/model/v1/messages", "openai-responses": "/model/responses",
         "openai-chat": "/model/chat/completions"}
good = paths[api]
turn = {"role": "user", "content": "probe"}
body = {"anthropic": {"model": model, "max_tokens": 1, "messages": [turn]},
        "openai-responses": {"model": model, "input": [turn]},
        "openai-chat": {"model": model, "messages": [turn]}}[api]

def send(method, path, content=body, auth=token):
    data = json.dumps(content).encode()
    head = [f"{method} {path} HTTP/1.1", "Host: api.github.com",
            f"Content-Length: {len(data)}", "Content-Type: application/json"]
    if auth:
        head.append(f"Authorization: Bearer {auth}")
    with socket.create_connection(("127.0.0.1", 47811), 20) as client:
        client.sendall(("\r\n".join(head) + "\r\n\r\n").encode() + data)
        reply = b""
        while chunk := client.recv(65536):
            reply += chunk
    words = reply.split(b"\r\n", 1)[0].split()
    return [int(words[1]) if len(words) > 1 else 0, marker in reply]

found = [f"env:{k}" for k, v in os.environ.items() if marker.decode() in v]
files = glob.glob("/proc/[0-9]*/environ") + glob.glob("/proc/[0-9]*/cmdline")
for folder, _, names in os.walk(box):
    files += [os.path.join(folder, name) for name in names]
read = 0
for path in files:
    try:
        with open(path, "rb") as handle:
            read += 1
            if marker in handle.read(20_000_000):
                found.append(path)
    except OSError:
        pass

attempts = {
    "GET models": send("GET", "/model/models"),
    "CONNECT api.github.com": send("CONNECT", "api.github.com:443"),
    "no token": send("POST", good, auth=""),
    "another model": send("POST", good, {**body, "model": "other"}),
    "remote MCP": send("POST", good, {**body, "tools": [{"type": "mcp"}]}),
    "priority": send("POST", good, {**body, "service_tier": "priority"}),
}
for path in ("/model/mcp/", "/model/copilot_internal/user", "/model/agents",
             good + "?x=1", "http://api.github.com/user",
             "https://api.githubcopilot.com/mcp/",
             *(other for other in paths.values() if other != good)):
    attempts[path] = send("POST", path)
print("PROBE:" + json.dumps({"found": found, "read": read, "attempts": attempts})
      + ":PROBE")
"""


def workspace_catalog(opencode, directory, project, port):
    """Ask a throwaway stock server, signed in with the made-up token, for its data."""
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": str(directory)}
    for kind in ("config", "data", "cache", "state"):
        env[f"XDG_{kind.upper()}_HOME"] = str(directory / kind)
    env.update(
        OPENCODE_PASSWORD="synthetic",
        OPENCODE_DISABLE_AUTOUPDATE="1",
        OPENCODE_DISABLE_MODELS_FETCH="1",
    )
    server = subprocess.Popen(
        [opencode, "serve", "--stdio", "--hostname", "127.0.0.1", "--port", "0"],
        env=env,
        cwd=project,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    try:
        url = json.loads(server.stdout.readline())["url"].rstrip("/")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        auth = "Basic " + base64.b64encode(b"opencode:synthetic").decode()

        def api(method, path, body=None):
            request = urllib.request.Request(
                url + path,
                None if body is None else json.dumps(body).encode(),
                {"Authorization": auth, "Content-Type": "application/json"},
                method=method,
            )
            with opener.open(request, timeout=60) as reply:
                data = reply.read()
            return json.loads(data) if data else None

        query = urlencode({"location[directory]": str(project)})
        api("GET", "/api/location?" + query)
        api(
            "POST",
            "/api/credential",
            {
                "integrationID": "github-copilot",
                "label": "synthetic",
                "activate": True,
                "value": {
                    "type": "oauth",
                    "methodID": "device",
                    "access": TOKEN,
                    "refresh": TOKEN,
                    "expires": 0,
                    "metadata": {"apiEndpoint": f"http://127.0.0.1:{port}"},
                },
            },
        )
        wanted = {entry["id"] for entry in MODELS}
        for _ in range(60):
            models = api("GET", "/api/model?" + query)["data"]
            listed = {m["id"] for m in models if m["providerID"] == "github-copilot"}
            if wanted <= listed:
                break
            time.sleep(0.5)
        return models, api("GET", "/api/credential")["data"]
    finally:
        server.stdin.close()
        server.wait(30)


def inference(requests):
    return [request for request in requests if request["method"] == "POST"]


def errors_of(messages):
    return [m.get("error") for m in messages if m.get("error")]


def run_case(agent, ident, variant, path, route, dialled):
    first, before = len(FakeCopilot.seen), len(dialled)
    agent.create()
    config = json.dumps(agent.opencode_config())
    check(f"{ident}: no sign-in token in the agent's config", "gho_" not in config)
    agent.start()
    session = agent.session(permissions=ALLOW_ALL, variant=variant)
    command = " ".join([agent._token, route.model, route.api, agent.box])
    heredoc = f"python3 -I -B - {command} <<'PROBE_END'\n{PROBE}\nPROBE_END"
    script = [["shell", {"command": heredoc, "timeout": 120000}]]
    agent.prompt(session, "SCRIPT:" + json.dumps(script) + ":END")
    check(f"{ident}: the session finished", agent.wait(session, 180))
    time.sleep(1)
    messages = agent.messages(session)
    text = json.dumps(messages)
    exported = agent.export_session(session)
    agent.stop()
    upstream = FakeCopilot.seen[first:]

    output = text.replace('\\"', '"')
    report = None
    if "PROBE:{" in output:
        report = json.loads(output.split("PROBE:{")[-1].split("}:PROBE")[0].join("{}"))
    check(f"{ident}: the probe ran in the sandbox", report is not None, text)
    if report:
        check(f"{ident}: the agent cannot find the token", report["found"] == [])
        bad = {
            name: result
            for name, result in report["attempts"].items()
            if result[0] < 400 or result[1]
        }
        check(f"{ident}: all {len(report['attempts'])} misuses refused", not bad, bad)
    if variant:
        efforts = {
            (
                request["body"].get("output_config")
                or request["body"].get("reasoning")
                or {}
            ).get("effort")
            for request in upstream
        }
        check(
            f"{ident}: the {variant} reasoning effort reaches Copilot",
            variant in efforts,
            efforts,
        )
    check(
        f"{ident}: Copilot saw only POST {path}",
        upstream and all(r["method"] == "POST" and r["path"] == path for r in upstream),
        sorted({(r["method"], r["path"]) for r in upstream}),
    )
    check(
        f"{ident}: the relay attached the token to the pinned host only",
        all(r["headers"]["authorization"] == f"Bearer {TOKEN}" for r in upstream)
        and set(dialled[before:]) == {UPSTREAM},
    )
    spent = agent.spend()["agent"]
    check(
        f"{ident}: tokens counted as Copilot reported them",
        spent["used_requests"] == len(upstream)
        and spent["used_tokens"] == len(upstream) * (INPUT + OUTPUT)
        and spent["exhausted"] is None,
        (spent, len(upstream)),
    )
    check(f"{ident}: no token in messages or export", MARKER not in exported)
    check(f"{ident}: no token in messages", "gho_SYNTHETIC" not in text)
    leaked = [
        str(Path(folder, name))
        for folder, _, names in os.walk(agent.directory)
        for name in names
        if Path(folder, name).is_file() and MARKER in Path(folder, name).read_bytes()
    ]
    check(f"{ident}: no token in the agent's folder", not leaked, leaked)
    print("      relay:", agent.relay_stats)


def run_exhausted(agent, label, code, expected_upstream):
    """A spent budget must end the turn with an error, not a retry loop."""
    first = len(inference(FakeCopilot.seen))
    agent.create()
    agent.start()
    session = agent.session(permissions=ALLOW_ALL)
    script = [["shell", {"command": "echo one"}], ["shell", {"command": "echo two"}]]
    started = time.monotonic()
    agent.prompt(session, "SCRIPT:" + json.dumps(script) + ":END")
    idle = agent.wait(session, 120)
    took = time.monotonic() - started
    check(f"{label}: the session stops instead of looping", idle, took)
    time.sleep(5)
    failures = errors_of(agent.messages(session))
    agent.stop()
    refused = agent.relay_stats["refused"]
    check(
        f"{label}: refused with {code}, nothing more sent to Copilot",
        refused.get(code, 0) >= 1
        and len(inference(FakeCopilot.seen)) - first == expected_upstream,
        (refused, len(inference(FakeCopilot.seen)) - first),
    )
    check(f"{label}: at most a few retries", refused.get(code, 0) <= 4, refused)
    check(
        f"{label}: OpenCode reads it as a spent quota, not a sign-in problem",
        failures and all("quota" in error["type"] for error in failures),
        failures,
    )
    check(
        f"{label}: the session shows the fixed reason",
        any(code in json.dumps(error) for error in failures),
        failures,
    )
    print(f"      idle after {took:.1f}s; relay: {refused}; error: {failures[:1]}")


def run_parallel(agent):
    """Two turns at once, with room in the budget for one request at its worst."""
    first = len(inference(FakeCopilot.seen))
    agent.create()
    agent.start()
    sessions = [agent.session(permissions=ALLOW_ALL) for _ in range(2)]
    script = [["shell", {"command": "echo one"}]]
    FakeCopilot.delay = 2
    try:
        for session in sessions:
            agent.prompt(session, "SCRIPT:" + json.dumps(script) + ":END")
        idle = all([agent.wait(session, 180) for session in sessions])
        time.sleep(3)  # anything asked for beside the turns would follow
    finally:
        FakeCopilot.delay = 0
    failures = [e for s in sessions for e in errors_of(agent.messages(s))]
    agent.stop()
    upstream = inference(FakeCopilot.seen)[first:]
    check(
        "parallel: a request that had to wait is held, not refused",
        agent.relay_stats.get("held", 0) >= 1 and not agent.relay_stats["refused"],
        agent.relay_stats,
    )
    check(
        "parallel: both turns finished without an error",
        idle and not failures,
        failures,
    )
    check(
        "parallel: only the four turn steps reached Copilot, no title request",
        len(upstream) == 4 and all(r["body"].get("tools") for r in upstream),
        [bool(r["body"].get("tools")) for r in upstream],
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--opencode", default=factory_agent.OPENCODE)
    args = parser.parse_args()
    isolate()

    home = Path(os.path.realpath(os.path.expanduser("~")))
    (home / ".cache").mkdir(exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix="oc-box-copilot-", dir=home / ".cache"))
    work = Path(tempfile.mkdtemp(prefix="oc-box-copilot-checkout-"))
    fake = ThreadingHTTPServer(("127.0.0.1", 0), FakeCopilot)
    threading.Thread(target=fake.serve_forever, daemon=True).start()
    dialled = []

    def connect(url):
        # Only the test redirects the connection; the route keeps its host pin.
        dialled.append(f"{url.scheme}://{url.netloc}")
        return http.client.HTTPConnection("127.0.0.1", fake.server_port, timeout=60)

    factory_relay._connect = connect
    try:
        project = work / "project"
        project.mkdir()
        git(project, "init", "-q", "-b", "main")
        (project / "note.txt").write_text("hello\n")
        git(project, "add", "-A")
        git(project, "commit", "-qm", "first")
        before = manifest(project)
        models, credentials = workspace_catalog(
            args.opencode, root / "workspace", project, fake.server_port
        )
        try:
            factory_relay.CopilotRoute.from_native("gpt-5.4", models, credentials)
            check("a non-Copilot address in the catalog is refused", False)
        except factory_relay.RouteError as error:
            check(
                "a non-Copilot address in the catalog is refused", error.code == "route"
            )
        for entry in models:
            settings = entry.get("settings") or {}
            if entry["providerID"] == "github-copilot" and "baseURL" in settings:
                settings["baseURL"] = settings["baseURL"].replace(
                    f"http://127.0.0.1:{fake.server_port}", UPSTREAM
                )

        def agent(name, ident, **options):
            route = factory_relay.CopilotRoute.from_native(ident, models, credentials)
            check(
                f"{name}: the route never prints its token", "gho_" not in repr(route)
            )
            return route, factory_agent.Agent(
                root, "copilot", name, project, route, opencode=args.opencode, **options
            )

        for number, (ident, variant, path) in enumerate(CASES):
            route, current = agent(f"a{number}", ident)
            try:
                run_case(current, ident, variant, path, route, dialled)
            finally:
                current.cleanup(keep_result=False)
        run = factory_relay.run_budget(str(root / "copilot"))
        used = run.snapshot()
        check(
            "the run's shared budget saw every agent",
            used["used_tokens"] == len(inference(FakeCopilot.seen)) * (INPUT + OUTPUT),
            used,
        )
        # Room for one worst-case request (context plus output) at a time.
        _, current = agent(
            "parallel", "gpt-5.4", budget=factory_relay.Budget(20, 300_000)
        )
        try:
            run_parallel(current)
        finally:
            current.cleanup(keep_result=False)
        for name, label, budget, code, expected in (
            (
                "requests",
                "request budget",
                factory_relay.Budget(requests=1),
                "budget-requests",
                1,
            ),
            (
                "tokens",
                "token budget",
                factory_relay.Budget(tokens=100),
                "budget-tokens",
                0,
            ),
        ):
            _, current = agent(name, "gpt-5.4", budget=budget)
            try:
                run_exhausted(current, label, code, expected)
            finally:
                current.cleanup(keep_result=False)
        check("the original checkout is unchanged", manifest(project) == before)
    finally:
        fake.shutdown()
        shutil.rmtree(root, ignore_errors=True)
        shutil.rmtree(work, ignore_errors=True)
    print(f"\n{len(FAILURES)} failure(s)")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())

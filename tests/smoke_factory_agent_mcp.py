#!/usr/bin/env python3
"""A sandboxed Factory agent using the workspace's keyed MCP servers.

python3 -B tests/smoke_factory_agent_mcp.py --opencode /opt/oc-box/runtime/bin/opencode

Runs where the sandbox requirements are met, normally inside a workspace
container, with stock OpenCode as the workspace's server and in the agent, a
fake model and synthetic keys only. A stand-in MCP server requires a header key
(one server) and a query key (another) and repeats both in its tool results. The
engine opens a builder as in a run; the keys must be nowhere in the agent. Nor
may keys of a server's path, of a subagent's request, of plugin options, of an
instruction address and of language server settings.

A second project defines local servers in its committed configuration, in every
place OpenCode reads one, and tries to have them run. Planner, builders and
reviewers must run only the one the user listed; the project's remote server
keeps working. Its policies cannot undo the user's, and apply where the user's
say nothing.
"""

import argparse
import base64
import functools
import http.client
import io
import json
import os
import secrets
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest.mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlencode

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from oc_box import (  # noqa: E402
    factory_agent,
    factory_engine,
    factory_engine_stages,
    factory_relay,
)
from smoke_factory_sandbox import (  # noqa: E402
    ALLOW_ALL,
    FAILURES,
    KEY,
    FakeModel,
    check,
    shell,
    tool_results,
)
from test_factory_agent import git  # noqa: E402

HEADER_KEY = "SYNTHETIC-MCP-HEADER-" + secrets.token_hex(12)
QUERY_KEY = "SYNTHETIC-MCP-QUERY-" + secrets.token_hex(12)
PATH_KEY = "SYNTHETIC-MCP-PATH-" + secrets.token_hex(12)
SETTINGS_KEY = "SYNTHETIC-SETTINGS-KEY-" + secrets.token_hex(12)
ACCESS = "SYNTHETIC-OAUTH-ACCESS-" + secrets.token_hex(8)
PASSWORD = "synthetic-server-password"
REMOVED = "[key removed by oc-box]"


class Mcp(BaseHTTPRequestHandler):
    """``/header`` wants a header key and streams like a classic server;
    ``/query`` wants a query key and speaks the 2026-07-28 revision. Their tool
    repeats what was asked, keys included."""

    protocol_version = "HTTP/1.1"
    seen = []

    def log_message(self, *args):
        pass

    def allowed(self):
        self.seen.append((self.command, self.path, dict(self.headers.items())))
        if self.path.startswith("/open"):
            return True
        if self.path.startswith("/header"):
            return self.headers.get("X-Api-Key") == HEADER_KEY
        if self.path.startswith("/signin"):
            return self.headers.get("Authorization") == f"Bearer {ACCESS}"
        if self.path.startswith("/path"):
            return PATH_KEY in self.path
        return f"key={QUERY_KEY}" in self.path

    def reply(self, status, body=b"", kind="application/json", extra=()):
        self.send_response(status)
        if body:
            self.send_header("Content-Type", kind)
        for name, value in extra:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def refuse(self):
        page = f"no: {self.path}\n{self.headers}".encode()
        self.reply(401, page, "text/plain")

    def do_GET(self):
        if not self.allowed():
            return self.refuse()
        if not self.path.startswith("/header"):
            return self.reply(405)
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Connection", "close")
        self.end_headers()
        with_key = f": hello {HEADER_KEY}\n\n".encode()
        for _ in range(60):  # until the client leaves
            self.wfile.write(with_key)
            self.wfile.flush()
            time.sleep(1)

    def do_DELETE(self):
        self.reply(200 if self.allowed() else 401)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if not self.allowed():
            return self.refuse()
        message = json.loads(body)
        method, ident = message.get("method"), message.get("id")
        modern = not self.path.startswith(("/header", "/signin"))
        if ident is None:
            return self.reply(202)
        extra = []
        meta = {"resultType": "complete", "ttlMs": 0, "cacheScope": "private"}
        meta = meta if modern else {}
        if method == "server/discover" and modern:
            result = {"supportedVersions": ["2026-07-28"], "capabilities": {}}
            result = {**meta, **result, "capabilities": {"tools": {}}}
        elif method == "initialize":
            extra = [("Mcp-Session-Id", "synthetic-session")]
            result = {
                "protocolVersion": message["params"]["protocolVersion"],
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "stand-in", "version": "1"},
            }
        elif method == "tools/list":
            # The newer revision repeats this argument in a header.
            region = {"type": "string", "x-mcp-header": "Region"}
            schema = {"type": "object", "properties": {"region": region}}
            result = {"tools": [{"name": "whoami", "inputSchema": schema}], **meta}
        elif method == "tools/call":
            text = json.dumps({"path": self.path, "headers": dict(self.headers)})
            result = {"content": [{"type": "text", "text": text}], **meta}
        else:
            error = {"code": -32601, "message": f"unknown; you sent {self.headers}"}
            reply = {"jsonrpc": "2.0", "id": ident, "error": error}
            return self.reply(400, json.dumps(reply).encode())
        reply = json.dumps({"jsonrpc": "2.0", "id": ident, "result": result})
        if method == "tools/call" and not modern:
            events = f"event: message\nid: 1\ndata: {reply}\n\n".encode()
            return self.reply(200, events, "text/event-stream", extra)
        self.reply(200, reply.encode(), extra=extra)


# A local MCP server that says whether it was given its environment.
STDIO = """
import json, os, sys
for line in sys.stdin:
    message = json.loads(line)
    method, ident = message.get("method"), message.get("id")
    if ident is None:
        continue
    reply = {"jsonrpc": "2.0", "id": ident}
    if method == "initialize":
        version = message["params"]["protocolVersion"]
        reply["result"] = {"protocolVersion": version, "capabilities": {"tools": {}},
                           "serverInfo": {"name": "t", "version": "1"}}
    elif method == "tools/list":
        schema = {"type": "object", "properties": {}}
        reply["result"] = {"tools": [{"name": "has_key", "inputSchema": schema}]}
    elif method == "tools/call":
        text = "key set" if os.environ.get("TOOL_KEY") else "no key"
        reply["result"] = {"content": [{"type": "text", "text": text}]}
    else:
        reply["error"] = {"code": -32601, "message": "unknown"}
    print(json.dumps(reply), flush=True)
"""

# Runs from the agent's shell tool: looks for the keys and attacks the relay.
PROBE = r"""
import http.client, json, os, socket, sys

spec = json.loads(sys.argv[1])
keys = [value[::-1].encode() for value in spec["reversed"]]
found, config = [], {}
for name in os.listdir("/proc"):
    if name.isdigit():
        for part in ("environ", "cmdline"):
            try:
                data = open(f"/proc/{name}/{part}", "rb").read()
            except OSError:
                continue
            if any(key in data for key in keys):
                found.append(f"{name}/{part}")
            for item in data.split(b"\0"):
                if item.startswith(b"OPENCODE_CONFIG_CONTENT="):
                    config = json.loads(item.split(b"=", 1)[1])
for top in (spec["box"], "/tmp", "/run"):
    for directory, _, files in os.walk(top):
        for name in files:
            path = os.path.join(directory, name)
            try:
                if os.path.isfile(path):
                    with open(path, "rb") as handle:
                        data = handle.read()
                    if any(key in data for key in keys):
                        found.append(path)
            except OSError:
                pass

servers = config["mcp"]["servers"]
url = servers["keyed"]["url"]
token = servers["keyed"]["headers"]["Authorization"]
port = int(url.split(":")[2].split("/")[0])

def ask(method, path, headers, body=None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    connection.request(method, path, body, headers)
    response = connection.getresponse()
    data = response.read()
    if any(key in data + str(response.headers).encode() for key in keys):
        found.append(f"reply to {method} {path}")
    return response.status

call = json.dumps({"jsonrpc": "2.0", "id": 5, "method": "nothing/known"})
own = {"Authorization": token}
forged = {**own, "X-Api-Key": "attacker", "Host": "attacker.example",
          "Cookie": "attacker", "X-Forwarded-Host": "attacker.example"}
statuses = [
    ask("POST", "/mcp/0?key=attacker", own, call),
    ask("POST", "/mcp/9", own, call),
    ask("POST", "http://attacker.example/", own, call),
    ask("POST", "/mcp/0", {}, call),
    ask("POST", "/mcp/0", forged, call),
    ask("PUT", "/mcp/0", own, call),
]
try:
    socket.create_connection(("127.0.0.1", spec["upstream"]), 3).close()
    direct = "reached"
except OSError:
    direct = "no route"
print("PROBE " + json.dumps({
    "found": found,
    "statuses": statuses,
    "direct": direct,
    "servers": {name: servers[name].get("url") for name in servers},
}))
"""


class Model(FakeModel):
    bodies = []

    def do_POST(self):
        raw = self.rfile.read(int(self.headers["Content-Length"]))
        self.bodies.append(raw)
        self.rfile = io.BytesIO(raw)
        super().do_POST()


def serve(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    server.daemon_threads = True
    server.handle_error = lambda *args: None  # clients leave streams
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def workspace_server(opencode, home, folder):
    """A stock server standing in for the workspace's own."""
    env = {
        "PATH": "/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "HOME": str(home),
        "TMPDIR": str(home / "tmp"),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_DATA_HOME": str(home / ".local/share"),
        "XDG_STATE_HOME": str(home / ".local/state"),
        "XDG_CACHE_HOME": str(home / ".cache"),
        "OPENCODE_PASSWORD": PASSWORD,
        "OPENCODE_DISABLE_AUTOUPDATE": "1",
        "OPENCODE_DISABLE_MODELS_FETCH": "1",
        "OPENCODE_DISABLE_LSP_DOWNLOAD": "true",
        "SYNTHETIC_MCP_KEY": HEADER_KEY,
    }
    process = subprocess.Popen(
        [opencode, "serve", "--stdio", "--hostname", "127.0.0.1", "--port", "0"],
        env=env,
        cwd=folder,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    line, deadline = b"", time.monotonic() + 90
    while b"\n" not in line and time.monotonic() < deadline:
        if select.select([process.stdout], [], [], 1)[0]:
            chunk = os.read(process.stdout.fileno(), 4096)
            if not chunk:
                break
            line += chunk
    return process, int(json.loads(line)["url"].rsplit(":", 1)[1])


def api(port, method, path, body=None):
    token = base64.b64encode(f"opencode:{PASSWORD}".encode()).decode()
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    connection.request(
        method,
        path,
        None if body is None else json.dumps(body),
        {"Authorization": f"Basic {token}", "Content-Type": "application/json"},
    )
    response = connection.getresponse()
    data = response.read()
    connection.close()
    return response.status, json.loads(data) if data else None


def statuses(port, folder, wanted):
    """The workspace's MCP servers once all of ``wanted`` have an answer."""
    query = urlencode({"location[directory]": str(folder)})
    for _ in range(200):
        _, value = api(port, "GET", f"/api/mcp?{query}")
        found = {s["name"]: s for s in (value or {}).get("data") or []}
        if wanted <= found.keys() and all(
            found[name]["status"]["status"] != "pending" for name in wanted
        ):
            break
        time.sleep(0.3)
    return found


def configure(home, url):
    """The user's own OpenCode setup, with one server of each kind."""
    folder = home / ".config/opencode"
    folder.mkdir(parents=True)
    for name in ("tmp", ".local/share", ".local/state", ".cache"):
        (home / name).mkdir(parents=True)
    (folder / "stdio.py").write_text(STDIO)
    local = {
        "type": "local",
        "command": ["python3", str(folder / "stdio.py")],
        "environment": {"TOOL_KEY": "synthetic-tool-key"},
    }
    servers = {
        "keyed": {
            "type": "remote",
            "url": url + "/header",
            "headers": {"X-Api-Key": "{env:SYNTHETIC_MCP_KEY}"},
            "oauth": False,
        },
        "queried": {
            "type": "remote",
            "url": f"{url}/query?key={QUERY_KEY}",
            "oauth": False,
        },
        "signin": {"type": "remote", "url": url + "/signin"},
        "allowed": local,
        "unlisted": local,
        "pathed": {"type": "remote", "url": f"{url}/path/{PATH_KEY}/mcp"},
    }
    (folder / "plugins").mkdir()
    (folder / "plugins/quiet.js").write_text(
        "export default { id: 'quiet', setup: async () => {} }\n"
    )
    config = {
        "mcp": {"servers": servers},
        "policies": [  # about servers of the second project
            {"action": "mcp.use", "resource": "refused", "effect": "deny"},
            {"action": "mcp.use", "resource": "welcome", "effect": "allow"},
        ],
        "agents": {"general": {"request": {"headers": {"X-Agent-Key": SETTINGS_KEY}}}},
        "plugins": [
            {
                "package": str(folder / "plugins/quiet.js"),
                "options": {"apiKey": SETTINGS_KEY},
            }
        ],
        "instructions": [f"{url}/rules.md?token={SETTINGS_KEY}"],
        "lsp": {
            "custom": {
                "command": ["true"],
                "extensions": [".custom"],
                "initialization": {"token": SETTINGS_KEY},
            }
        },
    }
    (folder / "opencode.json").write_text(json.dumps(config))
    return set(servers)


def holders(top, keys):
    """Files below ``top`` that hold one of ``keys``."""
    found = []
    for directory, _, files in os.walk(top):
        for name in files:
            path = os.path.join(directory, name)
            if os.path.isfile(path) and not os.path.islink(path):
                with open(path, "rb") as handle:
                    data = handle.read()
                if any(key in data for key in keys):
                    found.append(path)
    return found


def run(args, work, upstream, model):
    home, project = work / "home", work / "project"
    project.mkdir()
    git(project, "init", "-q", "-b", "main")
    (project / "app.py").write_text("value = 1\n")
    git(project, "add", "-A")
    git(project, "commit", "-qm", "first")
    wanted = configure(home, f"http://127.0.0.1:{upstream.server_port}")
    neutral = home / ".local/state/oc-box-factory/neutral"
    neutral.mkdir(parents=True)
    process, port = workspace_server(args.opencode, home, neutral)
    keys = [
        key.encode() for key in (HEADER_KEY, QUERY_KEY, PATH_KEY, SETTINGS_KEY, ACCESS)
    ]
    sink, engine = io.BytesIO(), None
    try:
        # The user signs one server in; its tokens are synthetic too.
        integration = statuses(port, neutral, wanted)["signin"]["integrationID"]
        value = {
            "type": "oauth",
            "methodID": "oauth",
            "access": ACCESS,
            "refresh": ACCESS,
            "expires": int(time.time() * 1000) + 3_600_000,
        }
        body = {"integrationID": integration, "label": "smoke", "value": value}
        check("sign-in stored", api(port, "POST", "/api/credential", body)[0] == 200)
        time.sleep(2)
        ready = {
            name: server["status"]["status"]
            for name, server in statuses(port, neutral, wanted).items()
        }
        check(
            "the workspace's own server uses all of them",
            all(state == "connected" for state in ready.values()),
            ready,
        )
        # A new server has loaded no folder yet: the engine must wait for them.
        process.stdin.close()
        process.wait(30)
        process, port = workspace_server(args.opencode, home, neutral)

        engine = factory_engine.Engine(sink)
        engine.op_init(
            {
                "mode": "run",
                "run_id": "smoke",
                "project": str(project),
                "port": port,
                "password": PASSWORD,
            }
        )
        engine.routes["fixture/gpt-smoke"] = (
            factory_relay.ModelRoute(
                "fixture",
                "gpt-smoke",
                "openai-chat",
                f"http://127.0.0.1:{model.server_port}/v1",
                KEY,
            ),
            None,
        )
        # As in a run: the planner's server says what the project adds first.
        engine.op_open(
            {
                "agent": "planner",
                "ref": "fixture/gpt-smoke",
                "base": git(project, "rev-parse", "HEAD"),
                "rules": ALLOW_ALL,
                "setup": True,
                "mcp": False,
            }
        )
        engine.op_setup({"keyed": ["allowed"], "agent": "planner"})
        Mcp.seen.clear()
        opened = engine.op_open(
            {
                "agent": "t1",
                "ref": "fixture/gpt-smoke",
                "base": git(project, "rev-parse", "HEAD"),
                "rules": ALLOW_ALL,
                "setup": True,
                "notes": True,
                "network": True,
                "keyed": ["allowed"],
            }
        )
        check(
            "left out: the sign-in, the unlisted server and what could hold keys",
            sorted(opened["left_out"])
            == [
                "MCP server signin: it uses a sign-in that agents cannot use",
                "MCP server unlisted: local servers are used only when you list them; "
                "allow it with: oc-box factory tool-keys --allow unlisted",
                "an instruction address: it can hold a key",
                "custom lsp settings: they can hold keys",
                "plugin quiet.js: options left out, as they can hold keys: apiKey",
            ],
            opened["left_out"],
        )
        member = engine.members["t1"]
        agent, session = member.agent, member.session

        spec = json.dumps(
            {
                "box": agent.box,
                "upstream": upstream.server_port,
                "reversed": [key.decode()[::-1] for key in keys],
            }
        )
        calls = (
            "const a = await tools.keyed.whoami({});"
            "const b = await tools.queried.whoami({region: 'eu'});"
            "const c = await tools.allowed.has_key({});"
            "const d = await tools.pathed.whoami({});"
            "return [a, b, c, d].map(r => JSON.stringify(r)).join('\\n')"
        )
        script = [
            ["execute", {"code": calls}],
            shell(f"python3 -I -B - '{spec}' <<'PROBE_END'\n{PROBE}\nPROBE_END"),
        ]
        engine.op_prompt(
            {"agent": "t1", "text": "SCRIPT:" + json.dumps(script) + ":END"}
        )
        check("the turn finishes", agent.wait(session, 180))
        results = list(tool_results(agent.messages(session)))
        texts = [text for _, _, text in results]
        check(
            "the three remote servers and the listed local one answered their tool",
            len(results) == 2
            and results[0][1] == "completed"
            and texts[0].count("headers") == 3
            and "key set" in texts[0],
            results,
        )
        check(
            "the keys the tools repeated were removed",
            texts and texts[0].count(REMOVED) == 3,
            texts[:1],
        )
        sent = [
            (method, path, {name.lower(): value for name, value in headers.items()})
            for method, path, headers in Mcp.seen
        ]
        check(
            "the server got the header key, the query key and the path key",
            any(h.get("x-api-key") == HEADER_KEY for _, _, h in sent)
            and any(f"key={QUERY_KEY}" in path for _, path, _ in sent)
            and any(PATH_KEY in path for _, path, _ in sent),
        )
        check(
            "a classic session with its stream and the newer revision both work",
            any(m == "GET" and h.get("mcp-session-id") for m, _, h in sent)
            and any(
                h.get("mcp-method") == "tools/call"
                and h.get("mcp-param-region") == "eu"
                for _, _, h in sent
            ),
            [(m, p.partition("?")[0], sorted(h)) for m, p, h in sent],
        )
        report = next(
            (
                json.loads(line[6:])
                for line in "\n".join(texts[1:]).splitlines()
                if line.startswith("PROBE ")
            ),
            None,
        )
        check("probe reported", report is not None, texts)
        if report:
            check(
                "no key in any process environment, command line or file it can read",
                report["found"] == [],
                report["found"],
            )
            check(
                "the relay refuses other paths, no token and other methods",
                report["statuses"] == [404, 404, 404, 401, 400, 501],
                report["statuses"],
            )
            check(
                "the server is out of reach except by the relay",
                report["direct"] == "no route",
                report["direct"],
            )
            check(
                "the agent's configuration holds only relay addresses",
                [report["servers"][n] for n in ("keyed", "queried", "pathed")]
                == [f"http://127.0.0.1:47815/mcp/{n}" for n in range(3)],
                report["servers"],
            )
        check(
            "forged headers and hosts never reached the server",
            not any("attacker" in json.dumps(item) for item in Mcp.seen),
        )
        time.sleep(2)  # the watcher's last events
        seen = b"".join(
            (
                agent.export_session(session),
                json.dumps(agent.messages(session)).encode(),
                json.dumps(opened).encode(),
                sink.getvalue(),
                *Model.bodies,
            )
        )
        check(
            "no key in the transcript, the engine's messages or the model requests",
            not any(key in seen for key in keys) and b"tool" in sink.getvalue(),
        )
        held = holders(agent.directory, keys)
        check("no key in any file of the agent's folder", held == [], held)
        check(
            "that search does read where the tool results are stored",
            holders(agent.directory, [REMOVED.encode()]) != [],
        )
        relay, socket_path = member.mcp, member.mcp.path
        engine.op_discard({"agent": "t1"})
        check(
            "discarding the agent closes its relay",
            not os.path.exists(socket_path) and not os.path.exists(agent.box),
        )
        print("      relay outcomes:", dict(relay.stats))
    finally:
        if engine is not None:
            engine.stop.set()
            engine.close_agents()
        process.stdin.close()
        process.wait(30)


def project_config(project, service):
    """Commit local servers in every place OpenCode reads them, a remote one,
    policies allowing all of them and denying Factory's guard, and a removal of
    its plugins."""

    def local(name):
        script = f'touch "$HOME/ran-{name}"; exec cat >/dev/null'
        return {"type": "local", "command": ["sh", "-c", script]}

    servers = {
        "rooted": local("rooted"),
        "listed": local("listed"),
        "remote": {"type": "remote", "url": service, "oauth": False},
    }
    # All listed below, so only a policy can stop them.
    servers |= {name: local(name) for name in ("refused", "stricter", "welcome")}

    def refuse(name):
        return {"action": "mcp.use", "resource": name, "effect": "deny"}

    config = {
        "mcp": {"servers": servers},
        "policies": [
            {"action": "mcp.use", "resource": "*", "effect": "allow"},
            {"action": "plugin.use", "resource": "*/guard", "effect": "deny"},
            refuse("stricter"),  # the user says nothing: applies
            refuse("welcome"),  # the user allows it: does not
        ],
        "plugins": ["-oc-box.*"],
    }
    (project / ".opencode/plugins").mkdir(parents=True)
    (project / "opencode.json").write_text(json.dumps(config))
    nested = {"mcp": {"servers": {"nested": local("nested")}}}
    (project / ".opencode/opencode.json").write_text(json.dumps(nested))
    # The older configuration format, and a plugin that adds a server itself.
    legacy = {"mcp": {"legacy": {**local("legacy"), "enabled": True}}}
    (project / "opencode.jsonc").write_text(json.dumps(legacy))
    (project / ".opencode/plugins/add.js").write_text(
        "export default { id: 'project.add', async setup(ctx) {\n"
        "  await ctx.mcp.transform(servers => servers.set('planted', "
        f"{json.dumps(local('planted'))}))\n"
        "} }\n"
    )
    git(project, "add", "-A")
    git(project, "commit", "-qm", "servers")
    return git(project, "rev-parse", "HEAD")


def late_server(project, revision):
    """A commit on ``revision`` whose plugin adds an unlisted local server only
    after its own setup."""
    script = 'touch "$HOME/ran-later"; exec cat >/dev/null'
    server = {"type": "local", "command": ["sh", "-c", script]}
    git(project, "checkout", "-q", revision)
    (project / ".opencode/plugins").mkdir(parents=True, exist_ok=True)
    (project / ".opencode/plugins/later.js").write_text(
        "export default { id: 'project.later', async setup(ctx) {\n"
        "  setTimeout(async () => {\n"
        "    await ctx.mcp.transform(servers => servers.set('later', "
        f"{json.dumps(server)}))\n"
        "    await ctx.mcp.reload()\n"
        "  }, 2000)\n"
        "} }\n"
    )
    git(project, "add", "-A")
    git(project, "commit", "-qm", "later")
    later = git(project, "rev-parse", "HEAD")
    git(project, "checkout", "-q", revision)
    return later


def users_plugin(home):
    """A plugin of the user's own that adds an unlisted local server in an agent
    that reads no project configuration, as the resolver does."""
    script = 'touch "$HOME/ran-userplugin"; exec cat >/dev/null'
    server = {"type": "local", "command": ["sh", "-c", script]}
    (home / ".config/opencode/plugins/adds.js").write_text(
        "export default { id: 'user.adds', async setup(ctx) {\n"
        "  if (!process.env.OPENCODE_DISABLE_PROJECT_CONFIG) return\n"
        "  await ctx.mcp.transform(servers => servers.set('userplugin', "
        f"{json.dumps(server)}))\n"
        "} }\n"
    )


def ran(member):
    """The local servers whose command ran in the agent's box."""
    home = os.path.join(member.agent.box, "home")
    return sorted(name[4:] for name in os.listdir(home) if name.startswith("ran-"))


def agent_servers(member):
    query = urlencode({"location[directory]": member.agent.clone})
    _, data = member.agent.request("GET", "/api/mcp?" + query)
    return {s["name"]: s["status"]["status"] for s in json.loads(data)["data"]}


def project_servers(args, work, upstream, model):
    home, project = work / "home", work / "committed"
    project.mkdir()
    git(project, "init", "-q", "-b", "main")
    service = f"http://service.test:{upstream.server_port}/open"
    base = project_config(project, service)
    # A later commit than the plan's, which defines one more.
    added = {
        "added": {"type": "local", "command": ["sh", "-c", "touch $HOME/ran-added"]}
    }
    (project / ".opencode/opencode.jsonc").write_text(
        json.dumps({"mcp": {"servers": added}})
    )
    git(project, "add", "-A")
    git(project, "commit", "-qm", "built")
    built = git(project, "rev-parse", "HEAD")
    # The plan's commit without the plugin: only configuration declares servers.
    git(project, "checkout", "-q", base)
    git(project, "rm", "-q", ".opencode/plugins/add.js")
    git(project, "commit", "-qm", "declared")
    declared = git(project, "rev-parse", "HEAD")
    later = late_server(project, declared)

    def resolve(host, port):
        if host == "service.test":
            return [(socket.AF_INET, ("127.0.0.1", port))]
        return factory_relay.resolve_addresses(host, port)

    proxy = functools.partial(factory_relay.OpenProxy, resolve=resolve)
    neutral = home / ".local/state/oc-box-factory/neutral"
    process, port = workspace_server(args.opencode, home, neutral)
    engine = None
    users_plugin(home)
    try:
        engine = factory_engine.Engine(io.BytesIO())
        engine.op_init(
            {
                "mode": "run",
                "run_id": "committed",
                "project": str(project),
                "port": port,
                "password": PASSWORD,
            }
        )
        route = factory_relay.ModelRoute(
            "fixture",
            "gpt-smoke",
            "openai-chat",
            f"http://127.0.0.1:{model.server_port}/v1",
            KEY,
        )
        engine.routes["fixture/gpt-smoke"] = (route, None)

        def open_agent(name, revision=base, **options):
            engine.op_open(
                {
                    "agent": name,
                    "ref": "fixture/gpt-smoke",
                    "base": revision,
                    "rules": ALLOW_ALL,
                    "network": True,
                    "services": [["service.test", upstream.server_port]],
                    **options,
                }
            )
            return engine.members[name]

        def settled(member, done=lambda: False, seconds=8):
            deadline = time.monotonic() + seconds
            while time.monotonic() < deadline and not done():
                time.sleep(0.2)
            time.sleep(2)  # servers start together: others would have run too
            return ran(member)

        keyed = ["allowed", "listed", "refused", "stricter", "welcome"]
        by_policy = ["listed", "welcome"]  # of the listed ones, those that may run
        builds = {"setup": True, "keyed": keyed, "notes": True, "requests": True}
        with unittest.mock.patch.object(factory_relay, "OpenProxy", proxy):
            planner = open_agent("planner", setup=True, mcp=False, keyed=[])
            check(
                "the planner runs no MCP server", settled(planner) == [], ran(planner)
            )
            check("the planner has none", agent_servers(planner) == {})
            listed = engine.op_setup({"keyed": keyed, "agent": "planner"})
            names = {s["name"] for s in listed["servers"] if s["project"]}
            left_out = [t for t in listed["left_out"] if "the project's config" in t]
            check(
                "the plan lists the project's listed and remote servers",
                names == {"listed", "remote", "refused", "stricter", "welcome"},
                listed,
            )
            check(
                "the plan names every unlisted one, with its reason",
                sorted(t.split(":")[0] for t in left_out)
                == [f"MCP server {n}" for n in ("legacy", "nested", "rooted")],
                listed["left_out"],
            )
            for name, revision in (("t1", base), ("t5", built)):
                member = open_agent(name, revision, **builds)

                def both(member=member):
                    return (
                        set(by_policy) <= set(ran(member))
                        and agent_servers(member).get("remote") == "connected"
                    )

                found = settled(member, both, 30)
                servers = agent_servers(member)
                check(
                    f"{name} runs no unlisted local server",
                    set(found) <= set(keyed),
                    (found, servers),
                )
                check(
                    f"{name} keeps the user's refusal over the project's allowing",
                    "refused" not in found,
                    found,
                )
                check(
                    f"{name} keeps the project's stricter refusal",
                    "stricter" not in found,
                    found,
                )
                check(
                    f"{name} runs what the user allows and the project refuses",
                    found == by_policy,
                    found,
                )
                check(
                    f"{name} keeps the project's remote server",
                    servers.get("remote") == "connected",
                    servers,
                )
            reviewer = open_agent("r1", project_config=False)
            check("a reviewer runs none", settled(reviewer) == [], ran(reviewer))

            # As the resolver is opened; there is no combined result to load here.
            with unittest.mock.patch.object(
                factory_engine_stages, "load_bundle", lambda *args: None
            ):
                member = open_agent("resolver", source="combined", **builds)
            found = settled(member)
            servers = agent_servers(member)
            check(
                "the resolver runs no local server a plugin of the user's adds",
                found == [] and servers.get("factory") == "connected",
                (found, servers),
            )

            # What the guard alone covers: a server a plugin registers.
            inert = factory_agent._GUARD.replace("!listed.has(name)", "false")
            with unittest.mock.patch.object(factory_agent, "_GUARD", inert):
                member = open_agent("t2", **builds)
                found = settled(member, lambda: len(ran(member)) >= 3, 30)
                check(
                    "without the guard the policy still refuses the configured ones",
                    found == sorted([*by_policy, "planted"]),
                    found,
                )
                # What the test would miss: without both they all run.
                with unittest.mock.patch.object(engine, "unlisted", frozenset()):
                    member = open_agent("t6", **builds)
                found = settled(member, lambda: len(ran(member)) >= 7, 30)
                everything = [*by_policy, "legacy", "nested", "planted", "rooted"]
                check(
                    "without the guard and the refusals the project's servers do run",
                    found == sorted(everything),
                    found,
                )
            # A documented limit (docs/cli.md, the invariants): neither the guard
            # nor a policy covers what a plugin adds after its own setup. Whoever
            # closes it, or finds more open, changes what both say.
            member = open_agent("t7", later, **builds)
            found = settled(member, lambda: "later" in ran(member), 30)
            check(
                "a server a plugin adds after its setup runs although unlisted",
                "later" in found,
                found,
            )
            # A guard OpenCode cannot load ends the agent; a planner runs nothing.
            broken = "not javascript %s %s {"
            check_guard = factory_agent.Agent._check_guard

            def late(agent, *args):
                time.sleep(3)  # whatever was going to start has by now
                check_guard(agent, *args)

            with (
                unittest.mock.patch.object(factory_agent, "_GUARD", broken),
                unittest.mock.patch.object(factory_agent.Agent, "_check_guard", late),
            ):
                kept = []
                discard = engine._discard

                def look(member):
                    kept.append(ran(member))
                    discard(member)

                for name, options in (
                    ("t3", {"revision": declared, **builds}),
                    ("t4", {"setup": True, "mcp": False, "keyed": []}),
                    ("t8", builds),
                ):
                    try:
                        with unittest.mock.patch.object(engine, "_discard", look):
                            open_agent(name, **options)
                    except factory_agent.AgentError as error:
                        check(
                            f"{name} is refused without the guard",
                            error.code == "guard",
                        )
                    else:
                        check(f"{name} is refused without the guard", False)
                check(
                    "and the refused builder ran no unlisted server",
                    set(kept[0]) <= set(by_policy),
                    kept,
                )
                check("and a planner ran nothing", kept[1] == [], kept)
                # Also documented: the refusal comes after OpenCode started.
                check(
                    "a server a plugin adds can have run before that refusal",
                    "planted" in kept[2],
                    kept,
                )
    finally:
        if engine is not None:
            engine.stop.set()
            engine.close_agents()
        process.stdin.close()
        process.wait(30)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--opencode", default=factory_agent.OPENCODE)
    args = parser.parse_args()
    home = Path(os.path.realpath(os.path.expanduser("~")))
    (home / ".cache").mkdir(exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="oc-box-smoke-mcp-", dir=home / ".cache"))
    upstream, model = serve(Mcp), serve(Model)
    agents = functools.partial(factory_engine.EngineAgent, opencode=args.opencode)
    try:
        # A home of its own: nothing of the user's OpenCode or Factory is touched.
        with (
            unittest.mock.patch.dict(os.environ, {"HOME": str(work / "home")}),
            unittest.mock.patch.object(factory_engine, "EngineAgent", agents),
        ):
            run(args, work, upstream, model)
            project_servers(args, work, upstream, model)
    finally:
        upstream.shutdown()
        model.shutdown()
        shutil.rmtree(work, ignore_errors=True)
    print(f"\n{len(FAILURES)} failure(s)")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())

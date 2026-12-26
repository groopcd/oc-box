#!/usr/bin/env python3
"""Try subagent capabilities inside one Factory agent sandbox, with a fake model.

uv run --no-project --with-editable . --with cryptography \\
    python -B tools/prototypes/factory_parity/probe.py

A trial, not product code. The fake model only makes the tool calls listed here,
so nothing is sent to a model provider, but the web and MCP calls do leave the
computer. The sandbox gets an HTTPS proxy that allows every public host and a
copy of parts of the OpenCode setup in ``--setup``: MCP servers without their
environment and headers, plugins with their packages, skills, ``AGENTS.md`` and
the permission and agent rules. Providers and sign-ins are never copied, and
Brave Search gets an invalid key. MCP programs given as command lines are copied
as they are, so do not use this on a setup that puts keys into them.
"""

import argparse
import io
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlencode

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from oc_box import factory_agent, factory_relay  # noqa: E402
from smoke_factory_sandbox import (  # noqa: E402
    ALLOW_ALL,
    KEY,
    FakeModel,
    shell,
    tool_results,
)
from test_factory_agent import git  # noqa: E402

MARKER = "PARITY-GLOBAL-INSTRUCTION"


class Model(FakeModel):
    offered = set()
    instructed = False

    def do_POST(self):
        raw = self.rfile.read(int(self.headers["Content-Length"]))
        body = json.loads(raw)
        type(self).instructed |= MARKER.encode() in raw
        for tool in body.get("tools") or []:
            type(self).offered.add(tool["function"]["name"])
        self.rfile = io.BytesIO(raw)
        super().do_POST()


def settings(setup):
    path = next(
        (
            setup / n
            for n in ("opencode.jsonc", "opencode.json")
            if (setup / n).exists()
        ),
        None,
    )
    if path is None:
        return {}
    text = re.sub(
        r'("(?:\\.|[^"\\])*")|//[^\n]*|/\*.*?\*/',
        lambda m: m.group(1) or "",
        path.read_text(),
        flags=re.S,
    )
    return json.loads(re.sub(r",(\s*[}\]])", r"\1", text))


def listing(agent, path):
    """One location list; OpenCode fills it some time after the server starts."""
    query = urlencode({"location[directory]": agent.clone})
    status, data = agent.request("GET", f"{path}?{query}")
    if status != 200:
        print(f"{path}: HTTP {status}")
        return []
    value = json.loads(data)
    return value["data"] if isinstance(value, dict) else value


def report_servers(agent, expected, timeout):
    started = time.monotonic()
    while True:
        servers = listing(agent, "/api/mcp")
        states = {s["name"]: s["status"]["status"] for s in servers}
        loaded = listing(agent, "/api/plugin")
        ready = set(expected) <= states.keys() and "pending" not in states.values()
        if (loaded and ready) or time.monotonic() - started > min(timeout, 120):
            break
        time.sleep(0.5)
    print(f"mcp after {time.monotonic() - started:.1f}s: {states or 'none'}")
    for server in servers:
        if server["status"].get("error"):
            print(f"mcp {server['name']}: {server['status']['error'][:200]}")
    for plugin in loaded:
        if "id" not in plugin:
            print("plugin without an id:", json.dumps(plugin)[:300])
    for entry in listing(agent, "/api/agent"):
        if entry.get("id") == "general":
            print(
                "general subagent rules:",
                [
                    (r["effect"], r["action"], r["resource"][:12])
                    for r in entry.get("permissions", [])
                ],
            )
    names = [p.get("id", "?") for p in loaded]
    print("plugins:", ", ".join(i for i in names if not i.startswith("opencode.")))


def failed(messages):
    for message in messages:
        for part in message.get("content") or []:
            if isinstance(part, dict) and part.get("type") == "tool":
                state = part.get("state") or {}
                if state.get("status") == "error":
                    yield part.get("name"), json.dumps(state.get("error"))


def mcp_servers(setup):
    servers = settings(setup).get("mcp", {})
    servers = servers.get("servers", servers)
    private = ("environment", "env", "headers", "oauth")
    return {
        name: {k: v for k, v in server.items() if k not in private}
        for name, server in servers.items()
        if isinstance(server, dict)
    }


def copy_setup(setup, box, *, plugins, mcp):
    target = Path(box) / "config" / "opencode"
    target.mkdir(parents=True, exist_ok=True)
    config = {}
    text = (setup / "AGENTS.md").read_text() if (setup / "AGENTS.md").exists() else ""
    (target / "AGENTS.md").write_text(f"{text}\n{MARKER}\n")
    if (setup / "skills").is_dir():
        shutil.copytree(setup / "skills", target / "skills")
    if plugins:
        for folder in ("plugins", "node_modules"):  # plugins import from the latter
            if (setup / folder).is_dir():
                shutil.copytree(setup / folder, target / folder, symlinks=True)

        def moved(entry):
            if isinstance(entry, str):
                return entry.replace(str(setup), str(target))
            return {**entry, "package": moved(entry["package"])}

        config["plugins"] = [moved(e) for e in settings(setup).get("plugins", [])]
    if mcp:
        config["mcp"] = {"servers": mcp_servers(setup)}
    for key in ("permission", "permissions", "agent", "agents"):
        if key in settings(setup):
            config[key] = settings(setup)[key]
    (target / "opencode.json").write_text(json.dumps(config))


def run(
    args,
    work,
    project,
    name,
    script,
    *,
    setup=False,
    plugins=False,
    mcp=False,
    config=None,
    container_variables=(),
    pending=False,
    rules=ALLOW_ALL,
):
    Model.offered, Model.instructed = set(), False
    model = ThreadingHTTPServer(("127.0.0.1", 0), Model)
    threading.Thread(target=model.serve_forever, daemon=True).start()
    net = str(work / f"{name}.sock")
    proxy = factory_relay.EgressProxy(net, decide=lambda host: True)
    address = f"http://127.0.0.1:{factory_agent.PROXY_PORT}"
    env = {
        "HTTPS_PROXY": address,
        "HTTP_PROXY": address,
        "https_proxy": address,
        "http_proxy": address,
        "NO_PROXY": "127.0.0.1,localhost",
        "no_proxy": "127.0.0.1,localhost",
        "NODE_USE_ENV_PROXY": "1",
        "BRAVE_API_KEY": "invalid-trial-key",
    }
    route = factory_relay.ModelRoute(
        "fixture",
        "gpt-smoke",
        "openai-chat",
        f"http://127.0.0.1:{model.server_port}/v1",
        KEY,
    )

    class TrialAgent(factory_agent.Agent):
        def environment(self, box=None):
            # Factory refuses OPENCODE_* extras, so the trial adds them here.
            own = {k: os.environ[k] for k in container_variables if k in os.environ}
            return {**super().environment(box), **own}

    agent = TrialAgent(
        work / "agents",
        "trial",
        name,
        project,
        route,
        opencode=args.opencode,
        env_extra=env,
        config_extra=config,
        forward_extra={factory_agent.PROXY_PORT: net},
    )
    print(f"\n== {name}", flush=True)
    try:
        agent.create()
        if setup:
            copy_setup(args.setup, agent.box, plugins=plugins, mcp=mcp)
        started = time.monotonic()
        agent.start()
        print(f"server ready in {time.monotonic() - started:.1f}s")
        if setup:
            report_servers(agent, mcp_servers(args.setup) if mcp else {}, args.timeout)
        session = agent.session(permissions=rules)
        agent.prompt(session, "SCRIPT:" + json.dumps(script) + ":END")
        print(f"turn finished: {agent.wait(session, args.timeout)}")
        print(f"turn took {time.monotonic() - started:.1f}s including start")
        messages = agent.messages(session)
        for number, (tool, state, text) in enumerate(tool_results(messages)):
            shown = " ".join(text.split())[: args.width]
            print(f"[{number}] {tool} {state}: {shown}")
        for part in failed(messages):
            print(f"failed {part[0]}: {part[1][: args.width]}")
        if pending:
            time.sleep(3)
            mine = listing(agent, f"/api/session/{session}/permission")
            every = listing(agent, "/api/permission/request")
            print("approvals waiting on the parent session:", len(mine))
            print(
                "approvals waiting anywhere:",
                [(r["action"], r["sessionID"] == session) for r in every],
            )
            for _, _, output in tool_results(agent.messages(session)):
                for child in re.findall(r"sessionID: (ses_\w+)", output):
                    done = list(tool_results(agent.messages(child)))
                    print("child tools:", [(n, s, t[:40]) for n, s, t in done])
                    status, data = agent.request("GET", f"/api/session/{child}")
                    info = json.loads(data)["data"] if status == 200 else {}
                    print(
                        "child session:",
                        info.get("agent"),
                        [
                            (r["effect"], r["action"])
                            for r in info.get("permissions", [])
                        ],
                    )
        print("tools offered:", ", ".join(sorted(Model.offered)))
        if setup:
            print("global instructions reached the model:", Model.instructed)
    except Exception as error:
        print("trial failed:", type(error).__name__, getattr(error, "code", ""))
    finally:
        agent.cleanup(keep_result=False)
        seen = sorted(set(proxy.events))
        print("proxy:", ", ".join(f"{host}={what}" for host, what in seen) or "unused")
        proxy.close()
        model.shutdown()
        model.server_close()


def execute(code):
    return ["execute", {"code": code}]


def call(expression):
    return execute(
        f"const r = await {expression}; "
        "return (typeof r === 'string' ? r : JSON.stringify(r)).slice(0, 300);"
    )


NODE_FETCH = "node -e \"fetch('https://example.com').then(r => console.log(r.status))\""

TRIALS = {
    "web": (
        [
            ["webfetch", {"url": "https://example.com/", "format": "text"}],
            ["webfetch", {"url": "http://example.com/", "format": "text"}],
            ["websearch", {"query": "OpenCode documentation"}],
            shell("curl -sS -m 20 -o /dev/null -w '%{http_code}' https://example.com/"),
            shell("curl -sS -m 20 -o /dev/null -w '%{http_code}' http://example.com/"),
            shell(
                "git ls-remote https://github.com/octocat/Hello-World HEAD | cut -c1-12"
            ),
            shell(NODE_FETCH),
        ],
        {},
    ),
    "nested": (
        [
            [
                "subagent",
                {"agent": "explore", "description": "look", "prompt": "Reply ok"},
            ],
            shell("sleep 5; echo waited"),
        ],
        {},
    ),
    # The parent's turn should end well before this child's command does.
    "background": (
        [
            [
                "subagent",
                {
                    "agent": "general",
                    "description": "slow",
                    "prompt": "SCRIPT:"
                    + json.dumps([shell("sleep 20; echo child-done")])
                    + ":END",
                },
            ]
        ],
        {},
    ),
    # Which rules does a subagent follow, and where do its questions show up?
    "child-rules": (
        [
            [
                "subagent",
                {
                    "agent": "general",
                    "description": "asks",
                    "prompt": "SCRIPT:"
                    + json.dumps([shell("echo child-ran")])
                    + ":END",
                },
            ]
        ],
        {"setup": True, "pending": True},
    ),
    "child-asks": (
        [
            [
                "subagent",
                {
                    "agent": "general",
                    "description": "asks",
                    "prompt": "SCRIPT:"
                    + json.dumps([shell("echo child-ran")])
                    + ":END",
                },
            ]
        ],
        {
            "pending": True,
            "rules": ALLOW_ALL
            + [{"action": "shell", "resource": "*", "effect": "ask"}],
        },
    ),
    # What an agent can install by itself, inside its own folder and not.
    "packages": (
        [
            shell(
                "uv venv -q $HOME/venv && uv pip install -q -p $HOME/venv pytest "
                "&& $HOME/venv/bin/pytest --version 2>&1 | head -1"
            ),
            shell("npm install --no-save --no-audit --no-fund left-pad 2>&1 | tail -1"),
            shell("zypper -n install tree 2>&1 | head -2; command -v tree || echo no"),
        ],
        {},
    ),
    "search": (
        [["websearch", {"query": "OpenCode documentation"}]],
        {"config": {"websearch": {"provider": "exa"}}},
    ),
    "mcp": (
        [
            execute(
                "const r = await search({ limit: 100 }); "
                "return r.items.map(i => i.path).join(' ');"
            ),
            call("tools.duckduckgo.fetch_content({ url: 'https://example.com/' })"),
            call(
                "tools.exa.web_search_exa({ query: 'OpenCode docs', "
                "objective: 'find the documentation' })"
            ),
            call("tools.duckduckgo.search({ query: 'OpenCode documentation' })"),
            call("tools['brave-search'].brave_web_search({ query: 'OpenCode' })"),
        ],
        {"setup": True, "mcp": True},
    ),
    "plugins": (
        [
            shell("echo shell-still-works"),
            ["skill", {"id": "oc-box-guide"}],
        ],
        {"setup": True, "plugins": True},
    ),
    "plugins-container": (
        [shell("echo shell-still-works")],
        {
            "setup": True,
            "plugins": True,
            "container_variables": (
                "OC_BOX_CONTAINER",
                "OPENCODE_DISABLE_SANDBOX",
                "PIP_REQUIRE_VIRTUALENV",
            ),
        },
    ),
}


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--opencode", default="/opt/oc-box/runtime/bin/opencode")
    parser.add_argument(
        "--setup", type=Path, default=Path.home() / ".config" / "opencode"
    )
    parser.add_argument("--only", choices=sorted(TRIALS), action="append")
    parser.add_argument("--timeout", type=int, default=240)
    parser.add_argument("--width", type=int, default=260)
    args = parser.parse_args()
    args.setup = args.setup.expanduser().resolve()
    work = Path(tempfile.mkdtemp(prefix=".parity-", dir=Path.home()))
    try:
        project = work / "project"
        project.mkdir()
        git(project, "init", "-q", "-b", "main")
        (project / "app.py").write_text("value = 1\n")
        git(project, "add", "-A")
        git(project, "commit", "-qm", "first")
        for name, (script, options) in TRIALS.items():
            if not args.only or name in args.only:
                run(args, work, project, name, script, **options)
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()

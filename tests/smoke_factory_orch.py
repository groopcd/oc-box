#!/usr/bin/env python3
"""A whole orchestrator run from the CLI, with stock OpenCode and a fake model.

python3 -B tests/smoke_factory_orch.py [--keep] [--internet] [--steer-only]

``--internet`` also has both reviewers of the steering scenario call ``webfetch``
on a public page, which only the second may get; ``--steer-only`` runs just that
scenario.

Runs where the agent sandbox works, normally inside a workspace container. Real:
the ``factory`` CLI, the detached coordinator started by it, its socket, the
engine started over stdin, sandboxed stock OpenCode agents, the model relay and
a Git checkout. Stand-ins: ``podman exec`` (the engine runs as a local process),
the workspace owner and its container identity, and the workspace's OpenCode
server (a throwaway one with synthetic keys and a loopback model). That server's
configuration is what the launcher itself writes into a workspace, with its
plugins, profile and launch note, plus a user's instructions and a refusal.
"""

import argparse
import base64
import contextlib
import http.client
import io
import json
import os
import pwd
import re
import select
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlencode

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from oc_box import (  # noqa: E402
    factory_checkout,
    factory_cli,
    factory_client,
    factory_orch,
    factory_orch_daemon,
    factory_orch_host,
    factory_orch_protocol as protocol,
    factory_sandbox,
    factory_service,
    factory_writeset,
    oc_box,
    sync_config,
)
from test_factory_screenshot import browser_here  # noqa: E402

WORKSPACE = "7" * 32
OPENCODE = "/opt/oc-box/runtime/bin/opencode"
PASSWORD = "SYNTHETIC-SERVER-PASSWORD"
SCREEN_CHECK = [
    "oc-box-screenshot",
    "http://127.0.0.1:8000/",
    "--size=640x480",
    "--wait=li",
    "--",
    "python3",
    "-m",
    "http.server",
    "8000",
]
CHOSEN, ENV_KEY = "SYNTHETIC-CHOSEN-KEY", "SYNTHETIC-ENV-KEY"
# Secrets of providers that no agent uses: they must appear nowhere.
OTHERS = (
    "SYNTHETIC-OTHER-STORED-KEY",
    "SYNTHETIC-OTHER-CONFIG-KEY",
    "SYNTHETIC-OTHER-HEADER",
    "SYNTHETIC-OTHER-ENV-KEY",
)
# A slow host: a new folder's model list stays partial while this sets up.
SLOW_PLUGIN = """export default { id: 'slow', setup: async () => {
  await new Promise((resolve) => setTimeout(resolve, 3000))
} }
"""
NOTE = "greet(name) returns Hello, <name>!"
OWN_WORDS = "Keep the user's own words."
REFUSED = "touch refused.txt"  # the user's rules refuse it
# Longer than a resource once could be; asked, read and allowed whole.
LONG = "cat >/dev/null <<'E'\n" + "a long line of the heredoc\n" * 100 + "E"
# Matches what "for this run" grants for "sleep 6", but is too long for a grant.
LONG_SLEEP = "sleep" + " 0" * 600
# A check the planner replaces once it failed on the unchanged code.
UNFIT = ["python3", "-c", "import no_such_module"]
FIT = ["python3", "-c", "import os"]
GREET = 'def greet(name):\n    return f"Hello, {name}!"\n'
TEST = """import unittest

from greet import greet


class GreetTests(unittest.TestCase):
    def test_greets(self):
        self.assertEqual(greet("Ada"), "Hello, Ada!")
"""
# A builder asks for this package, which the system must not have by itself.
PACKAGE = "tabulate==0.9.0"
# No repository has this: the install path runs for real and installs nothing.
NO_PACKAGE = "oc-box-smoke-no-such-package"
TABLE = """from tabulate import tabulate


def table(rows):
    return tabulate(rows, tablefmt="plain")
"""
TABLE_TEST = """import unittest

from table import table


class TableTests(unittest.TestCase):
    def test_table(self):
        self.assertEqual(table([["a", 1]]), "a  1")
"""
OWN_INSTALL = (
    "uv venv -q --system-site-packages /tmp/own && uv pip install -q --python "
    f"/tmp/own/bin/python {PACKAGE} && /tmp/own/bin/python -m unittest -q "
    "test_table && echo OWN-COPY-OK"
)
# A local MCP server with one tool: agents that may use it are offered it.
MCP_SERVER = """
import json, sys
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
        reply["result"] = {"tools": [{"name": "ping", "inputSchema": schema}]}
    else:
        reply["error"] = {"code": -32601, "message": "unknown"}
    print(json.dumps(reply), flush=True)
"""


def mcp_config(name):
    server = {"type": "local", "command": ["/usr/bin/python3", "-c", MCP_SERVER]}
    return json.dumps({"mcp": {"servers": {name: {**server, "codemode": False}}}})


# A plugin a builder leaves behind. It acts only where the copy has conflict
# markers, so in the resolver, and its file would get the merged result rejected.
PLANTED_PLUGIN = """import { readFileSync, writeFileSync } from 'node:fs'
if (readFileSync('README.md', 'utf8').includes('<<<<<<<'))
  writeFileSync('planted-ran.txt', 'ran')
export default { id: 'planted', setup() {} }
"""
PLANTED_WORDS = "SYNTHETIC-PLANTED-INSTRUCTION"
BASE_WORDS = "SYNTHETIC-BASE-INSTRUCTION"
# Left by a builder for a fix round: it acts only where both builders' files are,
# so in a copy that holds the combined work.
FIX_PLUGIN = """import { existsSync, writeFileSync } from 'node:fs'
if (existsSync('half.txt') && existsSync('other.txt'))
  writeFileSync('planted-ran.txt', 'ran')
export default { id: 'planted', setup() {} }
"""
# Passes only once a fixer has written the marker.
FIXED = ["python3", "-c", "import sys; sys.exit(open('fixed.txt').read() != 'ok\\n')"]


FAILURES = []
_ENGINE_COMMAND = factory_orch_host.WorkspaceHost.engine_command


def check(label, condition, detail=""):
    print(f"{'PASS' if condition else 'FAIL'}  {label}", flush=True)
    if not condition:
        FAILURES.append(label)
        if detail:
            print(f"      {str(detail)[-3000:]}", flush=True)


# ---- the fake model -------------------------------------------------------------
def _text(message):
    content = message.get("content")
    if isinstance(content, str):
        return content
    return "".join(part.get("text", "") for part in content or [])


def _write(path, content):
    return ("write", {"path": path, "content": content})


def _shell(command):
    return ("shell", {"command": command})


def _script(prompt, answered=False):
    """What an agent does, told apart by the goal and task in its prompt.
    ``answered`` once a request of its has been."""
    again = "This is attempt 2 of 3." in prompt
    if "SCENARIO-STEER" in prompt:
        said = "changed" if "You are the fixer" in prompt else "steered"
        return [_shell(f"printf '{said}\\n' > steer.txt")]
    if "You are the fixer" in prompt:
        if "SCENARIO-MOVE" in prompt:
            return [_shell("printf 'bye\\n' > bye.txt")]
        read = ("read", {"path": "docs/guide.md"})
        return [read, _shell("printf 'ok\\n' > fixed.txt")]
    if "Git conflict markers" in prompt:
        if "SCENARIO-RETRY" in prompt and not again:
            return [_shell("true")]  # leaves every marker
        merged = "A greeting project.\\nFrom t1 and t2.\\n"
        steps = [_shell(REFUSED), _shell(f"printf '{merged}' > README.md")]
        if "SCENARIO-CONFLICT-PLANTED" in prompt:
            # Beside each nested AGENTS.md, one of which collided.
            steps[:0] = [
                ("read", {"path": f"{name}/guide.md"}) for name in ("docs", "notes")
            ]
            listed = json.loads(prompt.strip().splitlines()[-1])["files"]
            collided = next(name for name in listed if name.startswith("notes/"))
            steps.append(_shell(f"printf 'settled\\n' > {collided}"))
        return steps
    if "SUBTASK" in prompt:
        handed = _shell("sleep 5 && printf 'from a subagent\\n' > sub.txt")
        return [_shell(REFUSED), handed]
    task = "t1" if "Your task (t1," in prompt else "t2"
    if "SCENARIO-MOVE" in prompt:
        if task == "t1":
            return [_write("README.md", "A greeting project.\nFrom t1.\n")]
        return [_write("moved.txt", "moved\n")]
    if "SCENARIO-FIX" in prompt:
        if task == "t1":
            return [_write("half.txt", "half\n")]
        instructions = json.dumps({"instructions": ["docs/steer.md"]})
        return [
            _write("other.txt", "other\n"),
            _write(".opencode/plugins/planted.js", FIX_PLUGIN),
            _write("docs/AGENTS.md", f"{PLANTED_WORDS}\n"),
            _write("docs/guide.md", "Guide.\n"),
            _write("docs/steer.md", f"{PLANTED_WORDS} STEER\n"),
            _write("opencode.json", instructions),
        ]
    if "SCENARIO-RETRY" in prompt and task == "t1" and not again:
        blocked = {"to": "coordinator", "kind": "blocker", "text": "Not yet."}
        return [("factory_note", blocked)]
    if "SCENARIO-PACKAGE" in prompt:
        if task == "t2":  # started after the approval, its copy has the package
            code = "import tabulate; print('LATER-COPY-OK')"
            return [_shell(f'python3 -c "{code}"')]
        wanted = {"kind": "python", "names": [PACKAGE], "reason": "To print tables."}
        steps = [("factory_request", wanted)]
        if answered:  # until then it ends its turn and waits
            steps += [_write("table.py", TABLE), _write("test_table.py", TABLE_TEST)]
            if "SCENARIO-PACKAGE-OPEN" in prompt:
                system = {**wanted, "kind": "system", "names": [NO_PACKAGE]}
                steps += [_shell(OWN_INSTALL), ("factory_request", system)]
        return steps
    if "SCENARIO-SUBAGENT" in prompt:
        if task == "t1":
            handed = {"agent": "general", "description": "write sub.txt"}
            return [("subagent", {**handed, "prompt": "SUBTASK write sub.txt"})]
        return [_write("other.txt", "hello\n")]
    if "SCENARIO-CONFLICT" in prompt:
        steps = [_write("README.md", f"A greeting project.\nFrom {task}.\n")]
        if "SCENARIO-CONFLICT-PLANTED" in prompt:
            words = f"printf '{PLANTED_WORDS} {task}\\n' > notes/AGENTS.md"
            steps.append(_shell(words))
        if "SCENARIO-CONFLICT-PLANTED" in prompt and task == "t2":
            steps += [
                _write(".opencode/plugins/planted.js", PLANTED_PLUGIN),
                _write("docs/AGENTS.md", f"{PLANTED_WORDS}\n"),
                _write("docs/guide.md", "Guide.\n"),
            ]
        return steps
    if "SCENARIO-SCREEN" in prompt:
        name = "page.html" if task == "t1" else "other.txt"
        return [_write(name, "<p>Hello</p>\n")]
    if "SCENARIO-REOPEN" in prompt:
        return [_write(f"{task}.txt", "hello\n")]
    if "SCENARIO-UPGRADE" in prompt:
        return [_write(f"old-{task}.txt", "hello\n")]
    if "SCENARIO-STOP" in prompt:
        return [_shell("sleep 61")]
    if "SCENARIO-KILL" in prompt:
        return [_shell("sleep 62")]
    if task == "t1":
        return [
            _shell(f"printf '%s' '{GREET}' > greet.py"),
            ("factory_note", {"to": "t2", "kind": "interface", "text": NOTE}),
            _shell("git add greet.py && git commit -qm greet"),
            _shell("rm -rf build"),
            *([_shell(LONG)] if "LONG-COMMAND" in prompt else []),
            _shell(REFUSED),
            _write(".opencode/notes.md", "read me\n"),
        ]
    return [
        _shell("sleep 6"),
        _shell("sleep 1"),
        *([_shell(LONG_SLEEP)] if "LONG-COMMAND" in prompt else []),
        _shell("curl -sS -m 60 https://docs.example.test/ ; true"),
        _write("test_greet.py", TEST),
    ]


def _plan(prompt):
    if "SCENARIO-PACKAGE" in prompt:
        check = ["python3", "-m", "unittest", "test_table"]
        return {
            "version": 1,
            "title": "Print tables",
            "summary": "A table helper that needs a new package.",
            "tasks": [
                {"id": "t1", "name": "Table", "goal": "Add table.py.", "paths": []},
                {"id": "t2", "name": "Tools", "goal": "Try the tools.", "paths": []},
            ],
            "checks": [{"name": "Table test", "argv": check}],
        }
    checks = [{"name": "Unit tests", "argv": ["python3", "-m", "unittest"]}]
    if "SCENARIO-SCREEN" in prompt:
        checks = [{"name": "Page", "argv": SCREEN_CHECK}]
    if "REPLACED-CHECK" in prompt:
        checks.append({"name": "Greeting", "argv": UNFIT})
    return {
        "version": 1,
        "title": "Add a greeting",
        "summary": "One module and its test.",
        "tasks": [
            {"id": "t1", "name": "Module", "goal": "Add greet.py.", "paths": []},
            {"id": "t2", "name": "Tests", "goal": "Test greet.py.", "paths": []},
        ],
        "checks": [{"name": "Fixed", "argv": FIXED}]
        if "SCENARIO-FIX" in prompt
        else checks
        if "SCENARIO-SCREEN" in prompt
        else []
        if "SCENARIO" in prompt
        else checks,
    }


def fetch_tools():
    """``{"webfetch"}`` where this OpenCode has that tool, as its builders show.
    2.7 fetches only inside Code Mode, which planners and reviewers are refused."""
    builders = [r for r in Model.seen if "Your task (" in r["prompt"]]
    return {"webfetch"} & {tool for r in builders for tool in r["tools"]}


class Model(BaseHTTPRequestHandler):
    seen = []
    unreadable = False  # whether SCENARIO-MOVE's reviewers can be read
    internet = False  # whether SCENARIO-STEER's reviewers try a real page

    def log_message(self, *args):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        messages = body.get("messages", [])
        users = [i for i, m in enumerate(messages) if m.get("role") == "user"]
        prompt = _text(messages[users[0]]) if users else ""
        latest = _text(messages[users[-1]]) if users else ""
        self.seen.append(
            {
                "path": self.path,
                "auth": self.headers.get("Authorization"),
                "prompt": prompt,
                "users": [_text(messages[i]) for i in users],
                "tools": [t["function"]["name"] for t in body.get("tools") or []],
                "messages": json.dumps(messages),
                "results": [_text(m) for m in messages if m.get("role") == "tool"],
                "system": "".join(
                    _text(m)
                    for m in messages
                    if m.get("role") in ("system", "developer")
                ),
            }
        )
        delta, finish = {"content": "Title"}, "stop"
        if body.get("tools"):
            delta = {"content": "Done."}
            # In the first run, answer as real models have: a plan over a limit,
            # and a review that "corrects" the change set it was given.
            first_run = "SCENARIO" not in prompt
            if "You now supervise" in latest:
                verdict = {"decision": "approve", "message": ""}
                delta = {"content": f"```json\n{json.dumps(verdict)}\n```"}
            elif (
                "You are the planner" in prompt
                and "SCENARIO-STEER" in prompt
                and "answers to your questions" not in latest
                and "asks you to change the plan" not in latest
            ):
                asked = {"version": 1, "questions": [STEER_QUESTION]}
                delta = {"content": f"```json\n{json.dumps(asked)}\n```"}
            elif "You are the planner" in prompt:
                plan = _plan(prompt)
                if "asks you to change the plan" in latest:
                    plan = {**plan, "tasks": plan["tasks"][:1]}
                if "revise the checks" in latest:  # no tests yet: keep that check
                    plan = {
                        "checks": [
                            {**c, "argv": FIT} if c["argv"] == UNFIT else c
                            for c in plan["checks"]
                        ]
                    }
                elif first_run and "could not be used" not in latest:
                    plan = {**plan, "title": "A title " * 12}
                delta = {"content": f"```json\n{json.dumps(plan)}\n```"}
            elif (
                Model.internet
                and "Review the combined changes" in prompt
                and "SCENARIO-STEER" in prompt
                and not any(m.get("role") == "tool" for m in messages[users[0] :])
            ):
                fetch = {"name": "webfetch", "arguments": json.dumps({"url": PAGE})}
                delta = {
                    "tool_calls": [
                        {
                            "index": 0,
                            "id": f"call_{len(self.seen)}",
                            "type": "function",
                            "function": fetch,
                        }
                    ]
                }
                finish = "tool_calls"
            elif (
                "Review the combined changes" in prompt
                and "SCENARIO-SCREEN" in prompt
                and not any(m.get("role") == "tool" for m in messages[users[0] :])
            ):  # open the pictures, as a model that reads images would
                delta = {
                    "tool_calls": [
                        {
                            "index": number,
                            "id": f"call_{len(self.seen)}_{number}",
                            "type": "function",
                            "function": {
                                "name": "read",
                                "arguments": json.dumps(
                                    {"path": f"_factory_review/screenshots/{name}"}
                                ),
                            },
                        }
                        for number, name in enumerate(("index.txt", "1-640x480.png"))
                    ]
                }
                finish = "tool_calls"
            elif "Review the combined changes" in prompt:
                review = {
                    "change_set": re.search(r"CS-[A-Z2-7]{8}", prompt)[0],
                    "decision": "approve",
                    "findings": [],
                    "notes": "Small and tested.",
                }
                if "SCENARIO-FIX" in prompt and "earlier_findings" not in prompt:
                    finding = {"path": "half.txt", "line": 1, "text": "Only half."}
                    review.update(decision="changes-requested", findings=[finding])
                doubt = ""
                if "SCENARIO-MOVE" in prompt and Model.unreadable:
                    review, doubt = {}, "I cannot tell.\n"
                if first_run and "could not be read" not in latest:
                    review["change_set"] = "b" * 40
                    doubt = "The value in the template does not match the repository.\n"
                delta = {"content": f"{doubt}```json\n{json.dumps(review)}\n```"}
            else:
                answered = any(
                    "Answer to your request" in _text(messages[i]) for i in users
                )
                script = _script(prompt, answered)
                done = sum(1 for m in messages[users[0] :] if m.get("role") == "tool")
                if done < len(script):
                    name, arguments = script[done]
                    delta = {
                        "tool_calls": [
                            {
                                "index": 0,
                                "id": f"call_{len(self.seen)}",
                                "type": "function",
                                "function": {
                                    "name": name,
                                    "arguments": json.dumps(arguments),
                                },
                            }
                        ]
                    }
                    finish = "tool_calls"
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        usage = {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
        for chunk in (
            {"choices": [{"index": 0, "delta": delta}]},
            {
                "choices": [{"index": 0, "delta": {}, "finish_reason": finish}],
                "usage": usage,
            },
        ):
            head = {"id": "x", "object": "chat.completion.chunk", "created": 0}
            line = json.dumps({**head, "model": body["model"], **chunk})
            self.wfile.write(f"data: {line}\n\n".encode())
        self.wfile.write(b"data: [DONE]\n\n")


# ---- the workspace -----------------------------------------------------------
class Box:
    class BoxError(Exception):
        pass

    def __init__(self, config):
        self.config = config

    def state_root(self):
        return Path(self.config["state"])

    def data(self):
        return {"id": WORKSPACE, "project": self.config["project"]}

    def find_workspace(self, project=None, workspace=None):
        return Path(self.config["registration"]), self.data()


class Command(list):
    environment = None


class Host:
    """What ``WorkspaceHost`` does, without Podman or an owner process."""

    box = oc_box

    def __init__(self, config):
        self.config = config
        self.data = {"container": "oc-box-smoke", "home": config["engine_home"]}
        self.data["project"] = config["project"]

    def project(self):
        return self.config["project"]

    def owner_ready(self):
        return True

    @contextlib.contextmanager
    def attach(self):
        yield {"port": self.config["port"], "password": PASSWORD}

    @contextlib.contextmanager
    def lease(self):
        yield lambda: True

    def identity(self):
        return ("c" * 64, "2026-01-01T00:00:00Z", 1)

    def stop_baseline(self):
        return "baseline"

    def stop_unchanged(self, baseline):
        return True

    def server(self, connection):
        return connection["port"], connection["password"]

    def local_limits(self):
        return 1

    def engine_command(self, connection, script):
        # The real command without its "podman exec": what runs in the container
        # starts with "env -i", so it gets nothing from this process.
        real = _ENGINE_COMMAND(self, connection, script)
        inside = real[real.index("/usr/bin/env") :]
        # Only what another smoke adds on purpose, such as its test CA.
        extra = self.config.get("engine_env", {})
        inside[2:2] = [f"{name}={value}" for name, value in extra.items()]
        command = Command(
            [
                "/bin/sh",
                "-c",
                'log=$1; shift; "$@" 2>>"$log.err" | tee -a "$log"',
                "sh",
                self.config["engine_log"],
                *inside,
            ]
        )
        command.environment = {"PATH": "/usr/bin:/bin"}
        return command

    def admission(self, timeout):
        return contextlib.nullcontext()

    # The host's own reading and writing of the checkout, which needs no Podman.
    verify = factory_orch_host.WorkspaceHost.verify
    line_endings = factory_orch_host.WorkspaceHost.line_endings
    unprotected = factory_orch_host.WorkspaceHost.unprotected
    before_workspace_write = factory_orch_host.WorkspaceHost.before_workspace_write
    apply = factory_orch_host.WorkspaceHost.apply
    recover = factory_orch_host.WorkspaceHost.recover

    def mounted(self):
        return frozenset()

    def _registered(self, descriptor):
        return True


def serve(config):
    """The detached coordinator, as ``factory serve --detached`` runs it."""
    log = open(config["serve_log"], "a", buffering=1)
    os.dup2(log.fileno(), 2)
    os.dup2(log.fileno(), 1)
    box = Box(config)
    path, _ = box.find_workspace()
    Path(config["pid_file"]).write_text(str(os.getpid()))
    with factory_service._state_directory(path, WORKSPACE) as directory:
        address = factory_client.address(
            WORKSPACE, state_root=box.state_root(), create=True
        )
        orchestrator = factory_orch.Orchestrator(
            Host(config), directory, WORKSPACE, uuid.uuid4().hex
        )
        # This smoke answers a website question; one scenario keeps the default.
        orchestrator.ask_websites = not config.get("open_network")
        factory_service._listen(
            address,
            orchestrator,
            lambda: not os.path.exists(config.get("window_closed", "")),
            detached=True,
        )
    return 0


def api(config, method, path, body=None):
    token = base64.b64encode(f"opencode:{PASSWORD}".encode()).decode()
    connection = http.client.HTTPConnection("127.0.0.1", config["port"], timeout=60)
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


def launched_workspace(work, home, project):
    """Write into ``home`` what the launcher writes into a workspace, and return
    the environment it gives that workspace's OpenCode server."""
    host = work / "host-config"
    (host / "opencode").mkdir(parents=True)
    (host / "opencode/AGENTS.md").write_text(OWN_WORDS + "\n")
    refusal = {"action": "shell", "resource": "touch *", "effect": "deny"}
    own = {"permissions": [refusal], **json.loads(mcp_config("workspacetool"))}
    (host / "opencode/opencode.json").write_text(json.dumps(own))
    said = subprocess.run(
        [OPENCODE, "--version"], capture_output=True, text=True, check=True
    ).stdout
    data = {
        "id": WORKSPACE,
        "home": str(home),
        "project": str(project),
        "container": "oc-box-smoke",
        "opencode_version": re.search(r"\d+\.\d+\.\d+", said)[0],
    }
    with patch.dict(os.environ, {"XDG_CONFIG_HOME": str(host)}):
        payload = oc_box.config_archive(data)
        environment = oc_box.container_env(data)
    sync_config.sync_config(str(home), payload, data["opencode_version"])
    return environment


def start_workspace_server(work, project, model_port):
    """A stock server standing in for the workspace's own, with synthetic keys."""
    home = work / "server-home"
    for name in (".local/share", ".local/state", ".cache", "tmp"):
        (home / name).mkdir(parents=True, exist_ok=True)
    (home / "slow.js").write_text(SLOW_PLUGIN)
    workspace = work / "engine-home"  # where the engine looks, as in a workspace
    launch = launched_workspace(work, workspace, project)
    upstream = f"http://127.0.0.1:{model_port}"
    limit = {"context": 100000, "output": 4000}
    config = {
        "providers": {
            "fake": {
                "package": "aisdk:@ai-sdk/openai-compatible",
                "settings": {"baseURL": upstream + "/v1"},
                "models": {"m": {"name": "Fake", "limit": limit}},
            },
            "unused": {
                "package": "aisdk:@ai-sdk/openai-compatible",
                "settings": {"baseURL": upstream + "/x/v1", "apiKey": OTHERS[1]},
                "headers": {"x-secret": OTHERS[2]},
                "models": {"u": {"name": "Unused", "limit": limit}},
            },
            "groq": {"settings": {"baseURL": upstream + "/groq/v1"}},
        }
    }
    own = json.loads(launch["OPENCODE_CONFIG_CONTENT"])
    config = {**own, **config, "plugins": [*own["plugins"], str(home / "slow.js")]}
    env = {
        "PATH": "/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "HOME": str(home),
        "TMPDIR": str(home / "tmp"),
        "XDG_CONFIG_HOME": str(workspace / ".config"),
        "OPENCODE_CONFIG": launch["OPENCODE_CONFIG"],
        "OPENCODE_DISABLE_SANDBOX": launch["OPENCODE_DISABLE_SANDBOX"],
        "OC_BOX_CONTAINER": launch["OC_BOX_CONTAINER"],
        "XDG_DATA_HOME": str(home / ".local/share"),
        "XDG_STATE_HOME": str(home / ".local/state"),
        "XDG_CACHE_HOME": str(home / ".cache"),
        "OPENCODE_PASSWORD": PASSWORD,
        "OPENCODE_CONFIG_CONTENT": json.dumps(config),
        "OPENCODE_DISABLE_AUTOUPDATE": "1",
        "OPENCODE_DISABLE_MODELS_FETCH": "1",
        "OPENCODE_DISABLE_LSP_DOWNLOAD": "true",
        "GROQ_API_KEY": ENV_KEY,
        "MISTRAL_API_KEY": OTHERS[3],
    }
    return serve_stock(env, project)


def serve_stock(env, project):
    """A stock server on a free loopback port; returns ``(process, port)``."""
    process = subprocess.Popen(
        [OPENCODE, "serve", "--stdio", "--hostname", "127.0.0.1", "--port", "0"],
        env=env,
        cwd=project,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    line = b""
    deadline = time.monotonic() + 90
    while b"\n" not in line and time.monotonic() < deadline:
        if select.select([process.stdout], [], [], 1)[0]:
            chunk = os.read(process.stdout.fileno(), 4096)
            if not chunk:
                break
            line += chunk
    port = int(json.loads(line)["url"].rsplit(":", 1)[1])
    return process, port


def connect_key(config, project, integration, key, providers=()):
    """Store a synthetic key once ``providers``, or the integration's own, are loaded."""
    query = urlencode({"location[directory]": str(project)})
    wanted = set(providers) or {integration}
    for _ in range(120):
        _, listing = api(config, "GET", f"/api/model?{query}")
        if wanted <= {m["providerID"] for m in (listing or {}).get("data") or []}:
            break
        time.sleep(0.5)
    status, _ = api(
        config,
        "POST",
        f"/api/integration/{integration}/connect/key?{query}",
        {"key": key},
    )
    check(f"synthetic {integration} key stored", status == 204, status)


def connect_keys(config, project):
    for integration, key in (("fake", CHOSEN), ("openai", OTHERS[0])):
        # Not "openai": it is listed only once it has a key, so that wait ran out.
        connect_key(config, project, integration, key, ("fake", "groq"))
    query = urlencode({"location[directory]": str(project)})
    _, listing = api(config, "GET", f"/api/model?{query}")
    return next(
        f"groq/{m['id']}"
        for m in listing["data"]
        if m["providerID"] == "groq"
        and m["enabled"]
        and m.get("type") in (None, "chat")
    )


def git(project, *args):
    return subprocess.run(
        ["git", "-C", str(project), *args],
        check=True,
        capture_output=True,
        text=True,
        env={
            "PATH": "/usr/bin:/bin",
            "HOME": "/nonexistent",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_AUTHOR_NAME": "User",
            "GIT_AUTHOR_EMAIL": "user@example.invalid",
            "GIT_COMMITTER_NAME": "User",
            "GIT_COMMITTER_EMAIL": "user@example.invalid",
        },
    ).stdout


def snapshot_of(project):
    files = {}
    for path in sorted(project.rglob("*")):
        relative = path.relative_to(project).as_posix()
        if path.is_file() and not relative.startswith(".git/"):
            files[relative] = path.read_bytes()
    return files, git(project, "rev-parse", "HEAD"), git(project, "status", "--short")


def cli(box, *arguments, stdin=b""):
    """``oc-box factory ...``: returns (exit status or message, stdout)."""
    output = io.StringIO()
    previous = sys.stdin
    sys.stdin = io.TextIOWrapper(io.BytesIO(stdin), encoding="utf-8")
    try:
        with contextlib.redirect_stdout(output):
            status = factory_cli.cli(box, list(arguments))
    except box.BoxError as error:
        status = str(error)
    finally:
        sys.stdin = previous
    return status, output.getvalue()


def show(box, run_id):
    status, output = cli(box, "show", run_id, "--json")
    if status != 0:
        raise RuntimeError(status)
    return json.loads(output)["run"]


def written(box, run_id):
    """The ``--write-set`` a user copies from what ``show`` prints."""
    return "--write-set", show(box, run_id)["result"]["write_set"]


def start_run(box, goal, *options):
    return start_run_as(box, "fake/m", goal, *options)


def start_run_as(box, model, goal, *options):
    status, output = cli(box, "goal", "--model", model, *options, stdin=goal.encode())
    check(f"goal: {goal[:40]}", status == 0, (status, output))
    return re.search(r"F-[0-9a-f]{16}", output)[0]


def wait_for(box, run_id, done, seconds=240):
    deadline = time.monotonic() + seconds
    while True:
        run = show(box, run_id)
        if done(run) or time.monotonic() > deadline:
            return run
        time.sleep(0.3)


def settled(run):
    return run["state"] in ("ready", "failed", "stopped", "uncertain")


def running(*argv):
    """Process IDs, anywhere, running exactly this command."""
    wanted = b"\0".join(a.encode() for a in argv) + b"\0"
    found = []
    for name in os.listdir("/proc"):
        if name.isdigit():
            with contextlib.suppress(OSError):
                if Path(f"/proc/{name}/cmdline").read_bytes() == wanted:
                    found.append(int(name))
    return found


def until(condition, seconds=30):
    deadline = time.monotonic() + seconds
    while not condition() and time.monotonic() < deadline:
        time.sleep(0.2)
    return condition()


def agent_settings(config):
    """``(formatter, lsp)`` of each builder's server of this smoke that runs now;
    others on the machine run their own Factory agents."""
    found = set()
    own = str(Path(config["pid_file"]).parent).encode()
    for name in os.listdir("/proc"):
        if name.isdigit():
            with contextlib.suppress(OSError, ValueError):
                entries = Path(f"/proc/{name}/environ").read_bytes().split(b"\0")
                if not any(own in entry for entry in entries):
                    continue
                for entry in entries:
                    key, _, value = entry.partition(b"=")
                    if key == b"OPENCODE_CONFIG_CONTENT" and b"note.py" in value:
                        settings = json.loads(value)
                        found.add((settings.get("formatter"), settings.get("lsp")))
    return found


def kill_coordinator(config):
    pid = int(Path(config["pid_file"]).read_text())
    os.kill(pid, 9)

    def dead():
        with contextlib.suppress(ChildProcessError):
            os.waitpid(pid, os.WNOHANG)
        try:
            return Path(f"/proc/{pid}/stat").read_text().rsplit(") ")[1][0] == "Z"
        except OSError:
            return True

    until(dead, 10)


def stop_coordinator(config):
    """No smoke leaves a detached coordinator behind, however it ended."""
    try:
        pid = int(Path(config["pid_file"]).read_text())
        argv = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
    except (OSError, ValueError):
        return
    own = str(Path(config["pid_file"]).with_name("config.json")).encode()
    if own in argv:  # still ours, not a reused number
        kill_coordinator(config)


def interrupt_an_apply(config, project):
    """Leave a real apply unfinished: it wrote, then died before committing."""
    base = git(project, "rev-parse", "HEAD").strip()
    old = git(project, "rev-parse", "HEAD:README.md").strip()
    entry = ("100644", old), "100644", b"half written\n"
    writeset = factory_writeset.WriteSet(base, {"README.md": entry})
    write = factory_checkout._write

    def die(*args):
        write(*args)
        raise KeyboardInterrupt

    def no_rollback(*args):
        raise KeyboardInterrupt

    # The coordinator's own folder, so its journal is what recovery follows.
    state = os.open(
        Path(config["registration"]).parent / "factory", os.O_RDONLY | os.O_DIRECTORY
    )
    try:
        with (
            patch.object(factory_checkout, "_write", die),
            patch.object(factory_checkout, "_undo", no_rollback),
            contextlib.suppress(KeyboardInterrupt),
        ):
            journal = factory_checkout.Journal(state)
            factory_checkout.apply(str(project), writeset, journal=journal)
    finally:
        os.close(state)


def run_folder(config, run_id):
    return Path(config["engine_home"], ".local/state/oc-box-factory/runs", run_id)


def files_containing(root, secrets):
    found = []
    for path in Path(root).rglob("*"):
        if path.is_file() and not path.is_symlink():
            with contextlib.suppress(OSError):
                data = path.read_bytes()
                found += [(str(path), s) for s in secrets if s.encode() in data]
    return found


def drive(box, config, project, reviewer):
    goal = (
        b"Add a greet(name) function and a unit test for it. "
        b"(REPLACED-CHECK, LONG-COMMAND)"
    )
    status, output = cli(
        box,
        "goal",
        "--model",
        "fake/m",
        "--reviewer",
        reviewer,
        "--agents",
        "2",
        stdin=goal,
    )
    check("factory goal starts a detached coordinator", status == 0, (status, output))
    run_id = re.search(r"F-[0-9a-f]{16}", output)[0]
    before = snapshot_of(project)

    answered, seen, shown_plan, settings = [], set(), False, set()
    deadline = time.monotonic() + 420
    while time.monotonic() < deadline:
        run = show(box, run_id)
        seen.add(run["state"])
        if run["state"] == "awaiting_plan" and not shown_plan:
            shown_plan = True
            check(
                "the plan has two tasks and two checks",
                len(run["plan"]["tasks"]) == 2 and len(run["plan"]["checks"]) == 2,
                run["plan"],
            )
            replaced = run["plan"]["checks"][1]
            check(
                "the failing check was replaced, and the plan says so",
                (replaced["argv"], replaced.get("replaced")) == (FIT, UNFIT),
                replaced,
            )
            check(
                "the check was tried on the unchanged code, where there is no test",
                run["plan"]["checks"][0]["baseline"] == "failed",
                run["plan"]["checks"],
            )
            status, output = cli(box, "show", run_id)
            check("show prints the plan", "approve-plan" in output, output)
            status, _ = cli(box, "approve-plan", run_id)
            check("approve-plan", status == 0, status)
        for request in run["requests"]:
            key = request["id"]
            if key in {a[0] for a in answered}:
                continue
            settings |= agent_settings(config)
            if request["kind"] == "network":
                status, _ = cli(box, "answer", run_id, key, "deny")
            elif request["resources"] == ["sleep 6"]:
                status, _ = cli(
                    box, "message", run_id, "t2", stdin=b"Keep the test short."
                )
                check("message to a waiting builder", status == 0, status)
                status, _ = cli(box, "answer", run_id, key, "run")
            elif request["action"] == "edit":
                status, _ = cli(box, "answer", run_id, key, "deny")
            elif request["resources"] == ["rm -rf build"]:
                status, _ = cli(
                    box,
                    "answer",
                    run_id,
                    key,
                    "deny",
                    "--reply",
                    stdin=b"Leave the build folder alone.",
                )
            else:
                status, _ = cli(box, "answer", run_id, key, "once")
            answered.append((key, request["kind"], request, status))
        if run["state"] in ("ready", "failed", "stopped", "uncertain"):
            break
        time.sleep(0.3)

    _, printed = cli(box, "show", run_id)
    print(printed)
    run = show(box, run_id)
    check("the run is ready", run["state"] == "ready", (run["state"], run["reason"]))
    for agent, told in (
        ("planner", "title must be one line of 1 to 80 bytes"),
        ("r1", "Your review could not be read: change_set must be exactly CS-"),
        ("r2", "Your review could not be read: change_set must be exactly CS-"),
    ):
        _, said = cli(box, "transcript", run_id, agent)
        check(f"{agent} was asked once more, and why", said.count(told) == 1, said)
    check(
        "it passed through planning, approval and building",
        {"awaiting_plan", "building"} <= seen,
        seen,
    )
    kinds = [(a[1], a[2]["action"], a[3]) for a in answered]
    for key, kind, request, status in answered:
        asked = request["host"] or "; ".join(request["resources"])
        print(
            f"question {key} from {request['agent_id']}: {kind} {asked[:80]} ({status})"
        )
    asked = {r for a in answered for r in a[2]["resources"]}
    check(
        "the builders' commands are asked, though the workspace allows its own",
        {"rm -rf build", "sleep 6"} <= asked,
        asked,
    )
    for label, command in (("heredoc", LONG), ("command", LONG_SLEEP)):
        asked_for = [a for a in answered if a[2]["resources"][:1] == [command]]
        check(
            f"a long {label} is asked whole, allowed once, and offers no run",
            [(a[3], protocol.request_answers(a[2])) for a in asked_for]
            == [(0, ("once", "deny"))],
            asked_for,
        )
    check(
        "agents that ask run no formatter or language server",
        settings == {(False, False)},
        settings,
    )
    check(
        "an edit of configuration is asked",
        any(
            a[2]["action"] == "edit" and a[2]["resources"] == [".opencode/notes.md"]
            for a in answered
        ),
        answered,
    )
    _, changed = cli(box, "diff", run_id)
    check(
        "a command the user's rules refuse is neither asked nor run",
        REFUSED not in asked and "refused.txt" not in changed,
        (asked, changed),
    )
    systems = [r["system"] for r in Model.seen if "Your task (" in r["prompt"]]
    check(
        "builders have the user's instructions",
        systems and all(OWN_WORDS in text for text in systems),
        systems[:1],
    )
    untrue = ("oc-box environment for this launch", "host.containers.internal")
    check(
        "no agent is told what is true of the workspace's own session",
        not any(word in r["system"] for r in Model.seen for word in untrue),
        [r["system"][-800:] for r in Model.seen if untrue[0] in r["system"]][:1],
    )
    check(
        "permission questions were asked and answered",
        any(k == "permission" and s == 0 for k, _, s in kinds),
        kinds,
    )
    check(
        "the network question was asked and denied",
        any(
            k == "network" and a[2]["host"] == "docs.example.test"
            for a in answered
            for k in [a[1]]
        ),
        kinds,
    )
    note = [n for n in run["notes"] if n["text"] == NOTE]
    check(
        "the note reached t2", note and note[0]["delivery"] == "delivered", run["notes"]
    )
    check(
        "t2's model saw the note as information from t1",
        any(
            "Information from another agent (t1, interface)" in user
            for request in Model.seen
            if "Your task (t2," in request["prompt"]
            for user in request["users"]
        ),
    )
    results = {
        task: [
            result
            for request in Model.seen
            if f"Your task ({task}," in request["prompt"]
            for result in request["results"]
        ]
        for task in ("t1", "t2")
    }
    check(
        "the gate refused the denied site",
        any("403" in r for r in results["t2"]),
        results["t2"][-3:],
    )
    check(
        "'for this run' approved the next matching command without asking",
        not any(a[2]["resources"] == ["sleep 1"] for a in answered),
    )
    check(
        "the denial reply reached t1, which went on",
        any("Leave the build folder alone." in r for r in results["t1"]),
        results["t1"][-3:],
    )
    check(
        "the message reached t2 as the user's",
        any(
            "Message from the user:\nKeep the test short." in user
            for request in Model.seen
            if "Your task (t2," in request["prompt"]
            for user in request["users"]
        ),
    )
    check(
        "two builders finished",
        [a["state"] for a in run["agents"] if a["role"] == "builder"]
        == ["done", "done"],
        run["agents"],
    )
    _, said = cli(box, "transcript", run_id, "planner")
    check(
        "the planner was shown the failure once, and kept one check",
        said.count("You may revise the checks this once.") == 1
        and "NO TESTS RAN" in said,
        said,
    )
    result = run["result"]
    check(
        "the checks passed and both reviews approve",
        result
        and [c["state"] for c in result["checks"]] == ["passed", "passed"]
        and [r["decision"] for r in result["reviews"]] == ["approve", "approve"],
        result,
    )
    _, printed = cli(box, "show", run_id)
    check(
        "the results say the check was replaced, and ask for it",
        "The planner replaced: python3 -c 'import no_such_module'" in printed
        and result["apply"]["needs"] == ["replaced"]
        and "--ack-replaced" in printed,
        printed,
    )
    check(
        "the reviewers are told both commands",
        any(
            "Review the combined" in r["prompt"] and "replaced_command" in r["prompt"]
            for r in Model.seen
        ),
    )
    keys = {r["auth"] for r in Model.seen if "Review the combined" in r["prompt"]}
    check("the reviewer used the environment key", keys == {f"Bearer {ENV_KEY}"}, keys)
    keys = {r["auth"] for r in Model.seen if "Your task (" in r["prompt"]}
    check("builders used the stored key", keys == {f"Bearer {CHOSEN}"}, keys)
    offered = {
        role: {
            tool
            for r in Model.seen
            if r["tools"] and r["prompt"].startswith(start)
            for tool in r["tools"]
        }
        for role, start in (
            ("planner", "You are the planner"),
            ("reviewer", "Review the combined"),
        )
    }
    check(
        "the planner can reach the web but cannot edit or run anything",
        {"read", "websearch"} | fetch_tools() <= offered["planner"]
        and not offered["planner"] & {"execute", "shell", "write", "edit", "patch"},
        offered["planner"],
    )
    check(
        "reviewers had only read tools",
        offered["reviewer"] == {"glob", "grep", "read"},
        offered["reviewer"],
    )
    check("the original is unchanged before apply", snapshot_of(project) == before)

    status, diff = cli(box, "diff", run_id)
    check("diff shows both files", "greet.py" in diff and "test_greet.py" in diff, diff)
    status, output = cli(box, "output", run_id, "Unit tests")
    check(
        "output shows the check's output",
        status == 0 and "OK" in output,
        (status, output),
    )
    status, output = cli(box, "transcript", run_id, "t1")
    check("transcript shows t1's tool calls", "shell" in output, output)

    # At rest: run data and agents' folders never hold a key.
    leaked = files_containing(
        config["engine_home"], (CHOSEN, ENV_KEY, *OTHERS, PASSWORD)
    )
    check("no key in the engine's files while ready", not leaked, leaked)
    other = "0" * len(result["head"])
    status, output = cli(box, "apply", run_id, "--head", other, *written(box, run_id))
    check("apply refuses another head", status != 0, (status, output))
    named = ("--head", result["head"], *written(box, run_id))
    status, output = cli(box, "apply", run_id, *named)
    check(
        "apply refuses replaced checks that were not confirmed",
        status != 0 and "replaced checks" in str(status),
        (status, output),
    )
    (project / "greet.py").write_text("mine\n")
    acknowledged = (*named, "--ack-replaced")
    status, output = cli(box, "apply", run_id, *acknowledged)
    check(
        "apply refuses an overlapping local file",
        status != 0 and "checkout" in str(status).lower(),
        (status, output),
    )
    check(
        "the refused apply left the file alone",
        (project / "greet.py").read_text() == "mine\n",
    )
    (project / "greet.py").unlink()
    status, output = cli(box, "apply", run_id, *acknowledged)
    check("apply writes the checkout", status == 0, (status, output))
    check(
        "the files are applied and uncommitted",
        (project / "greet.py").read_text() == GREET
        and (project / "test_greet.py").read_text() == TEST
        and git(project, "rev-parse", "HEAD") == before[1]
        and "greet.py" in git(project, "status", "--short"),
    )
    check("the run is applied", show(box, run_id)["state"] == "applied")
    check(
        "stored results are removed after apply",
        until(lambda: not run_folder(config, run_id).exists()),
    )

    state = Path(config["registration"]).parent / "factory/orch-v1.json"
    saved = state.read_text()
    check(
        "the state file holds run facts only",
        "greet" not in saved.lower() and NOTE not in saved and run_id in saved,
        saved,
    )
    everything = (CHOSEN, ENV_KEY, *OTHERS)
    leaked = []
    for name in ("engine_log", "serve_log"):
        for path in (Path(config[name]), Path(config[name] + ".err")):
            if path.exists():
                data = path.read_text(errors="replace")
                leaked += [(path.name, s) for s in (*everything, PASSWORD) if s in data]
    check("no key in any engine reply, event or log", not leaked, leaked)
    leaked = [s for s in everything if s in printed or s in saved]
    check("no key in CLI output or saved state", not leaked, leaked)


def drive_conflict(box, config, project, reviewer):
    """Two builders collide; a resolver merges; the run survives a kill."""
    git(project, "add", "-A")
    git(project, "commit", "-qm", "greeting")
    before = snapshot_of(project)
    run_id = start_run(
        box,
        "SCENARIO-CONFLICT: both edit the README.",
        "--reviewer",
        reviewer,
        "--approval",
        "start",
    )
    asked = answer_until_settled(box, run_id)
    run = show(box, run_id)
    check("the conflicting run is ready", run["state"] == "ready", run)
    resolver = [r for r in asked.values() if r["agent_id"] == "resolver"]
    _, changed = cli(box, "diff", run_id)
    check(
        "the resolver's command is asked; the refused one is neither asked nor run",
        [r["resources"][0].split()[0] for r in resolver] == ["printf"]
        and "refused.txt" not in changed,
        (asked, changed),
    )
    result = run["result"] or {}
    check("the conflict was listed", result.get("conflicts") == ["README.md"], result)
    check(
        "a resolver agent merged it",
        [a["state"] for a in run["agents"] if a["id"] == "resolver"] == ["done"],
        run["agents"],
    )
    _, diff = cli(box, "diff", run_id)
    check("the diff holds the merged line", "+From t1 and t2." in diff, diff)
    check("still unchanged before apply", snapshot_of(project) == before)

    kill_coordinator(config)
    run = wait_for(box, run_id, lambda r: r["result"] is not None, 120)
    check(
        "a new coordinator reopened the stored results",
        run["state"] == "ready" and run["result"]["head"] == result.get("head"),
        run,
    )
    check("titles are not saved", run["title"] == run_id, run["title"])

    original = (project / "README.md").read_text()
    interrupt_an_apply(config, project)
    check(
        "an apply was left unfinished",
        (project / "README.md").read_text() == "half written\n",
    )
    status, output = cli(
        box, "apply", run_id, "--head", result["head"], *written(box, run_id)
    )
    check(
        "apply asks for recovery first",
        status != 0 and "recover" in str(status),
        (status, output),
    )
    check("the run offers recovery", show(box, run_id)["recoverable"])
    _, listing = cli(box, "runs")
    check("the run list shows it", "[recover available]" in listing, listing)
    status, output = cli(box, "recover", run_id)
    check(
        "recover puts the original back",
        status == 0 and (project / "README.md").read_text() == original,
        (status, output),
    )
    check("nothing is left to recover", not show(box, run_id)["recoverable"])
    status, output = cli(
        box, "apply", run_id, "--head", result["head"], *written(box, run_id)
    )
    check("apply after a restart", status == 0, (status, output))
    check(
        "the merged line is in the checkout",
        (project / "README.md").read_text() == "A greeting project.\nFrom t1 and t2.\n",
    )
    git(project, "add", "-A")
    git(project, "commit", "-qm", "merged")


def retry_once(box, run_id, agent_id, reason):
    """Wait until ``agent_id`` is held for the user, then retry it."""
    offer = {"action": "retry", "agent_id": agent_id}
    answer_until_settled(box, run_id, done=lambda run: offer in run["offers"])
    run = show(box, run_id)
    agent = next((a for a in run["agents"] if a["id"] == agent_id), {})
    check(
        f"a failed {agent_id} waits for the user, its run unfinished",
        offer in run["offers"]
        and run["group"] == "needs_you"
        and (agent.get("failure") or {}).get("reason") == reason,
        run,
    )
    status, output = cli(box, "retry", run_id, agent_id)
    check(f"{agent_id} is retried", status == 0, (status, output))


def answer_until_settled(box, run_id, seconds=240, done=None):
    """Allow each question once; returns them by ID."""
    asked, deadline = {}, time.monotonic() + seconds
    while time.monotonic() < deadline:
        run = show(box, run_id)
        for request in run["requests"]:
            if request["id"] not in asked:
                asked[request["id"]] = request
                cli(box, "answer", run_id, request["id"], "once")
        if settled(run) or (done and done(run)):
            break
        time.sleep(0.3)
    return asked


def drive_planted(box, project, *, retried=False):
    """What one builder leaves in its work must not steer or run in the resolver,
    whose copy holds that work. With ``retried``, a builder and the resolver fail
    once and are tried again."""
    (project / "AGENTS.md").write_text(f"{BASE_WORDS}\n")
    (project / "notes").mkdir()
    (project / "notes/AGENTS.md").write_text("Notes rules.\n")
    (project / "notes/guide.md").write_text("Notes.\n")
    git(project, "add", "-A")
    git(project, "commit", "-qm", "rules")
    scenario = "SCENARIO-RETRY " * retried + "SCENARIO-CONFLICT-PLANTED"
    first = len(Model.seen)  # what the model is asked from here on
    run_id = start_run(box, f"{scenario}: both edit the README.", "--approval", "start")
    if retried:
        retry_once(box, run_id, "t1", "blocked")
        retry_once(box, run_id, "resolver", "conflicts")
    answer_until_settled(box, run_id)
    run = show(box, run_id)
    _, diff = cli(box, "diff", run_id)
    files = [item["path"] for item in (run["result"] or {}).get("files", [])]
    check(
        "a builder's plugin did not run in the resolver",
        run["state"] == "ready" and "planted-ran.txt" not in files,
        run,
    )
    used = {a["id"]: (a["usage"] or {}).get("requests", 0) for a in run["agents"]}
    total = (run["usage"] or {}).get("requests", 0)
    check(
        "usage is said for each agent, and the run's total keeps every attempt",
        all(used.values())
        and (total > sum(used.values()) if retried else total == sum(used.values())),
        (run["usage"], used),
    )
    check(
        "the builder's files are still in the result",
        ".opencode/plugins/planted.js" in diff and f"+{PLANTED_WORDS}" in diff,
        diff,
    )
    check(
        "the collided instructions were settled where they belong",
        "notes/AGENTS.md" in files
        and "+settled" in diff
        and not any("factory-collided" in name for name in files),
        (run["result"], diff),
    )
    seen = [
        r["messages"]
        for r in Model.seen[first:]
        if "Git conflict markers" in r["prompt"] and "PLANTED:" in r["prompt"]
    ]
    check(
        "the resolver read beside the builder's instructions without taking them",
        any("Guide." in m and "Notes." in m for m in seen)
        and not any(PLANTED_WORDS in m for m in seen),
        seen[-1:],
    )
    check(
        "the resolver has the instructions of the user's own commit",
        any(BASE_WORDS in r["system"] for r in Model.seen if r["messages"] in seen),
    )
    cli(box, "discard", run_id)
    git(project, "rm", "-qr", "AGENTS.md", "notes")
    git(project, "commit", "-qm", "no rules")


def drive_screenshots(box, project):
    """A screenshot check: tried, run, shown to the reviewers and saved."""
    sockets = factory_sandbox.unix_sockets(factory_sandbox.landlock_abi())
    if not browser_here(sockets):
        print("SKIP screenshot checks: no Chromium that starts here")
        return
    fonts = Path("/usr/share/fonts").rglob("*")
    if not any(path.suffix in (".ttf", ".otf", ".ttc") for path in fonts):
        print("SKIP screenshot checks: no font is installed")
        return
    first = len(Model.seen)
    options = ("--approval", "start", "--permissions", "auto")
    run_id = start_run(box, "SCENARIO-SCREEN: show the project.", *options)
    run = wait_for(box, run_id, settled)
    seen = Model.seen[first:]
    checks = (run["result"] or {}).get("checks") or []
    _, said = cli(box, "output", run_id, "Page")
    check(
        "a screenshot check runs and passes",
        run["state"] == "ready" and [c["state"] for c in checks] == ["passed"],
        (run["state"], checks, said),
    )
    check(
        "the planner was offered screenshot checks",
        any(
            "oc-box-screenshot" in r["prompt"]
            for r in seen
            if "You are the planner" in r["prompt"]
        ),
    )
    check(
        "reviewers are told where the pictures are",
        any(
            "_factory_review/screenshots/" in r["prompt"]
            for r in seen
            if r["prompt"].startswith("Review the combined")
        ),
    )
    opened = [
        r["results"]
        for r in seen
        if r["prompt"].startswith("Review the combined") and r["results"]
    ]
    check(
        "reviewers can read the pictures",
        opened
        and all("oc-box-screenshot" in results[0] for results in opened)
        and not any("permission." in text for results in opened for text in results),
        [[text[:300] for text in results] for results in opened[:1]],
    )
    folder = project.parent / "screenshots"
    status, printed = cli(
        box, "screenshots", run_id, "Page", "--output", str(folder)
    )
    saved = sorted(folder.glob("*.png")) if folder.is_dir() else []
    check(
        "the command saves the picture and says who made it",
        status == 0
        and [p.name for p in saved] == [f"{run_id}-1-640x480.png"]
        and printed.startswith("Made by agent code"),
        (status, printed, said),
    )
    cli(box, "discard", run_id)


def drive_fix(box, project):
    """A failing check is fixed by a round the user starts, in a copy that the
    first pass's work cannot steer or run in."""
    (project / "AGENTS.md").write_text(f"{BASE_WORDS}\n")
    git(project, "add", "-A")
    git(project, "commit", "-qm", "rules for a fix")
    run_id = start_run(box, "SCENARIO-FIX: write the marker.", "--approval", "start")
    answer_until_settled(box, run_id)
    run = show(box, run_id)
    check(
        "the first result fails its check and keeps its work",
        (run["state"], run["reason"]) == ("failed", "checks"),
        run,
    )
    check("a fix round is offered", {"action": "fix"} in run["offers"], run["offers"])
    first = run["result"]["head"]
    seen = len(Model.seen)
    status, output = cli(box, "fix", run_id)
    check(
        "without --confirm it says the cost and starts nothing",
        status != 0 and "150 model requests" in str(status) and len(Model.seen) == seen,
        (status, output),
    )
    status, output = cli(box, "fix", run_id, "--confirm")
    check("the user starts a fix round", status == 0, (status, output))
    answer_until_settled(box, run_id)
    run = show(box, run_id)
    _, printed = cli(box, "show", run_id)
    print(printed)
    result = run["result"] or {}
    files = [item["path"] for item in result.get("files", [])]
    check(
        "the fix was adopted and its check passes",
        run["state"] == "ready"
        and run["round"]["outcome"] == "adopted"
        and result["head"] != first
        and [c["state"] for c in result["checks"]] == ["passed"],
        run,
    )
    check("the round says what it changed", result["round_files"] == ["fixed.txt"])
    check(
        "the builder's plugin did not run in the fixer", "planted-ran.txt" not in files
    )
    fixer = [r for r in Model.seen[seen:] if "You are the fixer" in r["prompt"]]
    check(
        "the fixer read beside the builder's instructions without taking any",
        any("Guide." in r["messages"] for r in fixer)
        and not any(PLANTED_WORDS in r["messages"] + r["system"] for r in fixer),
        [r["system"][-800:] for r in fixer][-1:],
    )
    check(
        "the fixer has the instructions of the user's own commit",
        fixer and all(BASE_WORDS in r["system"] for r in fixer),
    )
    check(
        "the round has its own allowance",
        run["usage"]["max_requests"] == 450,
        run["usage"],
    )
    check(
        "the first reviewers' objection stays",
        "findings" in result["apply"]["needs"] and result["earlier"],
        result,
    )
    apply = ("apply", run_id, "--head", result["head"], *written(box, run_id))
    apply += ("--ack-flags",)
    status, output = cli(box, *apply, "--round", "1")
    check("apply refuses without that acknowledgement", status != 0, (status, output))
    status, output = cli(box, *apply, "--ack-findings")
    check(
        "apply refuses without naming the round, and says so",
        status != 0 and "--round" in str(status),
        (status, output),
    )
    status, output = cli(box, *apply, "--ack-findings", "--round", "1")
    check(
        "the fixed result is applied",
        status == 0
        and (project / "fixed.txt").read_text() == "ok\n"
        and (project / "half.txt").exists(),
        (status, output),
    )
    git(project, "reset", "-q", "--hard")
    git(project, "clean", "-qfdx")
    git(project, "rm", "-qr", "AGENTS.md")
    git(project, "commit", "-qm", "no rules after the fix")


PAGE, PAGE_WORDS = "https://example.com/", "documentation examples"
STEER_QUESTION = "Which word should the note hold?"
REQUIRED = ("python3", "-c", "print('required')")


def drive_steer(box, config, project, reviewer):
    """A required check, a question before the plan, a revised plan, a second
    reviewer with web access, a saved report, a comment on the result and a
    restart that the report brings the details back after."""
    check_add = ("checks", "--add", "mine", "--protect", "steer.*", "--", *REQUIRED)
    status, output = cli(box, *check_add)
    check("the user requires a check", status == 0, (status, output))
    status, output = cli(box, "reports", "--on")
    check("the user turns reports on", status == 0, (status, output))
    seen = len(Model.seen)
    run_id = start_run(
        box,
        "SCENARIO-STEER: write a note.",
        "--ask-first",
        "--reviewer-web",
        "--reviewer2",
        reviewer,
    )
    run = wait_for(box, run_id, lambda run: run["requests"] or settled(run))
    asked = [(r["kind"], r["message"]) for r in run["requests"]]
    check("the planner asks first", asked == [("question", STEER_QUESTION)], run)
    status, output = cli(
        box, "answer", run_id, run["requests"][0]["id"], "once", "--reply",
        stdin=b"The word steered.",
    )  # fmt: skip
    check("the user answers", status == 0, (status, output))
    run = wait_for(box, run_id, lambda run: run["state"] == "awaiting_plan")
    checks = [(c["name"], c.get("required")) for c in run["plan"]["checks"]]
    check("the plan holds the required check", checks == [("mine", True)], run)
    status, output = cli(box, "revise-plan", run_id, stdin=b"One task only.")
    check("the user asks for changes", status == 0, (status, output))
    run = wait_for(
        box,
        run_id,
        lambda run: run["state"] == "awaiting_plan" and run["plan"]["revision"] == 2,
    )
    check("the plan is revised", len(run["plan"]["tasks"]) == 1, run)
    status, output = cli(box, "approve-plan", run_id)
    check("a revised plan is not approved unnamed", "was revised" in str(status), status)
    status, output = cli(box, "approve-plan", run_id, "--revision", "2")
    check(
        "approve-plan --revision approves the one read",
        status == 0 and "Plan revision 2 approved." in output,
        (status, output),
    )
    answer_until_settled(box, run_id)
    run = show(box, run_id)
    result = run["result"] or {}
    check(
        "the result passes the required check and flags the protected path",
        run["state"] == "ready"
        and [c["state"] for c in result["checks"]] == ["passed"]
        and {"path": "steer.txt", "category": "required-check"} in result["flags"]
        and result["replies"],
        run,
    )
    reviews = [r for r in Model.seen[seen:] if "Review the combined" in r["prompt"]]
    web = [r for r in reviews if "You may check claims" in r["prompt"]]
    plain = [r for r in reviews if r not in web]
    if fetch_tools():
        check(
            "only the second reviewer may fetch web pages",
            web
            and plain
            and all(fetch_tools() <= set(r["tools"]) for r in web)
            and not any(
                {"webfetch", "websearch", "execute"} & set(r["tools"]) for r in plain
            )
            and not any(
                {"websearch", "execute", "shell", "bash"} & set(r["tools"]) for r in web
            ),
            [r["tools"] for r in reviews],
        )
    else:
        notes = [r["notes"] for r in result["reviews"]]
        check(
            "without a webfetch tool no reviewer gets the web, and the run says so",
            plain
            and not web
            and "web" in run["warnings"]
            and not run.get("reviewer_web")
            and not any(n.startswith(protocol.HAD_WEB_TEXT) for n in notes)
            and not any(
                {"webfetch", "websearch", "execute"} & set(r["tools"]) for r in plain
            ),
            (run["warnings"], notes, [r["tools"] for r in reviews]),
        )
    if Model.internet and fetch_tools():
        got = [any(PAGE_WORDS in text for text in r["results"]) for r in web]
        refused = [text for r in plain for text in r["results"]]
        check(
            "reviewer 2 fetched a real page, and reviewer 1 was refused it",
            any(got)
            and refused
            and not any(PAGE_WORDS in text for text in refused),
            (got, refused[:1], [r["results"][:1] for r in web][-1:]),
        )
    head = result["head"]
    status, output = cli(
        box, "fix", run_id, "--comments", "--head", head, "--confirm",
        stdin=b"steer.txt:1: Say changed.",
    )  # fmt: skip
    check("the user comments on a line", status == 0, (status, output))
    answer_until_settled(box, run_id)
    run = show(box, run_id)
    status, diff = cli(box, "diff", run_id)
    check(
        "the fix changes the line and is verified again",
        run["state"] == "ready" and "+changed" in diff,
        run,
    )
    stop_coordinator(config)  # a new one knows no round, and reads the report
    again = wait_for(box, run_id, lambda run: run["result"])
    before, after = run["result"], again["result"]
    status, said = cli(box, "output", run_id, "mine")
    check(
        "after a restart the report brings the review and check details back",
        after.get("from_report")
        and after["reviews"] == before["reviews"]
        and after["checks"] == before["checks"]
        and after["apply"] == before["apply"]
        and (status, said) == (0, "required\n"),
        (status, said, after),
    )
    status, shown = cli(box, "show", run_id)
    keys = ("asked", "round_files", "round_files_total", "earlier")
    check(
        "and what the fix round was asked and that it ran",
        "Say changed." in "".join(after["asked"])
        and all(after.get(key) == before.get(key) for key in keys)
        and again["round"] == run["round"]
        and "Say changed." in shown
        and run["round"]["text"] in shown,
        (status, shown, after),
    )
    suggested = shown.split("Apply: oc-box factory ")[1].splitlines()[0]
    check("the suggested command names the round", " --round 1 " in suggested, shown)
    status, output = cli(box, *suggested.split())
    check(
        "the fixed result is applied",
        status == 0 and (project / "steer.txt").read_text() == "changed\n",
        (status, output),
    )
    status, output = cli(box, "reports", "--show", run_id)
    check(
        "the report holds the goal, the comments and the outcome",
        status == 0
        and "SCENARIO-STEER" in output
        and "One task only." in output
        and "State: applied" in output,
        (status, output),
    )
    cli(box, "reports", "--off")
    cli(box, "checks", "--remove", "mine")
    git(project, "add", "-A")
    git(project, "commit", "-qm", "steered")


def drive_move(box, project):
    """A result without checks whose reviews cannot be read is verified again,
    changed by a message, moved onto a conflicting commit and applied."""
    start = git(project, "rev-parse", "HEAD").strip()
    Model.unreadable = True
    run_id = start_run(box, "SCENARIO-MOVE: greet once.", "--approval", "start")
    answer_until_settled(box, run_id)
    run = show(box, run_id)
    check(
        "unreadable reviews block apply and offer a verification",
        run["state"] == "ready"
        and run["result"]["apply"]["blockers"] == ["review"]
        and {"action": "verify"} in run["offers"],
        run,
    )
    check("the run list says it was not tested", "not tested" in run["summary"])
    Model.unreadable = False
    status, output = cli(box, "verify", run_id, "--confirm")
    check("the user starts a verification", status == 0, (status, output))
    answer_until_settled(box, run_id)
    run = show(box, run_id)
    check(
        "the reviews asked again approve",
        run["round"]["outcome"] == "adopted"
        and [r["decision"] for r in run["result"]["reviews"]] == ["approve"] * 2
        and run["result"]["apply"]["allowed"],
        run,
    )
    check(
        "a clean result offers a fix only with a message",
        {"action": "fix", "needs_message": True} in run["offers"],
        run["offers"],
    )
    status, output = cli(box, "fix", run_id, "--confirm")
    check("without a message no fix starts", status != 0, (status, output))
    seen = len(Model.seen)
    status, output = cli(box, "fix", run_id, "-m", "--confirm", stdin=b"Say bye too.")
    check("a fix with a message starts", status == 0, (status, output))
    answer_until_settled(box, run_id)
    run = show(box, run_id)
    judged = [
        r["prompt"]
        for r in Model.seen[seen:]
        if "Review the combined changes" in r["prompt"]
    ]
    check(
        "the reviewers are told what the user asked",
        judged and all('as follows: ["Say bye too."]' in p for p in judged),
        judged[-1:],
    )
    check(
        "the result says what was asked",
        run["result"]["asked"] == ["Say bye too."]
        and "bye.txt" in [f["path"] for f in run["result"]["files"]],
        run["result"],
    )

    (project / "README.md").write_text("A greeting project.\nThe user's line.\n")
    git(project, "commit", "-qam", "the user's own change")
    new = git(project, "rev-parse", "HEAD").strip()
    head = run["result"]["head"]
    named = ("--head", head, *written(box, run_id))
    status, output = cli(
        box, "apply", run_id, *named, "--round", "2", "--ack-findings"
    )
    check("apply is refused where HEAD moved", status != 0, (status, output))
    run = show(box, run_id)
    check("a move is offered", {"action": "move"} in run["offers"], run)
    seen = len(Model.seen)
    status, output = cli(box, "move", run_id, "--confirm")
    check("the user starts a move", status == 0, (status, output))
    asked = answer_until_settled(box, run_id)
    run = show(box, run_id)
    _, printed = cli(box, "show", run_id)
    print(printed)
    result = run["result"] or {}
    check(
        "a resolver settled the conflict on the new commit",
        run["round"]["outcome"] == "adopted"
        and run["base"] == new
        and result["moved_from"] == start
        and result["conflicts"] == ["README.md"]
        and any(r["agent_id"] == "resolver" for r in asked.values()),
        run,
    )
    check(
        "the moved result's reviewers know what was asked",
        all(
            '["Say bye too."]' in r["prompt"]
            for r in Model.seen[seen:]
            if "Review the combined changes" in r["prompt"]
        ),
    )
    check(
        "show says where it moved from and that nothing was tested",
        protocol.moved_text(start, new) in printed
        and protocol.NOT_TESTED_TEXT in printed,
        printed,
    )
    check("three rounds, three allowances", run["usage"]["max_requests"] == 750, run)
    apply = ("apply", run_id, "--head", result["head"], *written(box, run_id))
    apply += ("--round", "3")
    status, output = cli(box, *apply)
    check(
        "the moved result is applied on the new commit",
        status == 0
        and (project / "README.md").read_text()
        == "A greeting project.\nFrom t1 and t2.\n"
        and (project / "bye.txt").read_text() == "bye\n",
        (status, output),
    )
    git(project, "reset", "-q", "--hard", start)
    git(project, "clean", "-qfdx")


def drive_subagent(box, config, project):
    """A builder hands work to a subagent, which asks before its command."""
    run_id = start_run(
        box, "SCENARIO-SUBAGENT: hand work to a subagent.", "--approval", "start"
    )
    asked = answer_until_settled(box, run_id)
    run = show(box, run_id)
    check("the run with a subagent is ready", run["state"] == "ready", run)
    resources = [r for request in asked.values() for r in request["resources"]]
    _, changed = cli(box, "diff", run_id)
    check(
        "the subagent's command is asked; the refused one is neither asked nor run",
        any(r.startswith("sleep 5") for r in resources)
        and REFUSED not in resources
        and "refused.txt" not in changed,
        (asked, changed),
    )
    check(
        "the subagent's question reached the user",
        any("A subagent asks" in str(r.get("message")) for r in asked.values()),
        asked,
    )
    _, diff = cli(box, "diff", run_id)
    check("the subagent's file is in the changes", "+from a subagent" in diff, diff)
    _, transcript = cli(box, "transcript", run_id, "t1")
    check("the subagent's work is in the timeline", "subagent: shell" in transcript)
    cli(box, "discard", run_id)


def drive_package(box, config, project, *, open_network):
    """A builder asks for a package, the supervisor approves it and the checks,
    which could not import it, then pass."""
    importable = subprocess.run(
        ["/usr/bin/python3", "-I", "-c", "import tabulate"], capture_output=True
    )
    check("the system itself has no such package", importable.returncode != 0)
    if not open_network:  # the case that failed for real: the project's own list
        (project / "requirements.txt").write_text("# nothing yet\n")
        git(project, "add", "-A")
        git(project, "commit", "-qm", "requirements")
    else:  # two servers the committed project configuration defines
        servers = {}
        for name in ("projecttool", "strangertool"):
            servers |= json.loads(mcp_config(name))["mcp"]["servers"]
        (project / "opencode.json").write_text(
            json.dumps({"mcp": {"servers": servers}})
        )
        git(project, "add", "-A")
        git(project, "commit", "-qm", "project servers")
    label = "open network" if open_network else "asked websites"
    allowed = ["workspacetool", *(["projecttool"] if open_network else [])]
    options = [word for name in allowed for word in ("--allow", name)]
    status, output = cli(box, "tool-keys", *options)
    check(f"{label}: the local servers agents need are listed", status == 0, output)
    goal = "SCENARIO-PACKAGE-OPEN" if open_network else "SCENARIO-PACKAGE"
    Model.seen.clear()
    before = snapshot_of(project)
    run_id = start_run(
        box,
        f"{goal}: print rows as a table.",
        "--approval",
        "start",
        "--permissions",
        "auto",
        "--agents",
        "1",
        *(["--supervisor-installs"] if open_network else []),
    )

    def refusing_websites(run):
        # The workspace's formatter may fetch its program for a new Python file.
        for request in run["requests"]:
            if request["kind"] == "network":
                cli(box, "answer", run_id, request["id"], "deny")
        return settled(run)

    run = wait_for(box, run_id, refusing_websites, 420)
    _, printed = cli(box, "show", run_id)
    check(f"{label}: the run is ready", run["state"] == "ready", printed)
    supervised = [
        r for r in Model.seen if any("You now supervise" in u for u in r["users"])
    ]
    check(
        f"{label}: the planner decided the request",
        supervised and PACKAGE in supervised[-1]["users"][-1],
        [r["users"][-1][:200] for r in supervised],
    )
    answer = f"Answer to your request for the Python package {PACKAGE}:"
    mine = [r for r in Model.seen if "Your task (t1," in r["prompt"]]
    check(
        f"{label}: the builder got the answer",
        any(answer in user for r in mine for user in r["users"]),
    )
    check(
        f"{label}: the request and decision are shown",
        f"Asks for the Python package {PACKAGE}: To print tables." in printed
        and "Approved by the run's supervisor." in printed,
        printed,
    )
    later = [
        result
        for r in Model.seen
        if "Your task (t2," in r["prompt"]
        for result in r["results"]
    ]
    check(
        f"{label}: an agent started later has the package",
        any("LATER-COPY-OK" in result for result in later),
        later,
    )
    checks = (run["result"] or {}).get("checks") or []
    check(
        f"{label}: the check copy has it, so the check passes",
        [(c["state"], c["baseline"]) for c in checks] == [("passed", "failed")],
        (checks, cli(box, "output", run_id, "Table test")),
    )
    check(
        f"{label}: reviewers are told what was added",
        any(
            f"python {PACKAGE}" in r["prompt"]
            for r in Model.seen
            if r["prompt"].startswith("Review the combined")
        ),
    )
    offered = {
        role: {
            tool
            for r in Model.seen
            if r["prompt"].startswith(start)
            for tool in r["tools"]
        }
        for role, start in (
            ("builder", "You are one of several agents"),
            ("planner", "You are the planner"),
            ("reviewer", "Review the combined"),
        )
    }
    check(
        f"{label}: only builders have the request tool",
        "factory_request" in offered["builder"]
        and "factory_request" not in offered["planner"] | offered["reviewer"],
        offered,
    )
    tools = {"workspacetool_ping"} | ({"projecttool_ping"} if open_network else set())
    check(
        f"{label}: builders have the MCP tools",
        tools <= offered["builder"],
        sorted(offered["builder"]),
    )
    check(
        f"{label}: the planner, also supervising, has no MCP tool",
        {"read", "websearch"} | fetch_tools() <= offered["planner"]
        and not offered["planner"] & {*tools, "execute", "shell", "write", "edit"},
        sorted(offered["planner"]),
    )
    runs_python = "runs python3 with no environment variables"
    check(
        f"{label}: the plan lists the workspace's local server",
        f"workspacetool: {runs_python}" in printed,
        printed,
    )
    if open_network:
        check(
            f"{label}: a project server that is not listed gives agents nothing",
            "strangertool_ping" not in set().union(*offered.values()),
            offered,
        )
        check(
            f"{label}: the plan lists the project's server and why one is left out",
            f"projecttool: {runs_python}{protocol.PROJECT_LOCAL_TEXT}" in printed
            and "MCP server strangertool: the project's config defines it" in printed,
            printed,
        )
        check(
            f"{label}: the builder installed it in its own copy too",
            any("OWN-COPY-OK" in result for r in mine for result in r["results"]),
            [result[-500:] for r in mine for result in r["results"]][-4:],
        )
        refused = "Not installed: The distribution's repositories have no such package."
        check(
            f"{label}: the supervisor's system package goes to the package manager",
            any(refused in user for r in mine for user in r["users"])
            and protocol.SYSTEM_INSTALLS_TEXT in printed,
            [r["users"][-1][-300:] for r in mine][-2:],
        )
    saved = (Path(config["registration"]).parent / "factory/orch-v1.json").read_text()
    check(f"{label}: neither package nor reason is saved", "tabulate" not in saved)
    check(f"{label}: the original is unchanged", snapshot_of(project) == before)
    cli(box, "discard", run_id)
    until(lambda: not run_folder(config, run_id).exists())
    added = "opencode.json" if open_network else "requirements.txt"
    git(project, "rm", "-q", added)
    git(project, "commit", "-qm", f"no {added}")


def restart_coordinator(box, config, work, **settings):
    """The next command starts a coordinator with these settings."""
    status, output = cli(box, "shutdown")
    if status != 0:
        kill_coordinator(config)
    config.update(settings)
    (work / "config.json").write_text(json.dumps(config))


def drive_stop(box, config, project):
    """Stopping a run, or killing the coordinator, ends the agents' processes."""
    before = snapshot_of(project)
    options = ("--approval", "start", "--permissions", "auto")
    run_id = start_run(box, "SCENARIO-STOP: wait.", *options)
    check(
        "both builders are at work",
        until(lambda: len(running("sleep", "61")) == 2, 120),
    )
    run = show(box, run_id)
    check(
        "agents that do not ask keep the workspace's formatter",
        {formatter for formatter, _ in agent_settings(config)} == {True},
        agent_settings(config),
    )
    check(
        "the run shows two working agents",
        (run["state"], run["summary"]) == ("building", "2 agents working"),
        (run["state"], run["summary"]),
    )
    status, _ = cli(box, "stop-run", run_id)
    check("stop-run", status == 0, status)
    check(
        "stopping ends the agents' processes",
        until(lambda: not running("sleep", "61")),
    )
    check("the run is stopped", show(box, run_id)["state"] == "stopped")
    check(
        "its folder is removed",
        until(lambda: not run_folder(config, run_id).exists()),
    )

    run_id = start_run(box, "SCENARIO-KILL: wait.", *options)
    check(
        "both builders are at work again",
        until(lambda: len(running("sleep", "62")) == 2, 120),
    )
    kill_coordinator(config)
    check(
        "a killed coordinator ends the agents' processes",
        until(lambda: not running("sleep", "62"), 90),
    )
    run = show(box, run_id)
    check(
        "the next coordinator reports the run interrupted",
        (run["state"], run["reason"]) == ("failed", "interrupted"),
        (run["state"], run["reason"]),
    )
    check(
        "and removes its folder",
        until(lambda: not run_folder(config, run_id).exists()),
    )
    check("the original is unchanged", snapshot_of(project) == before)


def drive_reopen(box, config, project):
    """A ready run is listed, read and applied after its coordinator is gone."""
    options = ("--approval", "start", "--permissions", "auto")
    run_id = start_run(box, "SCENARIO-REOPEN: add two files.", *options)
    run = wait_for(box, run_id, settled)
    check("a run is ready to reopen", run["state"] == "ready", run)
    head = (run["result"] or {}).get("head") or "0" * 40
    closed = Path(config["window_closed"])
    closed.touch()
    time.sleep(3)
    run = show(box, run_id)  # a new coordinator would have to reload it
    check(
        "with its window closed, a ready run keeps its plan and reviews",
        bool(run["plan"]) and run["result"]["details_lost"] is False,
        run["result"],
    )
    status, output = cli(box, "status")
    check(
        "and status says what it holds and how to finish",
        status == 0 and run_id in output and "discard" in output,
        (status, output),
    )
    closed.unlink()
    status, output = cli(box, "shutdown")
    check(
        "shutdown says to apply or discard it",
        "Apply, recover or discard" in str(status),
        (status, output),
    )
    kill_coordinator(config)
    status, output = cli(box, "runs")
    check(
        "without a coordinator the saved run is listed",
        status == 0 and f"{run_id}  ready" in output and "factory show" in output,
        (status, output),
    )
    status, output = cli(box, "diff", run_id)
    check(
        "the first diff waits for the saved result",
        status == 0 and "+++ b/t1.txt" in output,
        (status, output),
    )
    status, output = cli(box, "show", run_id)
    check(
        "and says the review details were not kept",
        protocol.DETAILS_LOST_TEXT in output,
        output,
    )
    shown = re.search(r"--write-set ([0-9a-f]{64})", output)
    kill_coordinator(config)
    status, output = cli(
        box, "apply", run_id, "--head", head, "--write-set", shown[1] if shown else ""
    )
    check(
        "the first apply does too",
        status == 0 and (project / "t2.txt").read_text() == "hello\n",
        (status, output),
    )
    drive_clear(box, config, run_id)
    status, output = cli(box, "shutdown")
    check("shutdown stops the idle coordinator", status == 0, (status, output))


def drive_clear(box, config, run_id):
    """Clearing finished runs also drops the programs of earlier releases."""
    base = Path(config["engine_home"], ".local/state/oc-box-factory")
    current = {path.name for path in base.glob("engine-*")}
    old = base / ("engine-" + "0" * 32)
    old.mkdir()
    (old / "factory_engine.py").write_text("")
    # 2.1.338.dev0 kept them below the passwd home. What is already there is not
    # this test's to remove: a process that names it keeps it.
    passwd = Path(pwd.getpwuid(os.getuid()).pw_dir, ".local/state/oc-box-factory")
    there = [path.name for path in passwd.glob("engine-*")]
    hold = "import sys; sys.stdin.read()"
    holder = subprocess.Popen(
        [sys.executable, "-c", hold, *there], stdin=subprocess.PIPE
    )
    left = passwd / ("engine-" + "1" * 32)
    left.mkdir(parents=True)
    (left / "factory_engine.py").write_text("")
    status, output = cli(box, "clear-finished")
    check(
        "clearing only lists the finished runs until confirmed",
        status != 0 and run_id in output and old.exists(),
        (status, output),
    )
    status, output = cli(box, "clear-finished", "--confirm")
    check("finished runs are removed", status == 0, (status, output))
    check(
        "an old program folder goes, the running release's stays",
        until(lambda: not old.exists())
        and {path.name for path in base.glob("engine-*")} == current,
        sorted(path.name for path in base.glob("engine-*")),
    )
    check(
        "so does one that 2.1.338.dev0 left below the passwd home",
        until(lambda: not left.exists())
        and sorted(path.name for path in passwd.glob("engine-*")) == sorted(there),
        sorted(path.name for path in passwd.glob("engine-*")),
    )
    holder.communicate()
    shutil.rmtree(left, ignore_errors=True)
    status, output = cli(box, "runs")
    check(
        "the list is empty afterwards",
        status == 0 and "No orchestrator runs." in output,
        (status, output),
    )


def drive_upgrade(box, config, project):
    """A ready run that 2.1.338.dev0 stored below the passwd home still applies.

    That release started the engine without HOME. The run's folder is moved to
    where it would have put it, and removed from there afterwards.
    """
    options = ("--approval", "start", "--permissions", "auto")
    run_id = start_run(box, "SCENARIO-UPGRADE: add two files.", *options)
    run = wait_for(box, run_id, settled)
    check("a run is ready before the upgrade", run["state"] == "ready", run)
    head = (run["result"] or {}).get("head") or "0" * 40
    kill_coordinator(config)
    old = Path(
        pwd.getpwuid(os.getuid()).pw_dir, ".local/state/oc-box-factory/runs", run_id
    )
    old.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(run_folder(config, run_id), old)
    try:
        # A link is not followed: for now the bundle cannot be taken.
        bundle, kept = old / "combined.bundle", old / "kept.bundle"
        bundle.rename(kept)
        bundle.symlink_to(kept)
        engine_log = Path(config["engine_log"])
        seen = engine_log.stat().st_size
        cli(box, "show", run_id)  # starts a coordinator, which reads the results
        refused = until(
            lambda: b'"error":"engine"' in engine_log.read_bytes()[seen:], 120
        )
        run = show(box, run_id)
        check(
            "old results that cannot be read now do not fail the run",
            refused and run["state"] == "ready",
            (refused, run["state"], run.get("reason")),
        )
        bundle.unlink()
        kept.rename(bundle)
        status, output = cli(box, "diff", run_id)
        check(
            "once they can, they are brought to the workspace home",
            status == 0 and "+++ b/old-t1.txt" in output,
            (status, output),
        )
        copied = sorted(path.name for path in run_folder(config, run_id).iterdir())
        check(
            "and only the files that are needed",
            copied == ["combined.bundle", "combined.diff", "combined.json"],
            copied,
        )
        named = ("--head", head, *written(box, run_id))
        status, output = cli(box, "apply", run_id, *named)
        check(
            "the run from before the upgrade applies",
            status == 0 and (project / "old-t2.txt").read_text() == "hello\n",
            (status, output),
        )
        check("the old folder is still there for a rollback", old.is_dir())
        status, output = cli(box, "delete-run", run_id, "--confirm")
        check(
            "removing the run removes the old folder too",
            status == 0 and until(lambda: not old.exists()),
            (status, output),
        )
    finally:
        shutil.rmtree(old, ignore_errors=True)
        for folder in (old.parent, old.parent.parent):
            with contextlib.suppress(OSError):
                folder.rmdir()  # only if empty


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--serve", metavar="CONFIG", help=argparse.SUPPRESS)
    parser.add_argument("--keep", action="store_true", help="keep the work folder")
    parser.add_argument(
        "--internet", action="store_true", help="let reviewer 2 fetch a real page"
    )
    parser.add_argument(
        "--steer-only", action="store_true", help="run only the steering scenario"
    )
    parser.add_argument(
        "--part", type=int, choices=(1, 2), help="one half of the scenarios; CI runs both"
    )
    args = parser.parse_args(argv)
    Model.internet = args.internet
    if args.serve:
        config = json.loads(Path(args.serve).read_text())
        return serve(config)

    cache = Path.home() / ".cache"
    cache.mkdir(exist_ok=True)
    work = Path(os.path.realpath(tempfile.mkdtemp(prefix="oc-box-orch-", dir=cache)))
    os.environ.pop("OC_BOX_CONTAINER", None)
    os.environ.pop("XDG_RUNTIME_DIR", None)
    project = work / "project"
    project.mkdir()
    git(project, "init", "-q", "-b", "main")
    (project / "README.md").write_text("A greeting project.\n")
    git(project, "add", "-A")
    git(project, "commit", "-qm", "start")
    registration = work / "registration" / WORKSPACE / "workspace.json"
    registration.parent.mkdir(parents=True, mode=0o700)
    registration.write_text("{}")
    (work / "engine-home").mkdir(mode=0o700)
    model = ThreadingHTTPServer(("127.0.0.1", 0), Model)
    threading.Thread(target=model.serve_forever, daemon=True).start()
    server, port = start_workspace_server(work, project, model.server_address[1])
    config = {
        "state": str(work / "state"),
        "project": str(project),
        "registration": str(registration),
        "engine_home": str(work / "engine-home"),
        "engine_log": str(work / "engine.log"),
        "serve_log": str(work / "serve.log"),
        "pid_file": str(work / "serve.pid"),
        "window_closed": str(work / "window-closed"),
        "port": port,
    }
    (work / "config.json").write_text(json.dumps(config))
    box = Box(config)
    factory_orch_daemon.command = lambda workspace_id: [
        sys.executable,
        "-B",
        os.path.abspath(__file__),
        "--serve",
        str(work / "config.json"),
    ]
    factory_orch_host.WorkspaceHost = lambda box, path, data: Host(config)
    try:
        reviewer = connect_keys(config, project)
        if args.steer_only:
            drive_steer(box, config, project, reviewer)
        else:
            if args.part in (None, 1):
                drive(box, config, project, reviewer)
                drive_conflict(box, config, project, reviewer)
                drive_planted(box, project)
                drive_planted(box, project, retried=True)
                drive_screenshots(box, project)
                drive_fix(box, project)
                drive_move(box, project)
                drive_steer(box, config, project, reviewer)
            if args.part in (None, 2):
                drive_subagent(box, config, project)
                drive_package(box, config, project, open_network=False)
                drive_stop(box, config, project)
                drive_reopen(box, config, project)
                drive_upgrade(box, config, project)
                restart_coordinator(box, config, work, open_network=True)
                drive_package(box, config, project, open_network=True)
    finally:
        with contextlib.suppress(Exception):
            cli(box, "shutdown")
        stop_coordinator(config)
        server.stdin.close()
        server.wait(30)
        model.shutdown()
        if FAILURES:
            for name in ("serve.log", "engine.log.err"):
                path = work / name
                if path.exists():
                    print(f"--- {name}\n{path.read_text(errors='replace')[-4000:]}")
        if args.keep or FAILURES:
            print(f"kept {work}")
        else:
            shutil.rmtree(work, ignore_errors=True)
    print(f"{len(FAILURES)} failures")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())

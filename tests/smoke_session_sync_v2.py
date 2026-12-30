"""Isolated session-sync checks against an unmodified native OpenCode V2.

Run with TMPDIR=/tmp/opencode python3 -B tests/smoke_session_sync_v2.py
--opencode /path/to/opencode-v2. Only transport is substituted: both databases,
HTTP APIs, CLI import/export and production sync/archive code remain real.
Background-job checks use a canned loopback provider, never external inference.
This is an offline integration fixture, not host/Podman lifecycle acceptance.
"""

import argparse
import contextlib
import io
import json
import os
import shlex
import signal
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from oc_box import oc_box as box
from oc_box import opencode_compat as compat
from oc_box import opencode_v2_io as bridge
from oc_box import host_archive_service, lifecycle_output, live_history_sync
from oc_box import workspace_control
from oc_box import workspace_service


class FixtureFailure(AssertionError):
    """Fixed fixture diagnostics, never native stderr or transcript contents."""


def require(condition, message):
    if not condition:
        raise FixtureFailure(message)


def location_query(project):
    return "?location%5Bdirectory%5D=" + quote(str(project), safe="")


def wait_catalog(request, path, ready):
    """A 200 from model/default can precede agent and plugin registration."""
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        rows = request("GET", path, deadline=deadline)["data"]
        if ready(rows):
            return rows
        time.sleep(0.1)
    raise FixtureFailure("Native location catalog did not become ready.")


def bounded(command, env, cwd, timeout=30):
    process = subprocess.Popen(
        command,
        env=env,
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        output, _errors = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.communicate(timeout=5)
        raise FixtureFailure("Native session-sync command timed out.") from None
    require(process.returncode == 0, "Native session-sync command failed.")
    return output


def private_environment(root):
    home = root / "home"
    temporary = root / "tmp"
    home.mkdir(parents=True)
    temporary.mkdir()
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(home),
        "LANG": "C.UTF-8",
        "TMPDIR": str(temporary),
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_SYSTEM": "/dev/null",
        "OPENCODE_TEST_HOME": str(home),
        "OPENCODE_DB": "oc-box-v2.db",
        "OPENCODE_DISABLE_MODELS_FETCH": "1",
        "OPENCODE_DISABLE_PROJECT_CONFIG": "1",
        "OPENCODE_CONFIG_CONTENT": json.dumps(
            {
                "snapshots": False,
                "formatter": False,
                "update": "disable",
                "plugins": [],
                "policies": [
                    {"action": "plugin.use", "resource": "*", "effect": "deny"}
                ],
            }
        ),
    }
    for name in ("CONFIG", "DATA", "CACHE", "STATE"):
        directory = root / name.lower()
        directory.mkdir()
        env["XDG_" + name + "_HOME"] = str(directory)
    return env


def seed(request, ident, directory, *, parent=None, title=None):
    """Supported import supplies projected history without provider execution."""
    info = {
        "id": ident,
        "projectID": "global",
        "title": title or ident,
        "cost": 0,
        "tokens": {
            "input": 0,
            "output": 0,
            "reasoning": 0,
            "cache": {"read": 0, "write": 0},
        },
        "time": {"created": 1, "updated": 2},
        "location": {"directory": str(directory)},
        "metadata": {"fixture": "session-sync", "opaque": {"id": ident}},
        "permissions": [{"action": "*", "resource": "*", "effect": "allow"}],
    }
    if parent is not None:
        info["parentID"] = parent
    request(
        "POST",
        "/api/experimental/session/import",
        {
            "info": info,
            "messages": [
                {
                    "id": "msg_" + ident.split("_", 1)[-1],
                    "type": "user",
                    "text": "SYNTHETIC_" + ident,
                    "metadata": {"id": ident},
                    "time": {"created": 1},
                }
            ],
            "location": {"directory": str(directory)},
        },
    )
    return ident


def exported(request, ident):
    return request("GET", "/api/experimental/session/" + ident + "/export")["data"]


def rename(request, ident, title):
    request("PATCH", "/api/session/" + ident, {"title": title})


def expect_refusal(callback, message):
    try:
        callback()
    except box.BoxError:
        return
    raise FixtureFailure(message)


def unsettled_shell(source, host, root, data, path, sync, verify_archive):
    """A direct user shell is not a foreground drain, but is unsettled history."""
    ident = seed(source, "ses_fixture_shell", data["project"])
    sync()
    archive = box.archive_id(data["id"] + "-v2", ident, "ses")
    saved = path.parent / "history" / (archive + ".json")
    before = saved.read_bytes()
    host_before = exported(host, archive)
    synced = box.session_state(path)["synced"][ident]
    gate = root / "shell-release.fifo"
    os.mkfifo(gate, 0o600)
    descriptor = os.open(gate, os.O_RDWR | os.O_NONBLOCK)
    script = root / "hold-shell.py"
    script.write_text(
        "import pathlib,sys\n"
        "with pathlib.Path(sys.argv[1]).open('rb', buffering=0) as gate:\n"
        "    gate.read(1)\n"
        "print('SYNTHETIC_SHELL_COMPLETED')\n"
    )
    finished = threading.Event()
    errors = []

    def run_shell():
        try:
            source(
                "POST",
                "/api/session/" + ident + "/shell",
                {
                    "id": "msg_fixture_shell_running",
                    "command": shlex.join([sys.executable, str(script), str(gate)]),
                },
            )
        except Exception:  # noqa: BLE001 -- Never serialize native request errors.
            errors.append(True)
        finally:
            finished.set()

    worker = threading.Thread(target=run_shell, daemon=True)
    worker.start()
    try:
        deadline = time.monotonic() + 20
        while True:
            messages = source(
                "GET", "/api/session/" + ident + "/message?order=asc&limit=100"
            )["data"]
            if any(
                message["type"] == "shell" and message["status"] == "running"
                for message in messages
            ):
                break
            require(
                not finished.is_set() and time.monotonic() < deadline,
                "Synthetic user shell did not reach its bounded hold point.",
            )
            finished.wait(0.02)
        require(
            ident not in source("GET", "/api/session/active")["data"],
            "Synthetic user shell unexpectedly became a foreground session drain.",
        )
        require(
            not any(
                message["type"] == "shell"
                for message in exported(source, ident)["messages"]
            ),
            "Native export no longer filters the running shell fixture.",
        )
        try:
            box.export_container_session(data, ident)
        except box.HistoryPending as error:
            require(
                str(error) == bridge.UNSETTLED,
                "Native bridge did not propagate the fixed pending reason.",
            )
        else:
            raise FixtureFailure(
                "Production export accepted native filtered, unsettled history."
            )

        # Exercise the real sync loop on both sides of the pending session:
        # changing an existing earlier session is not enough to prove iteration
        # continues after the refusal. A newly discovered later session must
        # reach the real host CLI importer in this same failing sync pass.
        prior_state = box.session_state(path)
        earlier = prior_state["sessions"][0]
        earlier_checkpoint = prior_state["synced"][earlier]
        require(earlier != ident, "Pending-session ordering fixture changed.")
        rename(source, earlier, "SYNTHETIC_PROGRESS_BEFORE_PENDING")
        later = seed(source, "ses_fixture_after_pending", data["project"])
        output = io.StringIO()
        try:
            sync(output)
        except box.BoxError as error:
            require(
                str(error)
                == "1 session(s) not settled yet: "
                + bridge.UNSETTLED
                + " Their last archives are retained and other sessions were synchronized.",
                "Pending sync did not report only the fixed count and reason.",
            )
        else:
            raise FixtureFailure("Production sync accepted a running user shell.")
        require(
            "Session history synced" not in output.getvalue(),
            "Pending sync incorrectly reported complete success.",
        )
        state = box.session_state(path)
        require(
            state["sessions"].index(earlier)
            < state["sessions"].index(ident)
            < state["sessions"].index(later),
            "Native pending-session fixture did not span the refusal.",
        )
        require(
            {earlier, later} <= set(state["synced"]),
            "Pending sync skipped an independent session's success checkpoint.",
        )
        require(
            state["synced"][earlier] != earlier_checkpoint,
            "Pending sync did not advance the earlier session's success checkpoint.",
        )
        verify_archive(earlier)
        verify_archive(later)
        require(
            saved.read_bytes() == before, "Unsettled sync replaced its private archive."
        )
        require(
            box.session_state(path)["synced"][ident] == synced,
            "Unsettled sync advanced its success checkpoint.",
        )
        require(
            exported(host, archive) == host_before,
            "Unsettled sync replaced its native host archive.",
        )
    finally:
        os.write(descriptor, b"x")
        worker.join(timeout=20)
        os.close(descriptor)
    require(
        not worker.is_alive() and not errors, "Synthetic user shell failed to finish."
    )
    sync()
    verify_archive(ident)
    require(
        any(
            message["type"] == "shell"
            and message["status"] == "exited"
            and message.get("exit") == 0
            and "SYNTHETIC_SHELL_COMPLETED"
            in message.get("output", {}).get("output", "")
            for message in exported(source, ident)["messages"]
        ),
        "Completed synthetic shell history was not retained.",
    )


class BackgroundProvider:
    """One real background shell, an idle parent, then a held notice wakeup."""

    def __init__(self, command, project):
        self.command, self.project = command, project
        self.requests = self.errors = 0
        self.woken, self.release = threading.Event(), threading.Event()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_POST(self):
                try:
                    self.connection.settimeout(10)
                    size = int(self.headers.get("Content-Length", "0"))
                    require(
                        self.path == "/v1/chat/completions" and 0 < size < 2_000_000,
                        "Synthetic background provider contract changed.",
                    )
                    body = json.loads(self.rfile.read(size))
                    require(
                        body.get("stream") is True
                        and body.get("model") == "gpt-history",
                        "Synthetic background provider request changed.",
                    )
                    outer.requests += 1
                    require(outer.requests <= 3, "Unexpected background provider turn.")
                    if outer.requests == 1:
                        tools = {
                            item["function"]["name"]: item["function"]
                            for item in body.get("tools", [])
                        }
                        schema = tools.get("shell", {}).get("parameters", {})
                        require(
                            schema.get("properties", {})
                            .get("background", {})
                            .get("type")
                            == "boolean",
                            "Native background shell schema changed.",
                        )
                        delta, finish = (
                            {
                                "tool_calls": [
                                    {
                                        "index": 0,
                                        "id": "call_fixture_background",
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
                            },
                            "tool_calls",
                        )
                    else:
                        if outer.requests == 3:
                            outer.woken.set()
                            require(
                                outer.release.wait(120),
                                "Synthetic background wakeup gate timed out.",
                            )
                        delta, finish = (
                            {
                                "content": "SYNTHETIC_BACKGROUND_WAKE_ACK"
                                if outer.requests == 3
                                else "SYNTHETIC_BACKGROUND_PARENT_IDLE"
                            },
                            "stop",
                        )
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.end_headers()
                    for part, end in ((delta, None), ({}, finish)):
                        payload = {
                            "id": "chatcmpl-fixture-background",
                            "object": "chat.completion.chunk",
                            "model": "gpt-history",
                            "choices": [
                                {"index": 0, "delta": part, "finish_reason": end}
                            ],
                            "usage": {
                                "prompt_tokens": 1,
                                "completion_tokens": 1,
                                "total_tokens": 2,
                            },
                        }
                        self.wfile.write(
                            ("data: " + json.dumps(payload) + "\n\n").encode()
                        )
                    self.wfile.write(b"data: [DONE]\n\n")
                    self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError):
                    pass  # The private native server can close a held request.
                except Exception:  # noqa: BLE001 -- Never serialize provider input.
                    outer.errors += 1

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def config(self, base):
        value = json.loads(base)
        value.update(
            {
                "default_agent": "build",
                "model": "fixture/gpt-history",
                "providers": {
                    "fixture": {
                        "package": "aisdk:@ai-sdk/openai-compatible",
                        "settings": {
                            "baseURL": f"http://127.0.0.1:{self.server.server_port}/v1",
                            "apiKey": "synthetic-not-a-credential",
                        },
                        "models": {
                            "gpt-history": {
                                "name": "Synthetic background fixture",
                                "limit": {"context": 32000, "output": 2000},
                            }
                        },
                    }
                },
            }
        )
        value["policies"] += [
            {"action": "provider.use", "resource": "*", "effect": "deny"},
            {"action": "provider.use", "resource": "fixture", "effect": "allow"},
        ]
        return json.dumps(value)

    def close(self):
        self.release.set()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        require(not self.thread.is_alive(), "Background provider did not stop.")


def background_jobs(binary, root):
    """Exercise the real waiter/CLI without relying on an upstream job leak.

    Native 2.2.6/2.2.7 retain a cancelled shell job after location reload. A newer
    native may consume that notice: require either actual quiet success or the
    unchanged timeout refusal with an observed cancelled job, never a waiver.
    """
    for mode in ("completion", "reload"):
        case = root / mode
        project = case / "project"
        project.mkdir(parents=True)
        gate, started = case / "release", case / "started"
        script = case / "hold.py"
        script.write_text(
            "import pathlib,sys,time\n"
            "gate,started=map(pathlib.Path,sys.argv[1:])\n"
            "started.touch()\n"
            "deadline=time.monotonic()+45\n"
            "while not gate.exists() and time.monotonic()<deadline: time.sleep(.02)\n"
            "if not gate.exists(): raise SystemExit(2)\n"
            "print('SYNTHETIC_BACKGROUND_SHELL_DONE')\n"
        )
        env = private_environment(case / "native")
        provider = BackgroundProvider(
            shlex.join([sys.executable, str(script), str(gate), str(started)]), project
        )
        process = None
        try:
            env["OPENCODE_CONFIG_CONTENT"] = provider.config(
                env["OPENCODE_CONFIG_CONTENT"]
            )
            with (
                patch.dict(os.environ, env, clear=True),
                bridge.server(binary) as source,
                patch.object(box, "CONTAINER_OPENCODE", binary),
                contextlib.ExitStack() as cleanup,
            ):

                def stop_client():
                    if process and process.poll() is None:
                        try:
                            os.killpg(process.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        process.wait(timeout=5)

                # Release both holds and reap the client BEFORE closing the
                # private native server, including on an assertion failure.
                cleanup.callback(stop_client)
                cleanup.callback(provider.release.set)
                cleanup.callback(gate.touch)
                ident = seed(source, "ses_fixture_background_" + mode, project)
                client_env = {**env, "OPENCODE_PASSWORD": source.endpoint["password"]}
                queries = []

                def local_client(_box, _data, connection, arguments, **_kwargs):
                    # Preserve api(), native CLI, authentication, deadlines and
                    # response validation; replace only the Podman boundary.
                    require(
                        arguments[:3] == [binary, "api", "get"]
                        and arguments[3]
                        in ("/api/session/active", "/api/experimental/job"),
                        "Unexpected native history-wait command.",
                    )
                    queries.append(arguments[3])
                    return box.ContainerCommand(arguments, client_env)

                def inventory():
                    return (
                        source("GET", "/api/session/active")["data"],
                        source("GET", "/api/experimental/job")["data"],
                    )

                def until(predicate):
                    deadline = time.monotonic() + 60
                    while not predicate():
                        require(
                            provider.errors == 0 and time.monotonic() < deadline,
                            "Native background fixture did not reach its hold point.",
                        )
                        time.sleep(0.05)

                def wait(timeout=3):
                    return workspace_service.wait_history(
                        box, {}, source.endpoint, timeout=timeout, interval=0.1
                    )

                def times_out(*, foreground=0, running=0, cancelled=0):
                    observation = (
                        f"foreground={foreground}, jobs-running={running}, "
                        "jobs-completed=0, jobs-error=0, "
                        f"jobs-cancelled={cancelled}."
                    )
                    # Every query starts an OpenCode process, so a loaded runner
                    # needs longer to observe the held state. What it must
                    # observe stays the same.
                    for limit in (3, 10, 30):
                        before = len(queries)
                        try:
                            wait(timeout=limit)
                        except box.BoxError as error:
                            timed_out = isinstance(error, box.HistoryWaitTimeout) and (
                                str(error)
                                == "OpenCode 2.x history wait failed (activity-timeout)."
                            )
                            polled = queries[before:].count("/api/experimental/job") >= 2
                            seen = timed_out and error.diagnostic.endswith(observation)
                            if limit < 30 and not (seen and polled):
                                continue
                            require(
                                timed_out,
                                "Native background wait returned a different refusal.",
                            )
                            require(
                                seen,
                                "Native background wait lost its validated observation counts.",
                            )
                            require(
                                polled,
                                "Native background timeout did not poll the actual jobs.",
                            )
                            return True
                        else:
                            return False

                with patch.object(workspace_service, "client_command", local_client):
                    process = subprocess.Popen(
                        [
                            binary,
                            "run",
                            "--server",
                            source.endpoint["url"],
                            "--session",
                            ident,
                            "--model",
                            "fixture/gpt-history",
                            "--agent",
                            "build",
                            "SYNTHETIC_BACKGROUND_FIXTURE",
                        ],
                        env=client_env,
                        cwd=project,
                        stdin=subprocess.DEVNULL,  # Native run requires explicit EOF.
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        start_new_session=True,
                    )

                    def idle_background():
                        active, jobs = inventory()
                        return (
                            started.exists()
                            and active == {}
                            and len(jobs) == 1
                            and (
                                jobs[0].get("sessionID") == ident
                                and jobs[0].get("kind") == "shell"
                                and jobs[0].get("status") == "running"
                            )
                        )

                    until(idle_background)
                    job = inventory()[1][0]
                    if mode == "completion":
                        require(
                            times_out(running=1),
                            "Native history wait waived a held job.",
                        )
                        require(idle_background(), "Held background shell ended early.")
                        gate.touch()
                        require(
                            provider.woken.wait(60),
                            "Native job notice did not wake execution.",
                        )
                        active, jobs = inventory()
                        require(
                            set(active) == {ident}
                            and active[ident].get("type") == "running"
                            and jobs == [],
                            "Native background completion did not hand off to foreground.",
                        )
                        require(
                            times_out(foreground=1),
                            "Native history wait waived a foreground wakeup.",
                        )
                        provider.release.set()
                        wait(timeout=60)
                        require(
                            inventory() == ({}, []),
                            "Native background wakeup did not settle.",
                        )
                        require(
                            process.wait(timeout=60) == 0,
                            "Native background client failed.",
                        )
                        value = bridge.checked_export(source, ident)
                        notices = [
                            message
                            for message in value["messages"]
                            if message.get("type") == "synthetic"
                            and message.get("metadata", {}).get("source") == "shell"
                        ]
                        require(
                            len(notices) == 1
                            and all(
                                notices[0].get("metadata", {}).get(key) == expected
                                for key, expected in (
                                    ("state", "completed"),
                                    ("exit", 0),
                                    ("jobID", job["id"]),
                                    ("shellID", job["shellID"]),
                                )
                            )
                            and "SYNTHETIC_BACKGROUND_SHELL_DONE"
                            in notices[0].get("text", "")
                            and "SYNTHETIC_BACKGROUND_WAKE_ACK"
                            in json.dumps(value["messages"]),
                            "Native background notice or acknowledged export changed.",
                        )
                        require(
                            provider.requests == 3,
                            "Native background wakeup turn count changed.",
                        )
                        print(
                            "PASS: native V2 real background shell, completion notice, foreground wakeup and history readiness.",
                            flush=True,
                        )
                    else:
                        source("POST", "/api/location/reload")
                        provider.release.set()
                        gate.touch()
                        if times_out(cancelled=1):
                            active, jobs = inventory()
                            require(
                                active == {}
                                and len(jobs) == 1
                                and jobs[0].get("id") == job["id"]
                                and jobs[0].get("sessionID") == ident
                                and jobs[0].get("kind") == "shell"
                                and jobs[0].get("status") == "cancelled",
                                "Native reload timeout lacked an idle retained cancelled job.",
                            )
                            # Export acceptance is not permission to waive the
                            # original service's nonempty readiness inventory.
                            value = bridge.checked_export(source, ident)
                            require(
                                not any(
                                    message.get("type") == "synthetic"
                                    and message.get("metadata", {}).get("jobID")
                                    == job["id"]
                                    for message in value["messages"]
                                ),
                                "Retained reload job unexpectedly admitted its notice.",
                            )
                            print(
                                "PASS: native V2 reload retained one cancelled job with idle foreground; real waiter refused despite accepted export.",
                                flush=True,
                            )
                        else:
                            require(
                                inventory() == ({}, []),
                                "Native reload wait accepted a nonquiet inventory.",
                            )
                            bridge.checked_export(source, ident)
                            print(
                                "PASS: native V2 reload jobs drained; real waiter required quiet inventories (drained observation).",
                                flush=True,
                            )
                    require(
                        provider.errors == 0, "Synthetic background provider failed."
                    )
        finally:
            gate.touch()
            provider.release.set()
            provider.close()


def exercise(binary, root):
    project = root / "project"
    nested = project / "nested"
    foreign = root / "foreign"
    nested.mkdir(parents=True)
    foreign.mkdir()
    source_env = private_environment(root / "source")
    database = Path(source_env["HOME"]) / ".local/share/opencode/oc-box-v2.db"
    database.parent.mkdir(parents=True)
    source_env["XDG_DATA_HOME"] = str(database.parent.parent)
    host_env = private_environment(root / "destination")
    release = compat.version(bounded([binary, "--version"], source_env, project))
    require(
        compat.major(release) == 2, "Session-sync fixture requires native OpenCode V2."
    )
    bounded(["git", "init", "--quiet"], source_env, project)
    (project / "README").write_text("synthetic\n", encoding="utf-8")
    bounded(["git", "add", "README"], source_env, project)
    identity = ["-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid"]
    bounded(
        ["git", *identity, "commit", "--quiet", "-m", "fixture"], source_env, project
    )
    worktree = root / "worktree"
    bounded(
        ["git", "worktree", "add", "--quiet", "-b", "side", str(worktree)],
        source_env,
        project,
    )
    data = {
        "id": "b" * 32,
        "project": str(project),
        "home": source_env["HOME"],
        "container": "oc-box-synthetic-session-sync",
        "opencode_version": release,
    }
    path = root / "registry" / "workspaces" / data["id"] / "workspace.json"
    box.atomic_json(path, data)
    (path.parent / "controller").mkdir()
    source_env["OC_BOX_STATE_HOME"] = str(root / "registry")
    host_calls = []
    with contextlib.ExitStack() as stack:
        stack.enter_context(patch.dict(os.environ, host_env, clear=True))
        host = stack.enter_context(bridge.server(binary))
        stack.enter_context(patch.dict(os.environ, source_env, clear=True))
        source = stack.enter_context(bridge.server(binary))
        source_env["OPENCODE_PASSWORD"] = source.endpoint["password"]
        host_env["OPENCODE_PASSWORD"] = host.endpoint["password"]
        token = workspace_service.CONNECTION.set(
            {**source.endpoint, "workspace": data["id"]}
        )
        stack.callback(workspace_service.CONNECTION.reset, token)

        def local_exec(_data, command, **_kwargs):
            # Keep arbitrary production Python bridges intact, not just direct
            # native CLI commands. Only substitute the Podman process boundary.
            if command[0] == binary:
                command = compat.command(
                    release, binary, command[1:], server=source.endpoint["url"]
                )
            trampoline = "import os,sys; os.chdir(os.environ['PWD']); os.execvpe(sys.argv[1],sys.argv[1:],os.environ)"
            return box.ContainerCommand(
                [sys.executable, "-B", "-c", trampoline, *command],
                {**source_env, "PWD": str(project)},
            )

        def host_command(_data, *args):
            host_calls.append(args)
            return compat.command(release, binary, args, server=host.endpoint["url"])

        stack.enter_context(patch.object(box, "exec_command", side_effect=local_exec))
        stack.enter_context(patch.object(box, "CONTAINER_OPENCODE", binary))
        stack.enter_context(patch.object(box, "host_command", side_effect=host_command))
        stack.enter_context(
            patch.object(box, "private_host_env", return_value=host_env)
        )

        def sync(output=None, *, checked_wire=False):
            wire_token = box._QUIT_EXPORT_CONNECTION.set(
                workspace_service.live_connection() if checked_wire else None
            )
            try:
                with contextlib.redirect_stdout(
                    output if output is not None else io.StringIO()
                ):
                    box.sync_sessions(path, data)
            finally:
                box._QUIT_EXPORT_CONNECTION.reset(wire_token)

        def quit_sync():
            """Sync as exit does, with the worker that reads database checksums."""
            live = workspace_service.live_connection()
            tokens = [
                (variable, variable.set(live))
                for variable in (
                    workspace_service._LIVE_WORKER_CONNECTION,
                    box._QUIT_EXPORT_CONNECTION,
                )
            ]
            passes = []

            def record(event, **fields):
                if event == "history.pass":
                    passes.append(fields["metrics"])

            try:
                with patch.object(lifecycle_output, "record", side_effect=record):
                    with contextlib.redirect_stdout(io.StringIO()):
                        box.sync_sessions(path, data)
            finally:
                for variable, token in reversed(tokens):
                    variable.reset(token)
            return passes[-1]

        def archive_id(ident, prefix="ses"):
            return box.archive_id(data["id"] + "-v2", ident, prefix)

        def archive_path(ident):
            return path.parent / "history" / (archive_id(ident) + ".json")

        def verify_archive(ident):
            original = exported(source, ident)
            private = box.read_json(archive_path(ident))
            native = exported(host, archive_id(ident))
            expected = json.loads(json.dumps(original["messages"]))
            for message in expected:
                message["id"] = archive_id(message["id"], "msg")
            require(
                private["messages"] == expected,
                "Private archive lost namespaced native messages.",
            )
            require(
                native["messages"] == expected,
                "Host archive lost namespaced native messages.",
            )
            relationships = {}
            info = original["info"]
            if "parentID" in info:
                relationships["parentID"] = archive_id(info["parentID"])
            if "fork" in info:
                fork = info["fork"]
                relationships["fork"] = {
                    "sessionID": archive_id(fork["sessionID"]),
                    "boundary": {
                        "type": fork["boundary"]["type"],
                        "messageID": archive_id(fork["boundary"]["messageID"], "msg"),
                    },
                }
            if relationships:
                relationships = {"version": 1, **relationships}
            for value in (private, native):
                require(
                    value["info"]["id"] == archive_id(ident),
                    "Archive session namespace changed.",
                )
                require(
                    not any(
                        key in value["info"]
                        for key in ("parentID", "fork", "permissions", "revert")
                    ),
                    "Archive retained native relationship or privilege state.",
                )
                metadata = value["info"].get("metadata", {})
                require(
                    metadata.get("oc-box.archive", {}) == relationships,
                    "Archive lost informational relationship provenance.",
                )
                require(
                    all(
                        metadata.get(key) == item
                        for key, item in info.get("metadata", {}).items()
                    ),
                    "Archive modified unrelated source metadata.",
                )
            require(
                private["info"]["title"] == "[oc-box project] " + info["title"],
                "Private archive title was not refreshed.",
            )
            require(
                native["info"]["title"] == private["info"]["title"],
                "Native host archive title was not refreshed.",
            )

        a = seed(source, "ses_fixture_a", project)
        b = seed(source, "ses_fixture_b", project)
        c = seed(source, "ses_fixture_c", project, parent=a)
        d = seed(source, "ses_fixture_d", project, parent=c)
        f = source("POST", "/api/session/" + a + "/fork", {})["data"]["id"]
        excluded = {seed(source, "ses_fixture_foreign", foreign)}
        inside = seed(source, "ses_fixture_nested", nested)
        moved = seed(source, "ses_fixture_moved", project)

        def move(ident, directory):
            source(
                "POST",
                "/api/session/" + ident + "/move",
                {"directory": str(directory)},
            )
            deadline = time.monotonic() + 30
            while (
                source("GET", "/api/session/" + ident)["data"]["location"]["directory"]
                != str(directory)
            ):
                require(time.monotonic() < deadline, "Conversation did not move.")
                time.sleep(0.1)

        move(moved, worktree)
        helper = seed(source, "ses_fixture_helper", worktree, parent=moved)
        source(
            "POST",
            "/api/session/" + a + "/revert/stage",
            {"messageID": "msg_fixture_a", "files": False},
        )
        rename(source, d, "Newest child is not the selected root")
        agents = {c, d, helper}
        mains = {a, b, f, inside, moved}
        inventory = box.list_container_sessions(data)
        require(
            {item["id"] for item in inventory} == mains | agents,
            "Production inventory lost the project's conversations or admitted others.",
        )
        cli = json.loads(
            bounded(
                compat.command(
                    release,
                    binary,
                    ["session", "list", "--format", "json"],
                    server=source.endpoint["url"],
                ),
                source_env,
                project,
            )
        )
        cli_ids = {item["id"] for item in cli}
        require(
            {a, b, f} <= cli_ids and not {c, d} & cli_ids,
            "Native CLI no longer demonstrates roots-only discovery.",
        )
        parent = box.export_container_session(data, a)
        require(
            len(parent["messages"]) == 1
            and parent["messages"][0]["text"] == "SYNTHETIC_" + a,
            "Parent export unexpectedly contains child history.",
        )
        require(
            set(parent) == {"info", "messages"},
            "Parent export unexpectedly includes a child collection.",
        )
        require(
            "permissions" in parent["info"] and "revert" in parent["info"],
            "Native source did not retain the privilege/revert stripping fixture.",
        )
        fork = exported(source, f)
        require(
            "parentID" not in fork["info"] and fork["info"]["fork"]["sessionID"] == a,
            "Native fork was not an independent root.",
        )
        require(
            fork["messages"][0]["id"] != parent["messages"][0]["id"],
            "Native fork did not assign copied message identities.",
        )
        sync()
        state = box.session_state(path)
        require(
            set(state["sessions"]) == mains and state["last"] in {a, b, f},
            "Sync tracked an agent, omitted a main conversation or resumed elsewhere.",
        )
        require(
            set(state["elsewhere"]) == {inside, moved},
            "Sync did not record the conversations covered from other folders.",
        )
        require(
            not excluded & set(state["host_sessions"]),
            "Sync archived an out-of-scope session.",
        )
        require(
            {item.stem for item in (path.parent / "history").glob("*.json")}
            == {archive_id(ident) for ident in mains},
            "Private archive set differs from the main conversations.",
        )
        require(
            {item["id"] for item in host("GET", "/api/session?limit=100")["data"]}
            == {archive_id(ident) for ident in mains},
            "Native host archive set differs from the main conversations.",
        )
        for ident in mains:
            verify_archive(ident)
        require(
            exported(source, c)["info"]["parentID"] == a
            and exported(source, d)["info"]["parentID"] == c,
            "Sync modified source parent relationships.",
        )
        print(
            "PASS: native V2 main conversations from every project folder, without agents, with fork provenance.",
            flush=True,
        )

        # Versions before this one copied agents; those copies stay as they are.
        unlinked = [
            {key: value for key, value in item.items() if key != "parentID"}
            for item in box.list_container_sessions(data)
        ]
        with patch.object(box, "list_container_sessions", return_value=unlinked):
            sync()
        state = box.session_state(path)
        for ident in (c, d):
            verify_archive(ident)
        children = {ident: exported(host, archive_id(ident)) for ident in (c, d)}
        child_digests = {ident: state["synced"][ident] for ident in (c, d)}
        rename(source, a, "Parent-only source title change 🧪")
        sync(checked_wire=True)
        verify_archive(a)
        require(
            all(
                exported(host, archive_id(ident)) == before
                for ident, before in children.items()
            ),
            "Parent replacement cascaded into unchanged host children.",
        )
        require(
            all(
                box.session_state(path)["synced"][ident] == digest
                for ident, digest in child_digests.items()
            ),
            "Parent-only update changed child sync digests.",
        )
        require(
            set(box.session_state(path)["sessions"]) == mains
            and not agents & set(box.session_state(path)["missing"]),
            "An earlier agent copy stayed tracked or was reported missing.",
        )

        retained = {ident: archive_path(ident).read_bytes() for ident in (a, c, d)}
        host_retained = {ident: exported(host, archive_id(ident)) for ident in retained}
        source("DELETE", "/api/session/" + a)
        require(
            {item["id"] for item in box.list_container_sessions(data)}
            == {b, f, inside, moved, helper},
            "Native source deletion did not remove the nested child graph.",
        )
        rename(source, b, "Independent root progresses after source deletion")
        e = seed(source, "ses_fixture_e", project)
        sync()
        current = {b, f, e, inside, moved}
        state = box.session_state(path)
        require(
            set(state["sessions"]) == current and state["last"] in current,
            "Deleted tracked source blocked later sync or remained selected.",
        )
        require(
            a in state["missing"],
            "Deleted source identities lost their recovery tracking.",
        )
        require(
            all(
                archive_path(ident).read_bytes() == before
                for ident, before in retained.items()
            ),
            "Source deletion removed or rewrote retained private history.",
        )
        require(
            all(
                exported(host, archive_id(ident)) == before
                for ident, before in host_retained.items()
            ),
            "Source deletion removed retained host history.",
        )
        for ident in current:
            verify_archive(ident)
        before = box.session_file(path).read_bytes()
        before_archives = {ident: archive_path(ident).read_bytes() for ident in current}
        host_calls.clear()
        sync(checked_wire=True)
        require(
            box.session_file(path).read_bytes() == before
            and all(
                archive_path(ident).read_bytes() == before_archives[ident]
                for ident in current
            ),
            "Checked wire changed existing serial archive or checkpoint bytes.",
        )
        require(
            not any("import" in args or "delete" in args for args in host_calls),
            "Idempotent retry destructively replaced host archives.",
        )
        print(
            "PASS: native V2 parent-only updates, deleted-source retention and idempotent retry.",
            flush=True,
        )

        def host_ids():
            return {item["id"] for item in host("GET", "/api/session?limit=100")["data"]}

        copies = host_ids()
        for stage, folder in (("moved after copying", worktree), ("removed", None)):
            if folder is not None:
                move(e, folder)
            else:
                bounded(
                    ["git", "worktree", "remove", "--force", str(worktree)],
                    source_env,
                    project,
                )
            rename(source, e, "Title after the worktree " + stage)
            sync(checked_wire=folder is not None)
            verify_archive(e)
            state = box.session_state(path)
            require(
                e in state["sessions"] and e in state["elsewhere"],
                "A conversation in a worktree stopped being covered.",
            )
        require(host_ids() == copies, "A moved conversation was copied a second time.")
        print(
            "PASS: native V2 keeps copying a conversation moved to a worktree, also after the worktree is removed.",
            flush=True,
        )

        quit_sync()
        second = quit_sync()
        state = box.session_state(path)
        hashed = set(state["db_hashes"])
        # Releases that leave a queued item on the fork read it in full each time.
        require(
            current - {f} <= hashed <= current,
            "Database checksums do not cover exactly the main conversations.",
        )
        require(
            second.get("db_fastpath_hits") == len(hashed)
            and second["exported"] == len(current - hashed),
            "Unchanged conversations were not answered by database checksums.",
        )
        rename(source, moved, "Changed in a removed worktree")
        rename(source, helper, "Agent changes are not copied")
        changed = quit_sync()
        require(
            changed.get("db_fastpath_hits") == len(hashed) - 1
            and changed["updated"] == 1,
            "A change in a moved conversation was not found by its checksum.",
        )
        verify_archive(moved)
        print(
            "PASS: native V2 quit checksums cover moved conversations and find their changes.",
            flush=True,
        )

        host_child = seed(
            host,
            "ses_fixture_host_child",
            path.parent / "controller",
            parent=archive_id(b),
        )
        protected = {
            ident: exported(host, ident) for ident in (archive_id(b), host_child)
        }
        checkpoint = box.session_state(path)["synced"][b]
        rename(source, b, "Source update while host child remains attached")
        expect_refusal(
            sync, "Host replacement did not refuse an untracked native child."
        )
        require(
            all(exported(host, ident) == before for ident, before in protected.items()),
            "Refused replacement deleted or changed protected host history.",
        )
        require(
            box.session_state(path)["synced"][b] == checkpoint,
            "Refused replacement advanced its success checkpoint.",
        )
        host("DELETE", "/api/session/" + host_child)
        sync()
        verify_archive(b)
        print(
            "PASS: native V2 host-child cascade preflight retains parent and untracked child.",
            flush=True,
        )

        collision = seed(source, "ses_fixture_collision", project)
        seed(
            host,
            archive_id(collision),
            path.parent / "controller",
            title="Unmanaged conflicting host transcript",
        )
        conflict_before = exported(host, archive_id(collision))
        expect_refusal(sync, "Native CLI conflict was mistaken for a verified import.")
        require(
            exported(host, archive_id(collision)) == conflict_before,
            "Conflicting host transcript was overwritten.",
        )
        require(
            collision not in box.session_state(path)["synced"],
            "Native CLI conflict advanced its success checkpoint.",
        )
        host("DELETE", "/api/session/" + archive_id(collision))
        sync()
        verify_archive(collision)
        print(
            "PASS: native V2 CLI import conflicts require post-import transcript verification.",
            flush=True,
        )

        # Feed raw timestamp inputs to the real host importer before invoking
        # the production verifier. Importing into the source first would already
        # normalize these fields and miss the verifier's clipping behavior.
        timestamp_cases = {
            "archive_epoch": (
                {"created": 0, "updated": 0, "archived": 0},
                None,
                {"created": 0, "archived": 0},
            ),
            "idle_epoch": (
                {
                    "created": 0,
                    "updated": 0,
                    "archived": 0,
                    "idle": 0,
                    "busy": 0,
                    "viewed": 0,
                },
                "succeeded",
                {"created": 0, "archived": 0, "idle": 0, "busy": 0, "viewed": 0},
            ),
            "zero_watermarks": (
                {"created": 1, "updated": 0, "idle": 10, "busy": 0, "viewed": 0},
                "interrupted",
                {"created": 1, "idle": 10, "busy": 0, "viewed": 0},
            ),
            "clipped_to_epoch": (
                {
                    "created": 0,
                    "updated": 0,
                    "archived": 0,
                    "idle": 0,
                    "busy": 30,
                    "viewed": 40,
                },
                "failed",
                {"created": 0, "archived": 0, "idle": 0, "busy": 0, "viewed": 0},
            ),
        }
        template = exported(source, b)
        for name, (timestamps, outcome, expected_time) in timestamp_cases.items():
            transcript = json.loads(json.dumps(template))
            transcript["info"]["id"] = "ses_fixture_time_" + name
            transcript["info"]["time"] = timestamps
            transcript["info"].pop("outcome", None)
            if outcome is not None:
                transcript["info"]["outcome"] = outcome
            for index, message in enumerate(transcript["messages"]):
                message["id"] = "msg_fixture_time_" + name + "_" + str(index)
            archived = box.archive_session(transcript, data)
            target = root / ("timestamp-" + name + ".json")
            box.atomic_json(target, archived)
            bounded(
                box.host_command(data, "--pure", "import", str(target)),
                host_env,
                path.parent / "controller",
            )
            box.verify_host_archive(path, data, archived)
            imported = exported(host, archived["info"]["id"])
            require(
                all(
                    imported["info"]["time"].get(key) == expected_time.get(key)
                    for key in ("created", "archived", "idle", "busy", "viewed")
                ),
                "Native epoch-zero timestamp retention or clipping changed.",
            )
            require(
                imported["info"].get("outcome") == outcome,
                "Native epoch-zero idle outcome was not retained.",
            )
            require(
                imported["info"]["time"]["updated"] > 0,
                "Native import did not replace its supplied updated timestamp.",
            )
        print(
            "PASS: native V2 epoch-zero archive/idle/watermark retention and timestamp clipping.",
            flush=True,
        )

        unsettled_shell(source, host, root, data, path, sync, verify_archive)
        print(
            "PASS: native V2 fixed pending reasons, same-pass progress around a running shell, archive preservation and completed-history retry.",
            flush=True,
        )

        def live_sync():
            def worker(abort_event):
                return live_history_sync.LiveExportWorker(
                    source.endpoint,
                    str(project),
                    local=True,
                    worker_timeout=None,
                    abort_event=abort_event,
                    version=release,
                    db_path=str(database),
                )

            live = live_history_sync.LiveBackgroundSync(
                box,
                path,
                data,
                source.endpoint,
                stop_token=workspace_control.capture(path),
                poll_interval=0.1,
                cooldown_polls=2,
                max_sessions_per_cycle=20,
                executable=binary,
                host_env=host_env,
                state_root=root / "registry",
                worker_factory=worker,
                expected_version=release,
            )
            live.start()
            return live

        def wait_for(condition, message="Live sync made no progress."):
            deadline = time.monotonic() + 120
            while not condition():
                require(time.monotonic() < deadline, message)
                time.sleep(0.2)

        def background(witness, reached):
            """Run live sync until the witness is copied and it has reached a session."""
            live = live_sync()
            try:
                wait_for(
                    lambda: witness in box.session_state(path).get("synced", {})
                    and reached in live.touched_sessions()
                )
                time.sleep(3)
            finally:
                status = live.stop(timeout=60)
            return status

        side = root / "live-worktree"
        bounded(
            ["git", "worktree", "add", "--quiet", "-b", "live", str(side)],
            source_env,
            project,
        )
        live_moved = seed(source, "ses_fixture_live_moved", project)
        move(live_moved, side)
        live_agent = seed(source, "ses_fixture_live_agent", side, parent=live_moved)
        live = live_sync()
        try:
            wait_for(lambda: live_moved in box.session_state(path).get("synced", {}))
            first = box.session_state(path)["synced"][live_moved]
            rename(source, live_moved, "Changed while live sync runs")
            wait_for(
                lambda: box.session_state(path)["synced"][live_moved] != first,
                "Live sync did not pick up a change in a moved conversation.",
            )
        finally:
            live.stop(timeout=60)
        verify_archive(live_moved)
        require(
            live_agent not in box.session_state(path)["host_sessions"],
            "Live sync copied an agent.",
        )
        print(
            "PASS: native V2 live sync copies a moved conversation on the fly, without its agent.",
            flush=True,
        )

        unrecorded_host_copies(source, host, data, path, sync, archive_id, background)
    background_jobs(binary, root / "background-jobs")


def unrecorded_host_copies(source, host, data, path, sync, archive_id, background):
    """Without a verified record, a host copy is replaced only if nothing is lost."""
    project = Path(data["project"])
    controller = path.parent / "controller"

    def forget(ident, *, claimed=False):
        state = box.session_state(path)
        for key in ("synced", "host_sessions", "export_digests", "db_hashes"):
            state.get(key, {}).pop(ident, None)
        state.pop("db_snapshot_stamp", None)
        if claimed:
            # The record a refused or cut-off write leaves behind.
            state.setdefault("host_sessions", {})[ident] = archive_id(ident)
        box.atomic_json(box.session_file(path), state)

    def copy_of(ident):
        return exported(host, archive_id(ident))

    def unchanged(ident, before):
        require(copy_of(ident) == before, "A host copy with its own content changed.")
        require(
            ident not in box.session_state(path).get("synced", {}),
            "A kept host copy was recorded as synchronized.",
        )

    def current(ident):
        original, copy = exported(source, ident), copy_of(ident)
        require(
            [message["text"] for message in copy["messages"]]
            == [message["text"] for message in original["messages"]]
            and copy["info"]["title"].endswith(original["info"]["title"]),
            "Host copy does not mirror the workspace conversation.",
        )

    def foreign(ident):
        seed(host, archive_id(ident), controller, title="Not made by oc-box")
        return copy_of(ident)

    def continue_on_host(ident):
        copy = copy_of(ident)
        host("DELETE", "/api/session/" + archive_id(ident))
        extra = {
            "id": "msg_hostonly_" + ident.split("_", 1)[-1],
            "type": "user",
            "text": "WRITTEN_ON_THE_HOST",
            "time": {"created": 5},
        }
        host(
            "POST",
            "/api/experimental/session/import",
            {
                "info": copy["info"],
                "messages": [*copy["messages"], extra],
                "location": {"directory": str(controller)},
            },
        )
        return copy_of(ident)

    def rewrite_in_workspace(ident):
        copy = exported(source, ident)
        source("DELETE", "/api/session/" + ident)
        message = {
            "id": "msg_rewritten_" + ident.split("_", 1)[-1],
            "type": "user",
            "text": "REWRITTEN_IN_THE_WORKSPACE",
            "time": {"created": 7},
        }
        source(
            "POST",
            "/api/experimental/session/import",
            {
                "info": copy["info"],
                "messages": [message],
                "location": {"directory": str(project)},
            },
        )

    for route, limit in (("direct", None), ("command-line", 8192)):
        tag = route.split("-")[0]
        with (
            contextlib.nullcontext()
            if limit is None
            else patch.object(
                host_archive_service, "direct_archive_limit", return_value=limit
            )
        ):
            strange = seed(source, f"ses_{tag}_strange", project)
            witness = seed(source, f"ses_{tag}_witness", project)
            before = foreign(strange)
            for _ in range(2):
                expect_refusal(sync, "A foreign host conversation was accepted.")
                unchanged(strange, before)
            current(witness)
            forget(strange, claimed=True)
            expect_refusal(sync, "A claimed foreign host copy was replaced.")
            unchanged(strange, before)
            host("DELETE", "/api/session/" + archive_id(strange))
            sync()
            current(strange)

            leftover = seed(source, f"ses_{tag}_leftover", project)
            sync()
            for claimed in (False, True):
                forget(leftover, claimed=claimed)
                rename(source, leftover, f"renamed {claimed}")
                sync()
                current(leftover)

            continued = seed(source, f"ses_{tag}_continued", project)
            sync()
            forget(continued)
            before = continue_on_host(continued)
            rename(source, continued, "renamed after the host continued")
            for _ in range(2):
                expect_refusal(sync, "A host continuation was discarded.")
                unchanged(continued, before)
            host("DELETE", "/api/session/" + archive_id(continued))
            sync()
            current(continued)

            for claimed in (False, True):
                later = seed(source, f"ses_{tag}_background{int(claimed)}", project)
                other = seed(source, f"ses_{tag}_other{int(claimed)}", project)
                before = foreign(later)
                if claimed:
                    forget(later, claimed=True)
                status = background(other, later)
                unchanged(later, before)
                require(
                    not claimed
                    or (
                        path.parent / "history" / (archive_id(later) + ".json")
                    ).is_file(),
                    "Background sync stopped saving the private copy.",
                )
                require(
                    status["write_clean"] is True,
                    "A kept host copy made background sync look unreliable.",
                )
                require(
                    later in status["touched_sessions"],
                    "Background sync did not leave the kept copy for Quit.",
                )
                for _ in range(2):
                    expect_refusal(sync, "Quit replaced a copy background sync kept.")
                    unchanged(later, before)
                host("DELETE", "/api/session/" + archive_id(later))
                sync()
                current(later)
            recorded = seed(source, f"ses_{tag}_recorded", project)
            beside = seed(source, f"ses_{tag}_beside", project)
            sync()
            before = continue_on_host(recorded)
            rename(source, recorded, "renamed after a recorded copy continued")
            status = background(beside, recorded)
            require(
                copy_of(recorded) == before,
                "Background sync replaced a host copy that was continued.",
            )
            require(
                status["write_clean"] is True and recorded in status["touched_sessions"],
                "Background sync did not leave a continued copy for Quit.",
            )
            for _ in range(2):
                expect_refusal(sync, "What was written on the host was discarded.")
                unchanged(recorded, before)
            current(beside)
            host("DELETE", "/api/session/" + archive_id(recorded))
            sync()
            current(recorded)

            # A message gone from the workspace is no reason to keep its copy.
            rewritten = seed(source, f"ses_{tag}_rewritten", project)
            sync()
            rewrite_in_workspace(rewritten)
            sync()
            current(rewritten)
        print(
            f"PASS: native V2 {route} writes keep what oc-box did not write on the host.",
            flush=True,
        )


def failed_at(error):
    """Repository file and line numbers only: a message may hold native output."""
    repository = Path(__file__).resolve().parents[1]
    return " > ".join(
        f"{Path(frame.filename).name}:{frame.lineno}"
        for frame in traceback.extract_tb(error.__traceback__)
        if Path(frame.filename).resolve().is_relative_to(repository)
    )


def main(binary):
    binary = str(Path(binary).resolve())
    try:
        # Honor Python's normal tempfile/TMPDIR selection; never use real host
        # data or an inherited OpenCode service registration/environment.
        with tempfile.TemporaryDirectory(prefix="oc-box-session-sync-v2-") as temporary:
            exercise(binary, Path(temporary))
    except FixtureFailure as error:
        raise FixtureFailure(f"{error} (at {failed_at(error)})") from None
    except Exception as error:  # noqa: BLE001 -- Keep private native diagnostics out of logs.
        raise FixtureFailure(
            f"Native V2 session-sync fixture failed with {type(error).__name__} "
            f"at {failed_at(error)}; private diagnostics were suppressed."
        ) from None


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--opencode", required=True)
    args = parser.parse_args()
    try:
        main(args.opencode)
    except FixtureFailure as error:
        print("FAIL: " + str(error), file=sys.stderr)
        raise SystemExit(1) from None

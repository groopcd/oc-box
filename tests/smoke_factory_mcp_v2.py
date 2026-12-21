"""Exercise the Factory Client MCP bridge in real synthetic native V2 sessions.

Usage: python3 -B tests/smoke_factory_mcp_v2.py --opencode /path/to/opencode-v2
Native sessions, HTTP/WebSocket, Factory storage and the coordinator socket are
real. A local adapter supplies a synthetic owner lease and runs the providerless
helpers outside Podman. No live host acceptance or review execution is claimed.
"""

import argparse
import contextlib
import io
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace
from urllib.parse import urlencode
from unittest.mock import patch

from smoke_attachments_v2 import create_session, invoke
from smoke_session_sync_v2 import bounded, private_environment, seed
from smoke_sharing_v2 import Failure, canned_provider, require, wait
from oc_box import factory_client, factory_mcp, factory_service, oc_box as box
from oc_box import opencode_compat, opencode_v2_io


WORKSPACE = "a" * 32
BASE, HEAD = "b" * 40, "c" * 40
MODELS = {"coder": "fixture/one", "reviewer": "fixture/two"}


class Terminal(io.StringIO):
    def isatty(self):
        return True


@contextlib.contextmanager
def coordinator(root):
    registry = root / "workspaces" / WORKSPACE
    registry.mkdir(parents=True, mode=0o700)
    endpoint = factory_client.address(WORKSPACE, state_root=root, create=True)
    done = threading.Event()
    errors = []

    def forbid_review():
        errors.append("unexpected-review-execution")
        raise Failure(errors[-1])

    with factory_service._state_directory(
        registry / "workspace.json", WORKSPACE
    ) as directory:
        book = factory_service._RunBook(directory, WORKSPACE)
        book.request("configure_review", MODELS)
        book.request("pause_queue", {})
        other = book.request("start_review", {"base": BASE, "head": HEAD})["run_id"]

        def listen():
            try:
                factory_service._listen(
                    endpoint, book, forbid_review, Failure, lambda: not done.is_set()
                )
            except Exception:
                errors.append("coordinator-listener")

        worker = threading.Thread(target=listen, daemon=True)
        worker.start()
        try:
            wait(
                lambda: factory_client.snapshot(WORKSPACE, state_root=root),
                "coordinator-not-ready",
                10,
            )
            yield other
        finally:
            done.set()
            worker.join(5)
            require(
                not worker.is_alive() and not endpoint.exists() and not errors,
                "coordinator-shutdown",
            )


@contextlib.contextmanager
def broker(native, env, root, project, session, version):
    lease, owner = socket.socketpair()
    closed, refused = threading.Event(), []

    def client_command(_box, _data, connection, arguments):
        require(
            connection == native.endpoint and arguments[0] == "python3",
            "private-helper-binding",
        )
        return box.ContainerCommand(
            [sys.executable, *arguments[1:]],
            {**env, "OPENCODE_PASSWORD": native.endpoint["password"]},
        )

    @contextlib.contextmanager
    def attach(_box, _path, _data, *, create_runtime):
        require(not create_runtime, "bridge-attempted-instantiation")
        with lease:
            yield SimpleNamespace(stream=lease, connection=native.endpoint)

    runtime = SimpleNamespace(
        PACKAGE=box.PACKAGE,
        BoxError=box.BoxError,
        workspace_service=SimpleNamespace(
            client_command=client_command, _attach_control=attach
        ),
        state_root=lambda: root,
        container_project=lambda _: str(project),
    )

    def run(command, *, input, timeout, capture, private, check):
        require(capture and private and not check, "bridge-helper-private")
        return subprocess.run(
            command,
            input=input,
            timeout=timeout,
            capture_output=True,
            text=True,
            env=command.environment,
        )

    runtime.run = run
    data = {"id": WORKSPACE, "opencode_version": version}
    source = factory_mcp._native_source(runtime)
    require(
        factory_mcp._native_root(runtime, data, native.endpoint, source, session),
        "native-root-preflight",
    )
    child = seed(native, "ses_fixture_child", project, parent=session)
    foreign_dir = project.with_name("foreign")
    foreign_dir.mkdir()
    foreign = create_session(native, foreign_dir, "Synthetic foreign root")
    marked = native(
        "POST",
        "/api/session",
        {
            "location": {"directory": str(project)},
            "title": "Synthetic Factory-owned root",
            "metadata": {"oc_box_factory_review": {"version": 1}},
        },
    )["data"]["id"]
    require(
        not factory_mcp._native_root(runtime, data, native.endpoint, source, child),
        "native-child-admission",
    )
    require(
        not factory_mcp._native_root(runtime, data, native.endpoint, source, foreign),
        "native-other-directory-admission",
    )
    require(
        not factory_mcp._native_root(runtime, data, native.endpoint, source, marked),
        "native-factory-marker-admission",
    )

    def serve():
        try:
            factory_mcp.bridge(
                runtime, root / "workspace.json", data, session, base=BASE, head=HEAD
            )
        except box.BoxError as exc:
            refused.append(str(exc))
        finally:
            closed.set()

    output = Terminal()
    with (
        owner,
        patch.object(sys, "stdin", Terminal()),
        patch.object(sys, "stderr", output),
    ):
        worker = threading.Thread(target=serve, daemon=True)
        worker.start()
        try:
            match = wait(
                lambda: (
                    re.search(r"oc_box_factory_[0-9a-f]{32}", output.getvalue())
                    or closed.is_set()
                ),
                "bridge-readiness",
                35,
            )
            require(not closed.is_set(), "bridge-handshake")
            yield match.group(0)
        finally:
            owner.close()
            worker.join(10)
            require(not worker.is_alive(), "bridge-shutdown")
    require(
        refused == ["The private workspace lease ended; Factory tools are closed."],
        "lease-close-revocation",
    )


def exercise(binary, temporary):
    project = temporary / "project"
    project.mkdir()
    env = private_environment(temporary / "native")
    version = opencode_compat.version(bounded([binary, "--version"], env, project))
    print(f"Native OpenCode {version}; synthetic Factory Client MCP.", flush=True)
    with canned_provider() as (port, state):
        config = Path(env["XDG_CONFIG_HOME"]) / "opencode/opencode.json"
        config.parent.mkdir(exist_ok=True)
        config.write_text(
            json.dumps(
                {
                    "provider": {
                        "fixture": {
                            "npm": "@ai-sdk/openai-compatible",
                            "models": {
                                "probe": {
                                    "name": "Factory synthetic caller",
                                    "limit": {"context": 32000, "output": 2000},
                                }
                            },
                            "options": {
                                "baseURL": f"http://127.0.0.1:{port}/v1",
                                "apiKey": "synthetic-only",
                            },
                        }
                    },
                    "model": "fixture/probe",
                    "lsp": False,
                }
            ),
            encoding="utf-8",
        )
        previous = Path.cwd()
        os.chdir(project)
        try:
            with (
                patch.dict(os.environ, env, clear=True),
                opencode_v2_io.server(binary) as native,
            ):
                route = native("GET", "/openapi.json")["paths"].get(
                    "/api/experimental/client-mcp", {}
                )
                require(
                    route.get("get", {}).get("x-websocket") is True,
                    "native-client-mcp-unavailable",
                )
                session = create_session(native, project, "Synthetic Factory caller")
                outsider = create_session(native, project, "Synthetic other caller")
                root = temporary / "registry"
                with coordinator(root) as other:
                    with broker(native, env, root, project, session, version) as name:
                        denial, _ = invoke(
                            native,
                            outsider,
                            state,
                            f"""
try {{
    await tools.{name}.start_preset({{preset: 'diff-review'}});
    return 'unexpected';
}} catch (err) {{ return String(err); }}
""",
                        )
                        require(
                            factory_mcp.DENIED in denial["text"], "native-wrong-caller"
                        )
                        result, _ = invoke(
                            native,
                            session,
                            state,
                            f"""
const broker = tools.{name};
const list = await broker.list_presets({{}});
const started = await broker.start_preset({{preset: 'diff-review'}});
const status = await broker.run_status(started);
async function denied(call) {{
    try {{ await call(); return false; }} catch {{ return true; }}
}}
return {{ allowed: list.presets[0].start_allowed, status,
    unrelated: await denied(() => broker.run_status({{run_id: {json.dumps(other)}}})),
    repeated: await denied(() => broker.start_preset({{preset: 'diff-review'}})) }};
""",
                        )
                        result = json.loads(result["text"])
                        view = factory_client.snapshot(WORKSPACE, state_root=root)
                        require(
                            len(view["runs"]) == 2
                            and view["runs"][0]["source"] == "terminal"
                            and result
                            == {
                                "allowed": True,
                                "status": {
                                    "run_id": view["runs"][0]["id"],
                                    "state": "queued",
                                },
                                "unrelated": True,
                                "repeated": True,
                            },
                            "native-approved-review-and-exact-status",
                        )
                    query = "?" + urlencode({"location[directory]": str(project)})
                    wait(
                        lambda: all(
                            item["name"] != name
                            for item in native("GET", "/api/mcp" + query)["data"]
                        ),
                        "native-bridge-removal",
                    )
        finally:
            os.chdir(previous)
    print(
        "PASS: native caller metadata, root/workspace refusals, one approval, exact queued run status and lease-close removal."
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--opencode", type=Path, required=True)
    args = parser.parse_args()

    def timed_out(*_):
        raise Failure("fixture-timeout")

    previous = signal.signal(signal.SIGALRM, timed_out)
    signal.alarm(150)
    try:
        with tempfile.TemporaryDirectory(prefix="fmcp-") as temporary:
            exercise(str(args.opencode.resolve()), Path(temporary).resolve())
    except Failure as exc:
        print(f"FAIL: native Factory Client MCP ({exc}).", file=sys.stderr)
        return 1
    except (Exception, KeyboardInterrupt):
        print("FAIL: native Factory Client MCP (unexpected).", file=sys.stderr)
        return 1
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)
    return 0


if __name__ == "__main__":
    sys.exit(main())

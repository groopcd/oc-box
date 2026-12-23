"""Temporary native Client MCP access to one host-approved Factory preset."""

import json
import os
import re
import select
import signal
import subprocess
import sys
import time
import uuid

if __package__:
    from . import attachment_io, factory_client, sharing
else:
    import attachment_io
    import factory_client
    import sharing


PRESET = "diff-review"
SESSION_ID = re.compile(r"ses[A-Za-z0-9_-]{1,125}")
# The coordinator allocates these IDs before it creates any Factory roots.
# Reserve the complete namespace: old runs can age out of the status snapshot.
FACTORY_SESSION_ID = re.compile(r"ses_[0-9a-f]{32}")
RUN_STATES = frozenset(
    ("queued", "running", "complete", "failed", "cancelled", "uncertain")
)
STARTUP_TIMEOUT = 30
IDLE_TIMEOUT = 90
BRIDGE_LIFETIME = 600
WRITE_TIMEOUT = 10
MAX_FRAME = 65536
UNVERIFIED = (
    "Factory bridge could not verify the private native Client MCP connection. "
    "Check that the workspace owner is running and supports Client MCP."
)
DENIED = "Factory tools are unavailable to this native caller."
UNAVAILABLE = (
    "The Factory coordinator is not available. Run 'oc-box factory status' on the host."
)
START_UNVERIFIED = "Factory review admission was not verified. Check Factory status on the host before retrying."
INSTRUCTIONS = (
    "Use ordinary subagents for ad hoc tasks that do not need a tracked Factory run. "
    "Use Factory for the configured independent review of a committed diff. "
    "Use list_presets to discover the Factory review approved by the host. "
    "On user request, use start_preset once if list_presets permits it. "
    "Use run_status with only the run ID returned by that call. "
    "The host selects the workspace, session, models and commits."
)


class BridgeError(ValueError):
    """Fixed errors safe to display without exposing private state."""


def _session_id(value):
    return isinstance(value, str) and SESSION_ID.fullmatch(value) is not None


def _run_id(value):
    return isinstance(value, str) and factory_client.RUN_ID.fullmatch(value) is not None


def _tools():
    tools = []
    for name, description, properties in (
        (
            "list_presets",
            "List the host-approved Factory preset and whether it can be started once.",
            {},
        ),
        (
            "start_preset",
            "Start the host-approved diff review once. The diff may be sent to the model providers selected on the host.",
            {"preset": {"type": "string", "enum": [PRESET]}},
        ),
        (
            "run_status",
            "Check the state of the exact Factory run returned by start_preset on this bridge.",
            {"run_id": {"type": "string", "pattern": "^F-[0-9a-f]{16}$"}},
        ),
    ):
        tools.append(
            {
                "name": name,
                "description": description,
                "inputSchema": {
                    "type": "object",
                    "properties": properties,
                    "required": list(properties),
                    "additionalProperties": False,
                },
                "annotations": {
                    "readOnlyHint": name != "start_preset",
                    "destructiveHint": False,
                    "openWorldHint": name == "start_preset",
                },
            }
        )
    return tools


def _factory_owned(view, session):
    if FACTORY_SESSION_ID.fullmatch(session):
        return True
    return any(
        step.get("session_id") == session
        for run in view["runs"]
        for step in run["steps"]
    )


def _review_models(view):
    for workflow in view["workflows"]:
        if workflow.get("id") == PRESET:
            models = workflow.get("models")
            if (
                isinstance(models, dict)
                and set(models) == {"coder", "reviewer"}
                and all(
                    isinstance(value, str) and factory_client.MODEL.fullmatch(value)
                    for value in models.values()
                )
            ):
                return models.copy()
    return None


class MCP:
    def __init__(
        self, session, version, *, verify_native, snapshot, start_review, preset=None
    ):
        self.session = session
        self.version = version
        self.verify_native = verify_native
        self.snapshot = snapshot
        self.start_review = start_review
        self.preset = preset
        self.initialized = self.negotiated = self.catalogued = self.enabled = False
        self.used = False
        self.run_id = None
        self.activity = None
        self.expires = None

    def activate(self):
        if not self.catalogued:
            raise BridgeError(UNVERIFIED)
        self.enabled = True
        self.activity = time.monotonic()
        self.expires = self.activity + BRIDGE_LIFETIME

    def deadline(self):
        return min(self.expires, self.activity + IDLE_TIMEOUT)

    def _invoke(self, params):
        meta = params.get("_meta")
        caller = meta.get("ai.opencode/sessionID") if isinstance(meta, dict) else None
        if not self.enabled or not _session_id(caller) or caller != self.session:
            raise BridgeError(DENIED)
        name, arguments = params.get("name"), params.get("arguments", {})
        if not isinstance(arguments, dict):
            raise BridgeError("Invalid Factory tool arguments.")
        if name == "list_presets" and not arguments:
            pass
        elif name == "start_preset" and arguments == {"preset": PRESET}:
            if self.preset is None or self.used:
                raise BridgeError(
                    "The host has not approved another Factory review on this bridge."
                )
        elif name == "run_status" and set(arguments) == {"run_id"}:
            if self.run_id is None or arguments["run_id"] != self.run_id:
                raise BridgeError("This Factory run was not issued by this bridge.")
        else:
            raise BridgeError("Invalid Factory tool arguments.")

        view = self.snapshot()
        if view is None:
            raise BridgeError(UNAVAILABLE)
        if _factory_owned(view, caller) or not self.verify_native(caller):
            raise BridgeError(DENIED)
        now = time.monotonic()
        if now >= self.deadline():
            raise BridgeError("The Factory bridge has expired.")
        self.activity = now
        if name == "list_presets":
            return {
                "presets": [
                    {
                        "id": PRESET,
                        "label": "Two-role diff review",
                        "start_allowed": self.preset is not None
                        and not self.used
                        and "start_review" in view["capabilities"],
                    }
                ]
            }
        if name == "start_preset":
            if "start_review" not in view["capabilities"]:
                raise BridgeError(UNAVAILABLE)
            # Consume the single approval before dispatch. A lost reply can
            # follow a successful enqueue; never retry the admission here.
            self.used = True
            try:
                run_id = self.start_review(self.preset).get("run_id")
            except factory_client.FactoryError:
                raise BridgeError(START_UNVERIFIED) from None
            if not _run_id(run_id):
                raise BridgeError(START_UNVERIFIED)
            self.run_id = run_id
            return {"run_id": run_id}
        for run in view["runs"]:
            if run.get("id") == self.run_id and run.get("state") in RUN_STATES:
                return {"run_id": self.run_id, "state": run["state"]}
        raise BridgeError("This Factory run is no longer available on this bridge.")

    def reply(self, request):
        if (
            not isinstance(request, dict)
            or request.get("jsonrpc") != "2.0"
            or not isinstance(request.get("method"), str)
        ):
            raise BridgeError(UNVERIFIED)
        method = request["method"]
        if "id" not in request:
            if method == "notifications/initialized" and self.initialized:
                self.negotiated = True
            return None
        ident = request["id"]
        if type(ident) not in (str, int):
            raise BridgeError(UNVERIFIED)
        response = {"jsonrpc": "2.0", "id": ident}

        def result(value):
            return {**response, "result": value}

        def error(code, message):
            return {**response, "error": {"code": code, "message": message}}

        params = request.get("params", {})
        if not isinstance(params, dict):
            return error(-32602, "Invalid Factory MCP parameters.")
        if method == "initialize":
            client = params.get("clientInfo")
            protocol = params.get("protocolVersion")
            if (
                self.initialized
                or not isinstance(client, dict)
                or client.get("name") != "opencode"
                or client.get("version") != self.version
                or not isinstance(protocol, str)
                or re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", protocol) is None
            ):
                raise BridgeError(UNVERIFIED)
            self.initialized = True
            return result(
                {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "oc-box Factory", "version": "1"},
                    "instructions": INSTRUCTIONS,
                }
            )
        if method == "ping":
            return result({})
        if not self.negotiated:
            return error(-32000, "Initialize this Factory bridge first.")
        if method == "tools/list":
            self.catalogued = True
            return result({"tools": _tools()})
        if method != "tools/call":
            return error(-32601, "Unsupported Factory MCP method.")
        try:
            text = json.dumps(self._invoke(params), separators=(",", ":"))
            return result({"content": [{"type": "text", "text": text}]})
        except BridgeError as exc:
            return result(
                {"isError": True, "content": [{"type": "text", "text": str(exc)}]}
            )


_NATIVE_ROOT_CHECK = """
import json, os, sys

def run():
    session, directory, version = json.loads(sys.stdin.buffer.read(8193))
    ns['BUDGET'] = 5
    ns['MAX_REPLY'] = 256 * 1024
    request = ns['connection'](sys.argv[1], os.environ.pop('OPENCODE_PASSWORD'))
    info = request('GET', '/api/info')
    if not isinstance(info, dict) or info.get('version') != version:
        return False
    reply = request('GET', '/api/session/' + session)
    root = reply.get('data') if isinstance(reply, dict) else None
    if not isinstance(root, dict):
        return False
    location = root.get('location')
    times = root.get('time')
    metadata = root.get('metadata')
    return (
        root.get('id') == session
        and root.get('parentID') is None
        and root.get('revert') is None
        and isinstance(location, dict)
        and location.get('directory') == directory
        and isinstance(times, dict)
        and times.get('archived') is None
        and (metadata is None or (isinstance(metadata, dict) and 'oc_box_factory_review' not in metadata))
    )

try:
    ok = run()
except Exception:
    ok = False
sys.stdout.write('yes\\n' if ok else 'no\\n')
"""


def _native_source(box):
    return (
        "ns = {'__name__': 'oc_box_factory_native_check'}\nexec("
        + repr((box.PACKAGE / "attachment_io.py").read_text())
        + ", ns)\n"
        + _NATIVE_ROOT_CHECK
    )


def _native_root(box, data, connection, source, caller):
    try:
        command = box.workspace_service.client_command(
            box,
            data,
            connection,
            ["python3", "-I", "-S", "-B", "-c", source, connection["url"]],
        )
        result = box.run(
            command,
            input=json.dumps(
                [caller, box.container_project(data), data["opencode_version"]]
            ),
            capture=True,
            private=True,
            check=False,
            timeout=8,
        )
        return result.returncode == 0 and result.stdout == "yes\n"
    except (box.BoxError, OSError, ValueError, subprocess.SubprocessError):
        return False


def _pump(process, lease, protocol, ready):
    """Bound the foreground lease even if the native peer pings or stops reading."""
    incoming, outgoing = b"", b""
    os.set_blocking(process.stdin.fileno(), False)
    os.set_blocking(process.stdout.fileno(), False)
    start = time.monotonic()
    write_deadline = None
    while True:
        now = time.monotonic()
        if protocol.enabled:
            if now >= protocol.deadline():
                return
        elif now >= start + STARTUP_TIMEOUT:
            raise BridgeError(UNVERIFIED)
        if write_deadline is not None and now >= write_deadline:
            raise BridgeError(UNVERIFIED)

        if not outgoing and b"\n" in incoming:
            line, _, incoming = incoming.partition(b"\n")
            response = protocol.reply(json.loads(line))
            if response is not None:
                outgoing = json.dumps(response, ensure_ascii=True).encode() + b"\n"
                if len(outgoing) > MAX_FRAME:
                    raise BridgeError(UNVERIFIED)
                write_deadline = time.monotonic() + WRITE_TIMEOUT
            continue
        if not outgoing and protocol.catalogued and not protocol.enabled:
            if process.poll() is not None:
                raise BridgeError(UNVERIFIED)
            protocol.activate()
            ready()

        readable, writable, _ = select.select(
            [lease] if outgoing else [lease, process.stdout],
            [process.stdin] if outgoing else [],
            [],
            0.2,
        )
        if lease in readable:
            raise BridgeError(
                "The private workspace lease ended; Factory tools are closed."
            )
        if process.stdout in readable:
            chunk = os.read(process.stdout.fileno(), MAX_FRAME + 1 - len(incoming))
            if not chunk:
                raise BridgeError(UNVERIFIED)
            incoming += chunk
            if len(incoming) > MAX_FRAME:
                raise BridgeError(UNVERIFIED)
        if process.stdin in writable:
            try:
                outgoing = outgoing[os.write(process.stdin.fileno(), outgoing) :]
            except BlockingIOError:
                pass
            if not outgoing:
                write_deadline = None


def _stop(process):
    try:
        process.stdin.close()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            for sig in (signal.SIGTERM, signal.SIGKILL):
                try:
                    os.killpg(process.pid, sig)
                except ProcessLookupError:
                    pass
                try:
                    process.wait(timeout=2)
                    return
                except subprocess.TimeoutExpired:
                    pass
            raise BridgeError("Factory bridge helper shutdown was not verified.")
    finally:
        process.stdout.close()


def bridge(box, path, data, session, *, base=None, head=None):
    if not (sys.stdin.isatty() and sys.stderr.isatty()):
        raise box.BoxError("Run 'oc-box factory bridge' in a foreground host terminal.")
    version = data.get("opencode_version")
    if (
        not attachment_io.canonical_v2(version)
        or not _session_id(session)
        or FACTORY_SESSION_ID.fullmatch(session)
    ):
        raise box.BoxError(
            "Select an ordinary root session in a running stable OpenCode V2 workspace."
        )

    workspace_id = data["id"]
    state_root = box.state_root()
    generation = None

    def snapshot():
        current = factory_client.snapshot(workspace_id, state_root=state_root)
        if current is not None and (
            generation is None or current["generation"] == generation
        ):
            return current
        return None

    def start_review(preset):
        return factory_client.call(
            workspace_id,
            "start_review",
            preset,
            state_root=state_root,
            expected_generation=generation,
        )

    try:
        view = snapshot()
        if view is None:
            why = factory_client.why_unavailable(workspace_id, state_root=state_root)
            raise BridgeError(str(why) if why.code == "owner-gone" else UNAVAILABLE)
        generation = view["generation"]
        if _factory_owned(view, session):
            raise BridgeError(DENIED)
        preset = None
        if base is not None:
            models = _review_models(view)
            if models is None or "start_review" not in view["capabilities"]:
                raise BridgeError(
                    "Set the Factory review model for each role on the host before approving a bridge review."
                )
            preset = {"base": base, "head": head, **models, "source": "terminal"}

        with box.workspace_service._attach_control(
            box, path, data, create_runtime=False
        ) as attached:
            source = _native_source(box)
            lease, connection = attached.stream, attached.connection

            def verify(caller):
                return (
                    not select.select([lease], [], [], 0)[0]
                    and _native_root(box, data, connection, source, caller)
                    and not select.select([lease], [], [], 0)[0]
                )

            if not verify(session):
                raise BridgeError(DENIED)
            protocol = MCP(
                session,
                version,
                verify_native=verify,
                snapshot=snapshot,
                start_review=start_review,
                preset=preset,
            )
            name = "oc_box_factory_" + uuid.uuid4().hex
            command = box.workspace_service.client_command(
                box,
                data,
                connection,
                [
                    "python3",
                    "-I",
                    "-S",
                    "-B",
                    "-c",
                    sharing.transport_source(box),
                    connection["url"],
                    box.container_project(data),
                    name,
                ],
            )
            process = subprocess.Popen(
                command,
                env=command.environment,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
                **command.engine_spawn_options,
            )

            def ready():
                mode = "one review authorized" if preset else "read-only"
                print(
                    f"Factory Client MCP ready ({mode}): {name}. "
                    f"Available for up to {BRIDGE_LIFETIME // 60} minutes; closes after {IDLE_TIMEOUT} seconds idle or Ctrl-C.",
                    file=sys.stderr,
                    flush=True,
                )

            try:
                _pump(process, lease, protocol, ready)
            finally:
                _stop(process)
    except BridgeError as exc:
        raise box.BoxError(str(exc)) from None
    except (
        box.BoxError,
        OSError,
        ValueError,
        KeyError,
        TypeError,
        RecursionError,
        subprocess.SubprocessError,
    ):
        raise box.BoxError(UNVERIFIED) from None

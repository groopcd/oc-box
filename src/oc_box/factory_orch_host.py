"""Host-side plumbing of the Factory orchestrator: the workspace and its engine.

``WorkspaceHost`` is the coordinator's only way to the workspace; tests replace
it. It is also where a result is verified and written to the checkout, outside
the container. ``EngineLink`` starts ``factory_engine`` inside the container through the
same private ``podman exec`` path as the other history workers, sends it the
engine modules over stdin and speaks JSON lines. Endpoint credentials travel on
stdin only, never in argv or the environment.
"""

import contextlib
import hashlib
import json
import queue
import select
import os
import socket
import subprocess
import threading
from pathlib import Path
from urllib.parse import urlsplit

if __package__:
    from . import factory_checkout, factory_client, factory_relay, factory_sandbox
    from . import factory_writeset, workspace_control, workspace_identity
    from . import workspace_service
    from .factory_client import FactoryError
    from .factory_orch_protocol import ENGINE_LINE_LIMIT, EngineError
else:
    import factory_checkout
    import factory_client
    import factory_relay
    import factory_sandbox
    import factory_writeset
    import workspace_control
    import workspace_identity
    import workspace_service
    from factory_client import FactoryError
    from factory_orch_protocol import ENGINE_LINE_LIMIT, EngineError


# The engine and everything it imports, written into the container per launch.
MODULES = (
    "factory_engine.py",
    "factory_engine_stages.py",
    "factory_checkout.py",
    "factory_gitstate.py",
    "factory_writeset.py",
    "factory_needs.py",
    "factory_note.py",
    "factory_setup.py",
    "factory_agent.py",
    "factory_sandbox.py",
    "factory_screenshot.py",
    "file_preview_png.py",
    "factory_relay.py",
    "factory_result.py",
    "factory_text.py",
    "private_memory.py",
)
_START_SECONDS = 120
# How often an engine hears the host's networks again, which can change during a
# run. It forgets them after ``factory_relay.HOST_LIFETIME``.
_HOST_SECONDS = 5

# Argv holds only this loader; the modules arrive on stdin and must match the
# digest it carries. They are kept below the container home by content hash.
_BOOTSTRAP = r"""import hashlib, json, os, sys
DIGEST = "@DIGEST@"
data = sys.stdin.buffer.readline(16777216).rstrip(b"\n")
if hashlib.sha256(data).hexdigest() != DIGEST:
    sys.exit(1)
home = os.environ.get("HOME", "")  # never the passwd home: it is not the workspace's
if not (os.path.isabs(home) and os.path.isdir(home) and os.access(home, os.W_OK | os.X_OK)):
    sys.exit(1)
folder = os.path.join(home, ".local/state/oc-box-factory", "engine-" + DIGEST[:32])
os.makedirs(folder, 0o700, exist_ok=True)
for name, text in json.loads(data).items():
    path, content = os.path.join(folder, name), text.encode()
    try:
        with open(path, "rb") as handle:
            if handle.read() == content:
                continue
    except OSError:
        pass
    part = path + "." + str(os.getpid())
    with open(part, "wb") as handle:
        handle.write(content)
    os.replace(part, path)
sys.path.insert(0, folder)
sys.dont_write_bytecode = True
import factory_engine
sys.exit(factory_engine.main())
"""


def engine_payload(directory=None):
    """``(bootstrap script, module data)`` for one engine launch."""
    directory = Path(directory or __file__).resolve()
    if directory.is_file():
        directory = directory.parent
    files = {name: (directory / name).read_text("utf-8") for name in MODULES}
    data = json.dumps(files, sort_keys=True).encode()
    script = _BOOTSTRAP.replace("@DIGEST@", hashlib.sha256(data).hexdigest())
    return script, data


class EngineFailure(EngineError):
    """An engine operation's refusal, with the engine's short detail code."""

    def __init__(self, code, uncertain=False, detail=""):
        super().__init__(code, uncertain)
        self.detail = detail


class EngineLink:
    """One engine process. Calls may come from any thread.

    ``on_event``, ``on_exit(link)`` and ``post`` callbacks run on the reader
    thread, so they must never wait for another engine reply. ``on_notes`` takes
    ``factory_sandbox.note`` lines: the engine's own, and one for an engine that
    dies or stops answering.
    """

    def __init__(self, command, data, *, on_event=None, on_exit=None, on_notes=None):
        self._on_event = on_event or (lambda event: None)
        self._on_exit = on_exit or (lambda link: None)
        self._lock = threading.Lock()
        self._pending = {}
        self._sequence = 0
        self.on_notes = on_notes or (lambda notes: None)  # why things failed
        self._ready = threading.Event()
        self._ended = threading.Event()
        self.closed = False
        self._closing = self._killed = self._late = False
        options = {
            "start_new_session": True,
        }
        try:
            self.process = subprocess.Popen(
                list(command),
                env=getattr(command, "environment", None),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                **options,
            )
        except (OSError, ValueError, subprocess.SubprocessError):
            raise EngineFailure("engine") from None
        self._reader = threading.Thread(target=self._read, daemon=True)
        self._reader.start()
        # A writer thread, so a caller holding a lock never blocks on a full pipe.
        self._outgoing = queue.SimpleQueue()
        self._outgoing.put(getattr(command, "stdin_prefix", b"") + data + b"\n")
        self._writer = threading.Thread(target=self._write, daemon=True)
        self._writer.start()
        self._late = not self._ready.wait(_START_SECONDS)
        if self._late or self.closed:
            self.close(wait=1)
            raise EngineFailure("engine")

    def _write(self):
        while (data := self._outgoing.get()) is not None:
            try:
                self.process.stdin.write(data)
                self.process.stdin.flush()
            except (OSError, ValueError):
                return  # the reader reports every lost reply
        with contextlib.suppress(OSError, ValueError):
            self.process.stdin.close()

    def _ending(self, garbled):
        """What to journal about an engine whose replies ended, or None."""
        if self._late:
            return "timeout"
        if self._killed:
            return None  # this side ended it, for taking too long to close
        try:
            status = self.process.wait(2)
        except subprocess.TimeoutExpired:
            status = None
        if status:  # for ``podman exec``, 128 + the signal that ended the engine
            return factory_sandbox.exit_cause(status)
        if garbled:
            return "invalid"
        return None if self._closing else "closed"

    def _read(self):
        stream, garbled = self.process.stdout, True
        try:
            while line := stream.readline(ENGINE_LINE_LIMIT + 1):
                if len(line) > ENGINE_LINE_LIMIT:
                    break
                message = json.loads(line)
                if not isinstance(message, dict):
                    break
                if notes := message.pop("diagnostics", None):
                    self.on_notes(notes)
                if "event" in message:
                    if message["event"] == "ready":
                        self._ready.set()
                    else:
                        self._on_event(message)
                    continue
                with self._lock:
                    waiter = self._pending.pop(message.get("seq"), None)
                if waiter is not None:
                    waiter(message)
            else:
                garbled = False  # the stream simply ended
        except (OSError, ValueError, RecursionError):
            pass
        finally:
            with contextlib.suppress(Exception):  # the waiters must still be told
                if cause := self._ending(garbled):
                    self.on_notes([f"engine {cause}"])
            self._ended.set()
            with self._lock:
                self.closed = True
                pending, self._pending = list(self._pending.values()), {}
            self._ready.set()
            for waiter in pending:
                waiter(None)
            self._on_exit(self)

    def post(self, operation, args=None, done=None):
        """Send without waiting. ``done(data, error)`` gets the outcome.

        ``init`` also carries the host's networks, which are then repeated while
        the engine lasts.
        """
        done = done or (lambda data, error: None)
        if operation == "init":
            args = {**(args or {}), "host_networks": factory_relay.host_networks()}
            threading.Thread(target=self._report_host, daemon=True).start()

        def finish(reply):
            if reply is None:
                done(None, EngineFailure("engine", True))
            elif reply.get("ok") is True and isinstance(reply.get("data"), dict):
                done(reply["data"], None)
            else:
                done(
                    None,
                    EngineFailure(
                        str(reply.get("error", "engine")),
                        reply.get("uncertain") is True,
                        str(reply.get("detail", "")),
                    ),
                )

        with self._lock:
            if self.closed:
                sent = False
            else:
                self._sequence += 1
                line = json.dumps(
                    {"seq": self._sequence, "op": operation, "args": args or {}}
                ).encode()
                sent = len(line) < ENGINE_LINE_LIMIT
                if sent:
                    self._pending[self._sequence] = finish
                    self._outgoing.put(line + b"\n")
        if not sent:
            done(None, EngineFailure("engine"))

    def _report_host(self):
        while not self._ended.wait(_HOST_SECONDS):
            networks = factory_relay.host_networks()
            self.post("host-networks", {"host_networks": networks})

    def call(self, operation, args=None, timeout=60):
        answered, outcome = threading.Event(), []

        def done(data, error):
            outcome.append((data, error))
            answered.set()

        self.post(operation, args, done)
        if not answered.wait(timeout):
            self.on_notes(["engine timeout"])
            raise EngineFailure("engine", True)
        data, error = outcome[0]
        if error is not None:
            raise error
        return data

    def close(self, *, wait=60):
        """Ending the stream stops every agent; an apply finishes first."""
        self._closing = True
        self._ended.set()
        self._outgoing.put(None)
        self._writer.join(10)
        try:
            self.process.wait(wait)
        except subprocess.TimeoutExpired:
            self._killed = True
            self.process.kill()  # only the client; the engine sees the end too
            self.process.wait()
        if threading.current_thread() is not self._reader:
            self._reader.join(10)
        with contextlib.suppress(OSError, ValueError):
            self.process.stdout.close()


class WorkspaceHost:
    """The registered workspace, as the coordinator may use it."""

    def __init__(self, box, path, data):
        self.box, self.path, self.data = box, path, data

    def project(self):
        return self.box.container_project(self.data)

    def alerts_enabled(self):
        """The workspace's saved choice, read for each alert."""
        return self._saved("factory_alerts", unreadable=False)

    def local_limits(self):
        """The saved multiplier for local models, read for each engine."""
        return self._saved("factory_local_limits", unreadable=1)

    def _saved(self, name, *, unreadable):
        if __package__:
            from . import workspace_preferences
        else:
            import workspace_preferences
        try:
            saved = workspace_preferences.read(self.path, self.data["id"])
        except workspace_preferences.PreferenceError:
            return unreadable
        return saved.get(name, getattr(workspace_preferences, f"DEFAULT_{name.upper()}"))

    def owner_ready(self):
        """Whether an owner answers on its private control socket."""
        try:
            address = workspace_service.socket_path(self.box, self.data, create=False)
            with socket.socket(socket.AF_UNIX) as stream:
                stream.settimeout(0.5)
                stream.connect(str(address))
                if not factory_client.same_user(stream):
                    return False
                request = {"action": "factory-readiness", "workspace": self.data["id"]}
                stream.sendall(factory_client.encode_record(request, 512))
                factory_client.read_record(stream, 512, timeout=0.5)
            return True
        except (OSError, ValueError, RecursionError, self.box.BoxError):
            return False

    @contextlib.contextmanager
    def _attached(self):
        try:
            context = workspace_service._attach_control(
                self.box, self.path, self.data, create_runtime=False, holder="factory"
            )
            attached = context.__enter__()
        except Exception:
            raise FactoryError("owner-required") from None
        try:
            yield attached
        finally:
            context.__exit__(None, None, None)

    @contextlib.contextmanager
    def attach(self):
        """A counted lease on the owner; yields its private connection."""
        with self._attached() as attached:
            yield attached.connection

    @contextlib.contextmanager
    def lease(self):
        """Keep the owner waiting; yields whether that owner is still there."""
        with self._attached() as attached:
            poll = select.poll()
            poll.register(attached.stream, select.POLLIN | select.POLLRDHUP)
            yield lambda: not poll.poll(0)

    def _inspected(self):
        """The running container, mounted as registered; FactoryError
        ``workspace-stopped`` if none."""
        engine = None
        safeguard = getattr(self.box, "runtime_safeguard", None)
        try:
            if safeguard and self.data.get("devices"):
                engine = safeguard.client_engine(self.box, self.path, self.data)
            return workspace_service.validate_workspace(
                self.box,
                self.path,
                self.data,
                **({"engine_env": engine} if engine is not None else {}),
            )
        except Exception:
            raise FactoryError("workspace-stopped") from None

    def identity(self):
        """The running container; FactoryError ``workspace-stopped`` if none."""
        inspected = self._inspected()
        try:
            state = inspected["State"]
            return (inspected["Id"], state["StartedAt"], state["Pid"])
        except (KeyError, TypeError):
            raise FactoryError("workspace-stopped") from None

    # ---- the checkout, from this side ------------------------------------------
    def mounted(self):
        """Paths in the project where the container has something else mounted."""
        inspected = self._inspected()
        try:
            targets = [mount["Destination"] for mount in inspected.get("Mounts", [])]
            targets += (inspected.get("HostConfig") or {}).get("Tmpfs") or {}
            prefix = os.path.normpath(self.project()) + "/"
            return frozenset(
                path.removeprefix(prefix)
                for path in map(os.path.normpath, targets)
                if path.startswith(prefix)
            )
        except (AttributeError, KeyError, TypeError):
            raise FactoryError("workspace-stopped") from None

    def _registered(self, descriptor):
        """Whether the opened folder is the one this workspace was made for."""
        return workspace_identity.matches(
            self.data, *workspace_identity.snapshot_fd(descriptor)
        )

    def verify(self, base, export, reported, protect=()):
        """``(write set, what to show of it)`` of an engine's export. ResultError
        where it cannot be vouched for. ``protect`` are the globs of the user's
        required checks, which the workspace is not asked about."""
        writeset, before = factory_writeset.read_export(export, base)
        project = os.path.realpath(self.data["project"])
        bare = factory_checkout.layouts(project, writeset)
        return writeset, factory_writeset.describe(
            writeset, before, reported=reported, bare=bare, protect=protect
        )

    def unprotected(self):
        """Whether ``apply`` cannot write here, because the checkout's filesystem
        lacks what it needs: only the workspace can then, if the user accepts."""
        project = os.path.realpath(self.data["project"])
        return factory_checkout.lacks_unnamed_files(project)

    def line_endings(self, writeset, unprotected=False):
        """The paths an apply would write with CRLF, as the checkout is now."""
        project = os.path.realpath(self.data["project"])
        # Such filesystems often make up modes, which Git is told to ignore.
        return factory_checkout.line_endings(
            project, writeset, filemode=not unprotected
        )

    def unfinished(self, state):
        """Whether an apply of the host's own is unfinished."""
        record = factory_checkout.Journal(state).read()
        return record is not None and record["state"] != "committed"

    def before_workspace_write(self, state):
        """The mounts the workspace's writer must leave alone; ApplyError while
        an apply of the host's own is unfinished."""
        if self.unfinished(state):
            raise factory_checkout.ApplyError("interrupted")
        try:
            return sorted(self.mounted())
        except FactoryError:  # nothing has been written
            raise factory_checkout.ApplyError("failed") from None

    def apply(self, writeset, head, state, crlf):
        """Write ``writeset`` into the project, with the confirmed ``crlf``
        paths. ``state`` is the descriptor of the private Factory state folder,
        which holds the journal."""
        try:
            mounts = self.mounted()
        except FactoryError:  # nothing has been written
            raise factory_checkout.ApplyError("failed") from None
        factory_checkout.apply(
            os.path.realpath(self.data["project"]),
            writeset,
            journal=factory_checkout.Journal(state),
            head=head,
            check_root=self._registered,
            mounts=mounts,
            crlf=crlf,
        )

    def recover(self, state):
        """Recover from the host's journal; None where only one written in the
        workspace is there."""
        project = os.path.realpath(self.data["project"])
        journal = factory_checkout.Journal(state)
        git = os.path.join(project, ".git")
        if journal.read() is None and (os.path.islink(git) or not os.path.isdir(git)):
            return None  # a Git folder elsewhere: only the workspace writes there
        return factory_checkout.recover(
            project,
            journal=journal,
            check_root=self._registered,
        )

    def stop_baseline(self):
        """The stop request a run must outlive, initialized like a launch does."""
        try:
            return workspace_control.capture(self.path)
        except (workspace_control.ControlError, OSError):
            raise FactoryError("workspace-stopped") from None

    def stop_unchanged(self, baseline):
        try:
            return workspace_control.unchanged(self.path, baseline)
        except (workspace_control.ControlError, OSError):
            return False

    def server(self, connection):
        """``(port, password)`` of the workspace's own OpenCode server."""
        endpoint = workspace_service.validate_endpoint(dict(connection))
        return urlsplit(endpoint["url"]).port, connection["password"]

    def engine_command(self, connection, script):
        """Build inside ``attach``, which holds any device engine binding."""
        container, _, _ = self.identity()
        return workspace_service.history_worker_command(
            self.box,
            {**self.data, "container": container},
            connection,
            script,
            home=self.data.get("home") or "",  # the engine refuses an empty one
        )

    @contextlib.contextmanager
    def admission(self, timeout):
        """The lock that stop, reset and recovery also take."""
        workspace_control.capture(self.path)  # admission never creates it
        with workspace_control.admission(self.path, timeout):
            yield

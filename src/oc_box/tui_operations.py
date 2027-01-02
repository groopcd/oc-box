"""Explicit dashboard operations with reviewed targets and native TTY handoff.

No passwords, transcripts or command output are retained by this module. The
foreground child uses the same pinned runtime and existing lifecycle CLI; it is
not a container shell or an alternate workspace controller.
"""

import copy
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from enum import Enum
import io
import json
import os
from pathlib import Path
import re
import secrets
import signal
import stat
import subprocess
import sys
import tempfile
import termios
from threading import current_thread, main_thread

if __package__:
    from . import (
        oc_box as box,
        opencode_compat,
        private_memory,
        tui_storage,
        workspace_service,
    )
    from .tui_backend import DashboardBackend
else:
    # -I deliberately removes the script directory; pin imports to this exact
    # runtime, not another installed oc-box or the current project directory.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import oc_box as box
    import opencode_compat
    import private_memory
    import tui_storage
    import workspace_service
    from tui_backend import DashboardBackend


MAX_REQUEST = 128 * 1024
MAX_RESULT = 8192
MAX_REFUSAL = 4096
_ESCAPE_SEQUENCE = re.compile(
    r"\x1b(?:[\]P_^X][^\x07\x1b]*(?:\x07|\x1b\\)?|\[[0-?]*[ -/]*[@-~]|[ -/]*[0-~])"
)
ACTIONS = frozenset(
    {
        "workspace-backup",
        "workspace-inspect",
        "workspace-restore",
        "session-backup",
        "session-inspect",
        "session-restore",
    }
)
READ_ACTIONS = frozenset({"workspace-inspect", "session-inspect"})


def operation_tag(action):
    return {
        "workspace-purge": "workspace-purge",
        "backup-delete": "backup-file-delete",
        "workspace-backup": "backup",
        "session-backup": "backup",
        "workspace-restore": "restore",
        "session-restore": "restore",
        "workspace-inspect": "inspection",
        "session-inspect": "inspection",
    }.get(action, "mutation")


class OperationError(RuntimeError):
    def __init__(self, reason):
        self.reason = reason
        super().__init__(f"Dashboard operation refused ({reason}).")


def fail(reason):
    raise OperationError(reason) from None


def real_path(value):
    if not isinstance(value, (str, Path)) or not str(value).strip():
        fail("path-required")
    path = Path(value).expanduser().absolute()
    if ".." in path.parts or any(ord(char) < 32 for char in str(path)):
        fail("invalid-path")
    for ancestor in (*reversed(path.parents), path):
        try:
            mode = ancestor.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(mode.st_mode):
            fail("symlink-path")
        if ancestor != path and not stat.S_ISDIR(mode.st_mode):
            fail("invalid-parent")
    return path


def file_identity(path, *, private=False):
    path = real_path(path)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        fail("file-unavailable")
    with os.fdopen(fd, "rb") as stream:
        mode = os.fstat(stream.fileno())
        if not stat.S_ISREG(mode.st_mode) or mode.st_nlink != 1:
            fail("regular-file-required")
        if private and (mode.st_uid != os.getuid() or mode.st_mode & 0o077):
            fail("private-owned-file-required")
        return [
            mode.st_dev,
            mode.st_ino,
            mode.st_size,
            mode.st_mtime_ns,
            mode.st_ctime_ns,
        ]


def directory_identity(path):
    path = real_path(path)
    try:
        mode = path.stat()
    except OSError:
        fail("directory-unavailable")
    if not stat.S_ISDIR(mode.st_mode):
        fail("directory-required")
    return [mode.st_dev, mode.st_ino]


def _session(value):
    if not isinstance(value, dict):
        fail("session-selection-required")
    if __package__:
        from .tui_sessions import normalize_session
    else:
        from tui_sessions import normalize_session
    try:
        return normalize_session(value)
    except Exception:
        fail("invalid-session-selection")


def _workspace_action(runtime, workspace):
    try:
        return tui_storage.read_workspace_action(runtime, workspace)
    except tui_storage.StorageError as error:
        if error.reason == "trusted-path-exposure":
            fail("trusted-path-exposure")
        fail("workspace-validation")
    except Exception:
        fail("workspace-validation")


def _workspace_bindings(record):
    """Only immutable metadata leaves the bounded registry reader, never data."""
    return {
        "workspace_file": list(record.identity),
        "workspace_sha256": record.fingerprint,
        "workspace_registry": [list(value) for value in record.registry_identity],
        "workspace_condition": record.project_condition,
    }


def _selected_workspace(runtime, workspace, expected):
    record = _workspace_action(runtime, workspace)
    if expected is not None and (
        workspace != expected.get("workspace")
        or str(record.row.state_root) != expected.get("state_root")
        or record.row.project != expected.get("project")
        or any(
            expected.get("bindings", {}).get(key) != value
            for key, value in _workspace_bindings(record).items()
        )
    ):
        fail("selection-changed")
    return record.row.record_path, record.data


def _workspace_revalidator(runtime, request):
    """Re-read the child's reviewed source without serializing the registration."""
    expected = copy.deepcopy(request)

    def revalidate():
        return _selected_workspace(runtime, expected["workspace"], expected)

    return revalidate


def _session_import(value, executable, *, server=None):
    """Native 2.2.6's import CLI reads stdin; generic API --data does not.

    Do not put history in argv or pretend this is a generic body transport.
    Keep the engine's GET/export/inventory verification: native import exits zero
    for an existing-ID conflict as well as a successful import.
    """
    try:
        info, location = value["info"], value["location"]
        ident, directory = info["id"], location["directory"]
        if not isinstance(ident, str) or not re.fullmatch(r"ses[A-Za-z0-9_-]+", ident):
            fail("invalid-import-body")
        if (
            not isinstance(directory, str)
            or not directory.startswith("/")
            or ".." in Path(directory).parts
            or any(ord(char) < 32 for char in directory)
        ):
            fail("invalid-import-directory")
        if info.get("location") != location:
            fail("import-directory-mismatch")
        body = json.dumps(value, ensure_ascii=True, allow_nan=False)
    except OperationError:
        raise
    except Exception:
        fail("invalid-import-body")
    command = [
        executable,
        "session",
        "import",
        "/proc/self/fd/0",
        "--directory",
        directory,
    ]
    if server is not None:
        command.extend(["--server", server])
    return command, body, ident


def _import_acknowledged(response, ident):
    if response.stdout.strip() != "Imported session: " + ident:
        fail("import-acknowledgement-unverified")


class _OperationBackend(DashboardBackend):
    """Existing native clients with canonical selections and bounded inventories.

    Private registration data is reserved for unchanged native attachment; archive
    associations receive only ID/project metadata. Raw data never enters requests,
    UI reviews, diagnostics, environment or argv. Metadata discovery does not start
    services.
    """

    def __init__(self, runtime, *, request=None):
        super().__init__(runtime)
        self._operation_request = copy.deepcopy(request)
        self._expected_host_pid = None
        self._expected_host_version = None

    def _verify_host_info(self, response, *, expected_pid=None):
        info = response.get("data", response) if isinstance(response, dict) else {}
        pid = info.get("pid")
        if (
            type(pid) is not int
            or pid <= 0
            or (expected_pid is not None and pid != expected_pid)
            or not str(info.get("version", "")).lstrip("v").startswith("2.")
        ):
            fail("native-service-unverified")
        try:
            version = opencode_compat.version(info.get("version", ""))
        except (TypeError, ValueError):
            fail("native-service-unverified")
        if self._expected_host_pid is not None and pid != self._expected_host_pid:
            fail("source-changed")
        if (
            self._expected_host_version is not None
            and version != self._expected_host_version
        ):
            fail("source-changed")
        self._expected_host_pid = pid
        self._expected_host_version = version

    def host_request(self, method, target, value=None):
        if method.upper() == "POST" and target == "/api/experimental/session/import":
            command, body, ident = _session_import(value, "opencode")
            self.host_request("GET", "/api/info")
            env = self.box.maintenance_host_env()
            env["OPENCODE_DISABLE_AUTOUPDATE"] = "1"
            env["OPENCODE_DISABLE_PROJECT_CONFIG"] = "1"
            env["OPENCODE_CONFIG_PROJECT_DISABLE"] = "1"
            env["OPENCODE_DISABLE_CLAUDE_CODE"] = "1"
            # Native import has a stricter service resolver than generic api.
            # Refuse a version mismatch before it can replace a healthy service.
            with tempfile.TemporaryDirectory(prefix="oc-box-host-cli-") as neutral_cwd:
                version = self.box.run(
                    ["opencode", "--version"],
                    env=env,
                    cwd=neutral_cwd,
                    stdin=subprocess.DEVNULL,
                    capture=True,
                    private=True,
                    timeout=15,
                )
                try:
                    cli_version = opencode_compat.version(version.stdout)
                except (TypeError, ValueError):
                    fail("native-version-unverified")
                if cli_version != self._expected_host_version:
                    fail("native-version-mismatch")
                response = self.box.run(
                    command,
                    input=body,
                    env=env,
                    cwd=neutral_cwd,
                    capture=True,
                    private=True,
                    timeout=60,
                )
            _import_acknowledged(response, ident)
            self.host_request("GET", "/api/info")
            return None
        response = super().host_request(method, target, value)
        if method.upper() == "GET" and target == "/api/info":
            self._verify_host_info(response)
        return response

    def _ephemeral_host_connection_request(self, service, method, target, value=None):
        service_pid = getattr(service, "pid", None)
        if method.upper() == "POST" and target == "/api/experimental/session/import":
            server_url = getattr(service, "url", None)
            if (
                type(server_url) is not str
                or re.fullmatch(r"http://127\.0\.0\.1:[1-9][0-9]{0,4}", server_url)
                is None
            ):
                fail("native-service-unverified")
            command, body, ident = _session_import(
                value, service.executable, server=server_url
            )
            self._ephemeral_host_connection_request(service, "GET", "/api/info")
            version_env = dict(service.cli_env(include_password=False))
            version_env["OPENCODE_DISABLE_PROJECT_CONFIG"] = "1"
            version_env["OPENCODE_CONFIG_PROJECT_DISABLE"] = "1"
            version_env["OPENCODE_DISABLE_CLAUDE_CODE"] = "1"
            with tempfile.TemporaryDirectory(prefix="oc-box-host-cli-") as neutral_cwd:
                version = self.box.run(
                    [service.executable, "--version"],
                    env=version_env,
                    cwd=neutral_cwd,
                    stdin=subprocess.DEVNULL,
                    capture=True,
                    private=True,
                    timeout=15,
                )
                try:
                    cli_version = opencode_compat.version(version.stdout)
                except (TypeError, ValueError):
                    fail("native-version-unverified")
                if cli_version != self._expected_host_version:
                    fail("native-version-mismatch")
                import_env = dict(service.cli_env(include_password=True))
                import_env["OPENCODE_DISABLE_PROJECT_CONFIG"] = "1"
                import_env["OPENCODE_CONFIG_PROJECT_DISABLE"] = "1"
                import_env["OPENCODE_DISABLE_CLAUDE_CODE"] = "1"
                response = self.box.run(
                    command,
                    input=body,
                    env=import_env,
                    cwd=neutral_cwd,
                    capture=True,
                    private=True,
                    timeout=60,
                )
            _import_acknowledged(response, ident)
            self._ephemeral_host_connection_request(service, "GET", "/api/info")
            return None
        response = super()._ephemeral_host_connection_request(
            service, method, target, value
        )
        if method.upper() == "GET" and target == "/api/info":
            self._verify_host_info(
                response,
                expected_pid=service_pid if type(service_pid) is int else None,
            )
        return response

    def _workspace_connection_request(
        self, data, connection, method, target, value=None
    ):
        if method.upper() == "POST" and target == "/api/experimental/session/import":
            command, body, ident = _session_import(
                value, self.box.CONTAINER_OPENCODE, server=connection["url"]
            )
            response = self.box.run(
                workspace_service.client_command(self.box, data, connection, command),
                input=body,
                capture=True,
                private=True,
                timeout=60,
            )
            _import_acknowledged(response, ident)
            return None
        return super()._workspace_connection_request(
            data, connection, method, target, value
        )

    def selected(self, workspace):
        return _selected_workspace(self.box, workspace, self._operation_request)

    def inventory(self):
        # Host archive associations need multiple registrations, not native
        # workspace clients. Reuse the dashboard schema and safe storage adapter;
        # validate the directory ID/resources without probing unrelated projects.
        try:
            root = tui_storage._root(self.box)
            source = tui_storage._InventorySource(self.box, root)
            backend = DashboardBackend(source)
            result, skipped = [], 0
            for path, data in backend.inventory():
                try:
                    row = tui_storage._action_row(root, path, data)
                except tui_storage.StorageError:
                    skipped += 1
                    continue
                # Association provenance needs only these two native namespace
                # fields. Raw registration data is reserved for selected attach.
                result.append((path, {"id": row.workspace_id, "project": row.project}))
            self.inventory_skipped = (
                skipped + source.skipped + backend.inventory_skipped
            )
            return result
        except Exception:
            fail("workspace-validation")


@dataclass(frozen=True)
class OperationPlan:
    token: str
    action: str
    confirmation: str
    review: str
    request: dict


class OperationController:
    """Single-use, source-bound reviews; browsing never executes an operation."""

    def __init__(self, runtime, *, read_only=False, demo=False):
        self.box, self.read_only, self.demo = runtime, read_only, demo
        self._plans = {}

    def _allowed(self, action):
        if action == "backup-delete":
            # An open backup descriptor does not authorize unlinking a directory
            # entry that another process can replace. Do not even offer a review.
            fail("backup-delete-disabled")
        if action not in ACTIONS:
            fail("unsupported-action")
        if self.demo:
            fail("demo")
        if self.read_only and action not in READ_ACTIONS:
            fail("read-only")

    def prepare(
        self,
        action,
        *,
        workspace=None,
        backup=None,
        destination=None,
        portable=False,
        recipients=(),
        identities=(),
        origin=None,
        store=None,
        session=None,
        host=False,
        include_opencode=False,
        auth_export=None,
    ):
        self._allowed(action)
        if any(type(flag) is not bool for flag in (portable, host, include_opencode)):
            fail("invalid-backup-kind")
        if (
            (host and action not in {"workspace-backup", "workspace-restore"})
            or (include_opencode and (action != "workspace-restore" or not host))
            or (auth_export is not None and (action != "workspace-backup" or not host))
        ):
            fail("unsupported-action")
        if len(recipients) > 16 or len(identities) > 16:
            fail("too-many-keys")
        request = {
            "version": 1,
            "action": action,
            "state_root": str(self.box.state_root().resolve()),
            "workspace": workspace,
            "backup": str(real_path(backup)),
            "destination": None,
            "portable": portable,
            "recipients": list(recipients),
            "identities": [str(real_path(p)) for p in identities],
            "origin": origin,
            "store": store,
            "session": None,
            "bindings": {},
        }
        bindings = request["bindings"]
        if host:
            request["host"] = True
            if __package__:
                from .host_backup_payload import HostPayloadError, destinations
            else:
                from host_backup_payload import HostPayloadError, destinations
            try:
                bindings["host_roots"] = {
                    name: str(path) for name, path in destinations().items()
                }
            except HostPayloadError:
                fail("unsafe-state")
        if include_opencode:
            request["include_opencode"] = True
        if auth_export is not None:
            if (
                not isinstance(auth_export, (str, Path))
                or not Path(auth_export).is_absolute()
            ):
                fail("invalid-auth-export")
            if __package__:
                from .host_backup_auth import MAX_EXPORT
            else:
                from host_backup_auth import MAX_EXPORT
            export = Path(auth_export)
            identity = file_identity(export, private=True)
            if not 0 < identity[2] <= MAX_EXPORT:
                fail("invalid-auth-export")
            request["auth_export"] = str(export)
            bindings["auth_export"] = identity
        archive = Path(request["backup"])
        bindings["backup_parent"] = directory_identity(archive.parent)
        creating = action in {"workspace-backup", "session-backup"}
        if creating:
            if archive.exists() or archive.is_symlink():
                fail("output-exists")
            bindings["backup_file"] = None
        else:
            bindings["backup_file"] = file_identity(archive)
        if recipients:
            if __package__:
                from .backup_crypto import validate_recipients
            else:
                from backup_crypto import validate_recipients
            try:
                validate_recipients(list(recipients))
            except Exception:
                fail("invalid-recipients")
        for path in request["identities"]:
            bindings["identity:" + path] = file_identity(path, private=True)
        if action.startswith("session-") and action != "session-inspect":
            if (
                origin not in {"host", "workspace"}
                or not isinstance(store, str)
                or not store
            ):
                fail("source-selection-required")
            if origin == "workspace" and workspace != store:
                fail("source-changed")
            if action == "session-backup":
                request["session"] = _session(session)
        if workspace is not None:
            record = _workspace_action(self.box, workspace)
            bindings.update(_workspace_bindings(record))
            request["project"] = record.row.project
        elif action == "workspace-backup" and (not host or portable):
            fail("workspace-selection-required")
        if creating:
            protected = [Path(request["state_root"])]
            if request.get("project"):
                protected.append(Path(request["project"]))
            if any(archive.is_relative_to(path) for path in protected):
                fail("protected-output-path")
            if "auth_export" in request and any(
                Path(request["auth_export"]).is_relative_to(path) for path in protected
            ):
                fail("invalid-auth-export")
        if destination is not None:
            if action == "session-restore" and origin == "workspace":
                if (
                    not isinstance(destination, str)
                    or not destination.startswith("/")
                    or any(ord(c) < 32 for c in destination)
                ):
                    fail("invalid-destination")
                request["destination"] = destination
            else:
                target = real_path(destination)
                request["destination"] = str(target)
                if action == "workspace-restore":
                    if target.exists() or target.is_symlink():
                        fail("destination-exists")
                    bindings["destination_parent"] = directory_identity(target.parent)
                else:
                    bindings["destination_directory"] = directory_identity(target)
        elif action == "session-restore" or (
            action == "workspace-restore" and not host
        ):
            fail("destination-required")
        label = {
            "workspace-backup": "Create encrypted workspace backup",
            "workspace-inspect": "Inspect encrypted workspace or host configuration backup",
            "workspace-restore": "Restore workspace to a NEW directory",
            "session-backup": "Create encrypted session-tree backup",
            "session-inspect": "Inspect encrypted session-tree backup",
            "session-restore": "Restore history with fresh native session IDs",
        }[action]
        workspace_target = (
            workspace if action == "workspace-backup" else request["destination"]
        )
        if host and action == "workspace-backup":
            label = "Create encrypted host configuration backup"
            if workspace_target is not None:
                label = "Create encrypted workspace and host configuration backup"
        elif host:
            label = "Restore host configuration"
            if workspace_target is not None:
                label += " and restore workspace to a NEW directory"
        review = f"{label}\nBackup: {archive}\n"
        if creating:
            if request["recipients"]:
                review += (
                    "Encryption: age public recipients (no password). Anyone with "
                    "a matching private identity can decrypt this archive.\n"
                    + "".join(f"  {recipient}\n" for recipient in request["recipients"])
                )
            else:
                review += "Encryption: a new backup password (no public recipients).\n"
        if workspace:
            review += f"Workspace: {workspace}\nProject: {request.get('project', '')}\n"
        if action == "workspace-backup" and portable:
            review += "Workspace mode: Portable (container OS image not included).\n"
        if origin:
            review += f"Native source: {origin}\nStore: {store}\n"
        if origin == "host":
            if __package__:
                from .tui_sessions import PROCESS_LOCAL_WARNING
            else:
                from tui_sessions import PROCESS_LOCAL_WARNING
            review += PROCESS_LOCAL_WARNING + "\n"
        if request["session"]:
            review += f"Session tree: {request['session']['id']} (including native children)\n"
        if request["destination"]:
            review += f"Destination: {request['destination']}\n"
        if host and action == "workspace-backup":
            review += (
                "Host backup includes oc-box settings, the existing encrypted vault, and native OpenCode configuration, plugins and legacy authentication when present. "
                "The whole host OpenCode database is not captured.\n"
            )
            if auth_export is None:
                review += "No native V2 credential export is included.\n"
            else:
                review += (
                    f"Native V2 credential export file: {request['auth_export']}\n"
                    "Keep the plaintext export outside any backed-up workspace. This operation does not change or remove the export file.\n"
                )
        elif host:
            review += (
                "Host restore installs oc-box settings and the encrypted vault when present, without unlocking the vault or replacing existing files. "
                "The whole host OpenCode database is not restored.\n"
            )
            if include_opencode:
                review += (
                    "Native OpenCode configuration, plugins and saved credentials may also be installed after separate trust approval. "
                    "They can execute code, use credentials or change permissions on next launch. An existing native V2 store is never merged.\n"
                )
            else:
                review += "Native OpenCode settings and saved credentials will not be restored.\n"
            if workspace_target is not None:
                review += "Workspace and host publication are not one transaction. If host activation fails after workspace restore, the workspace remains stopped.\n"
        else:
            if action == "workspace-restore":
                review += "Host settings will not be restored, even if present in this archive.\n"
            review += "No whole host database, global vault or shared cache is replaced or deleted. "
        review += "Restores never overwrite existing workspaces or session IDs.\n"
        if not host or workspace_target is not None:
            review += (
                "Close owning clients before workspace lifecycle operations. Existing locks and identity checks remain authoritative. "
                "A consistent workspace backup can stop an unowned running container and leaves it stopped.\n"
            )
        else:
            review += "No workspace or Podman resources are targeted.\n"
        if not creating or not request["recipients"]:
            review += "Passwords use the existing masked controlling-terminal reader, through the private dashboard prompt when embedded. Passwords are not saved."
        if not host or workspace_target is not None:
            review += " Whole-workspace archives can contain copied configuration/authentication and complete native history; protect the encrypted file."
        # An empty phrase is explicit button approval, not authorization to
        # skip this single-use review or its parent/child binding checks.
        plan = OperationPlan(
            secrets.token_hex(24), action, "", review, copy.deepcopy(request)
        )
        self._plans = {plan.token: copy.deepcopy(plan)}
        return plan

    def confirm(self, plan, phrase):
        self._allowed(getattr(plan, "action", ""))
        expected = self._plans.pop(getattr(plan, "token", ""), None)
        if expected is None or expected != plan or phrase != plan.confirmation:
            fail("invalid-confirmation")
        request = plan.request
        current = self.prepare(
            plan.action,
            workspace=request["workspace"],
            backup=request["backup"],
            destination=request["destination"],
            portable=request["portable"],
            recipients=request["recipients"],
            identities=request["identities"],
            origin=request["origin"],
            store=request["store"],
            session=request["session"],
            host=request.get("host", False),
            include_opencode=request.get("include_opencode", False),
            auth_export=request.get("auth_export"),
        )
        self._plans.clear()
        if current.request != request:
            fail("selection-changed")
        return copy.deepcopy(request)

    def cancel(self, plan):
        """Discard abandoned review metadata without inspecting any target."""
        if type(plan) is OperationPlan:
            self._plans.pop(plan.token, None)


def archive_kind(path, *, expected=None):
    """Explicit read-only routing hint; engines still authenticate all input."""
    import tarfile

    if __package__:
        from .backup_archive import BoundedTarInfo
    else:
        from backup_archive import BoundedTarInfo
    try:
        names = set()
        path = real_path(path)
        with (
            _archive_source(path, expected) as source,
            tarfile.open(fileobj=source, mode="r:", tarinfo=BoundedTarInfo) as archive,
        ):
            for entry in archive:
                if (
                    not entry.isfile()
                    or entry.sparse is not None
                    or entry.name in names
                    or entry.size < 0
                ):
                    fail("invalid-backup-file")
                names.add(entry.name)
                if len(names) > 8:
                    fail("invalid-backup-file")
        core = {"key.age", "manifest.age"}
        if names == core | {"sessions.age"}:
            return "session"
        host = "host.age" in names
        if host:
            names -= {"host.age", "host-auth.age"}
            if names == core:
                return "host"
        workspace = core | {"project.age", "home.age", "registry.age"}
        if names in (workspace, workspace | {"image.age"}):
            return "workspace-host" if host else "workspace"
        fail("unsupported-backup-file")
    except OperationError:
        raise
    except Exception:
        fail("invalid-backup-file")


@contextmanager
def _archive_source(path, expected):
    """Pin all ancestors and the regular input for the untrusted routing hint."""
    ancestor = (
        getattr(os, "O_PATH", os.O_RDONLY)
        | os.O_DIRECTORY
        | os.O_CLOEXEC
        | os.O_NOFOLLOW
    )
    leaf_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    parts = path.parent.parts[1:]
    parent = os.open("/", ancestor if parts else leaf_flags)
    try:
        for index, component in enumerate(parts, 1):
            child = os.open(
                component,
                leaf_flags if index == len(parts) else ancestor,
                dir_fd=parent,
            )
            os.close(parent)
            parent = child
        descriptor = os.open(
            path.name,
            os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=parent,
        )
        with os.fdopen(descriptor, "rb") as source:
            info = os.fstat(source.fileno())
            identity = [
                info.st_dev,
                info.st_ino,
                info.st_size,
                info.st_mtime_ns,
                info.st_ctime_ns,
            ]
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1
                or not 0 < info.st_size <= 16 * 1024**4
                or (expected is not None and identity != expected)
            ):
                fail("unsafe-backup-file")
            yield source
    finally:
        os.close(parent)


def environment(runtime):
    env = runtime.maintenance_host_env()
    env.update(
        OC_BOX_STATE_HOME=str(runtime.state_root().resolve()),
        OC_BOX_UPDATE_CHECKED="1",
        PYTHONNOUSERSITE="1",
        PYTHONDONTWRITEBYTECODE="1",
    )
    return env


def purge_request(runtime, plan, phrase, *, read_only=False, demo=False):
    if __package__:
        from . import tui_storage
    else:
        import tui_storage
    tui_storage.confirm_workspace_purge(
        runtime, plan, phrase, read_only=read_only, demo=demo
    )
    return {
        "version": 1,
        "action": "workspace-purge",
        "workspace": plan.workspace_id,
        "state_root": str(plan.state_root),
        "record_fingerprint": plan.record_fingerprint,
        "record_identity": list(plan.record_identity),
        "registry_identity": [list(value) for value in plan.registry_identity],
        "project_condition": plan.project_condition,
    }


def _result_notice(stream, code):
    """Accept only a bounded static-copy result, never captured command output."""
    if __package__:
        from .tui_notifications import FailureNotice
    else:
        from tui_notifications import FailureNotice
    try:
        stream.seek(0)
        content = stream.read(MAX_RESULT + 1)
        if len(content) > MAX_RESULT:
            return None
        result = json.loads(content)
        if (
            not isinstance(result, dict)
            or set(result) != {"code", "notice"}
            or type(result["code"]) is not int
            or result["code"] != code
        ):
            return None
        notice = result["notice"]
        if not isinstance(notice, dict) or set(notice) != {
            "title",
            "message",
            "severity",
            "timeout",
        }:
            return None
        if not all(
            type(notice[key]) is str
            and 0 < len(notice[key].encode("utf-8")) <= bound
            and all(char.isprintable() for char in notice[key])
            for key, bound in (("title", 256), ("message", 4096))
        ):
            return None
        if (
            notice["severity"] not in {"information", "warning", "error"}
            or type(notice["timeout"]) not in (int, float)
            or not 0 < notice["timeout"] <= 30
        ):
            return None
        return FailureNotice(**notice)
    except Exception:
        return None


@contextmanager
def _foreground_child_interrupts():
    # Ctrl-C reaches the whole foreground process group. Catch it in the parent
    # without raising: subprocess.call would otherwise SIGKILL the child before
    # its streaming/image/lock cleanup finishes. A caught handler resets across
    # exec, unlike SIG_IGN, so the child retains its normal cancellation behavior.
    try:
        previous = signal.signal(signal.SIGINT, lambda _number, _frame: None)
    except ValueError:
        fail("host-terminal-required")
    try:
        yield
    finally:
        signal.signal(signal.SIGINT, previous)


def _foreground_handoff(runtime, request):
    value = json.dumps(request, ensure_ascii=True).encode()
    if len(value) > MAX_REQUEST:
        fail("request-too-large")
    with (
        os.fdopen(private_memory.create("oc-box-dashboard-operation"), "w+b") as stream,
        os.fdopen(private_memory.create("oc-box-dashboard-result"), "w+b") as result,
    ):
        stream.write(value)
        stream.seek(0)
        with _foreground_child_interrupts():
            code = subprocess.call(
                [
                    sys.executable,
                    "-I",
                    "-B",
                    str(runtime.PACKAGE / "tui_operations.py"),
                    "--request-fd",
                    str(stream.fileno()),
                    "--result-fd",
                    str(result.fileno()),
                ],
                env=environment(runtime),
                pass_fds=(stream.fileno(), result.fileno()),
                cwd=Path.home(),
            )
        try:
            result.seek(0)
            content = result.read(MAX_RESULT + 1)
        except OSError:
            content = b""
        return code, content


def handoff(runtime, request, *, on_result=None):
    """Caller suspends Textual; native foreground prompts own the actual TTY."""
    code, content = _foreground_handoff(runtime, request)
    notice = _result_notice(io.BytesIO(content), code)
    if notice is not None and on_result is not None:
        on_result(notice)
    return code


_FOREGROUND_INSPECT = "reviewed-workspace-inspection"
_FOREGROUND_EFFECT = "reviewed-workspace-effect"


class InspectionOutcome(Enum):
    VERIFIED = "verified"
    REFUSED = "refused"
    UNCONFIRMED = "unconfirmed"


def _require_foreground():
    if current_thread() is not main_thread():
        fail("host-terminal-required")
    try:
        group = os.getpgrp()
        if not all(
            os.tcgetpgrp(stream.fileno()) == group
            for stream in (sys.stdin, sys.stdout, sys.stderr)
        ):
            fail("host-terminal-required")
        fd = os.open("/dev/tty", os.O_RDWR | os.O_CLOEXEC | os.O_NOCTTY)
        try:
            if os.tcgetpgrp(fd) == group:
                return
        finally:
            os.close(fd)
    except (OSError, ValueError):
        pass
    fail("host-terminal-required")


def _inspection_outcome(code, content):
    if type(code) is int and code in (0, 1, 130) and len(content) <= MAX_RESULT:
        # Exact closed acknowledgement; no display content or child output.
        completed = code == 0
        expected = json.dumps({"code": code, "inspected": completed}).encode("ascii")
        if content == expected:
            return (
                InspectionOutcome.VERIFIED if completed else InspectionOutcome.REFUSED
            )
    return InspectionOutcome.UNCONFIRMED


def handoff_reviewed_workspace_inspection(runtime, request):
    """Use the existing pinned foreground child, never a secret-input adapter."""
    try:
        _host_guard()
        _require_foreground()
    except OperationError:
        return InspectionOutcome.REFUSED
    code, content = _foreground_handoff(runtime, {_FOREGROUND_INSPECT: request})
    return _inspection_outcome(code, content)


def _effect_response(code, outcome):
    return json.dumps({"code": code, "outcome": outcome.value}).encode("ascii")


def handoff_reviewed_workspace_effect(
    runtime, request, *, original=None, studio_scope=None
):
    """Run only the checked workspace writer in the pinned controlling TTY."""
    try:
        _host_guard()
        _require_foreground()
    except OperationError:
        return InspectionOutcome.REFUSED
    effect = {"request": request, "original": original}
    if studio_scope is not None:
        if __package__:
            from .backups import _StudioWorkspaceScope
        else:
            from backups import _StudioWorkspaceScope
        if type(studio_scope) is not _StudioWorkspaceScope:
            return InspectionOutcome.REFUSED
        # Only the existing local request memfd receives these identifiers.
        # The receipt, its digest, and its native history stay with the owner.
        effect["workspace_history"] = [studio_scope.workspace, *studio_scope.stopped]
    code, content = _foreground_handoff(runtime, {_FOREGROUND_EFFECT: effect})
    if type(code) is int:
        if code == 0 and content == _effect_response(code, InspectionOutcome.VERIFIED):
            return InspectionOutcome.VERIFIED
        if code in (1, 130) and content == _effect_response(
            code, InspectionOutcome.REFUSED
        ):
            return InspectionOutcome.REFUSED
    return InspectionOutcome.UNCONFIRMED


class _WorkspaceInspection:
    """Local-only summary from the existing authenticated workspace inspector."""

    def __init__(self, request, directory):
        self.request = request
        self.directory = directory
        self.summary = None

    def stage(self, _stage):
        pass

    def _checked_summary(self, value):
        if __package__:
            from .tui_operation_io import metadata
        else:
            from tui_operation_io import metadata
        checked = metadata(value)
        if (
            self.summary is not None
            or checked.keys() - {"session_count", "opencode_version"}
            != {
                "format",
                "kind",
                "created_at",
                "architecture",
                "source_workspace_id",
                "project",
                "container_project",
                "distro",
                "standalone",
            }
            or checked.get("format") != "workspace"
            or checked.get("kind") not in {"full", "portable"}
            or checked.get("source_workspace_id") != self.request["workspace"]
            or checked.get("project") != self.request["project"]
            or checked.get("container_project") != self.directory
        ):
            fail("selection-changed")
        return checked

    def inspection(self, value):
        self.summary = self._checked_summary(value)


def _reviewed_workspace_inspection(runtime, request):
    if __package__:
        from .tui_operation_io import disable_core_dumps
    else:
        from tui_operation_io import disable_core_dumps
    _require_foreground()
    if (
        type(request) is not dict
        or request.get("action") != "workspace-inspect"
        or type(request.get("workspace")) is not str
        or re.fullmatch(r"[a-f0-9]{32}", request["workspace"]) is None
        or {"host", "include_opencode", "auth_export"} & request.keys()
        or request.get("identities") != []
        or request.get("recipients") != []
        or request.get("portable") is not False
        or any(
            request.get(field) is not None
            for field in ("destination", "origin", "store", "session")
        )
        or type(request.get("bindings")) is not dict
        or request["bindings"].get("backup_file") is None
    ):
        fail("invalid-request")
    _, registration = _selected_workspace(runtime, request["workspace"], request)
    if (
        archive_kind(request["backup"], expected=request["bindings"]["backup_file"])
        != "workspace"
    ):
        fail("unsupported-backup-file")
    disable_core_dumps()
    inspection = _WorkspaceInspection(request, runtime.container_project(registration))
    code = execute(runtime, request, interaction=inspection)
    if type(code) is not int or code != 0 or inspection.summary is None:
        fail("request-failed")
    _selected_workspace(runtime, request["workspace"], request)
    # No summary, path or prompt bytes go to the parent result channel.
    print(json.dumps(inspection.summary, ensure_ascii=True, indent=2), flush=True)
    return 0


class _WorkspaceEffect(_WorkspaceInspection):
    """Foreground-only effects and authenticated restore review, never UI IPC."""

    def __init__(self, runtime, request, registration, track):
        super().__init__(request, runtime.container_project(registration))
        self.runtime, self.track = runtime, track
        self.restored = False

    def dispatched(self):
        self.track["dispatched"] = True

    def review(self, value):
        _require_foreground()
        if (
            type(value) is not dict
            or value.get("destination") != self.request["destination"]
        ):
            fail("selection-changed")
        self.summary = self._checked_summary(
            {key: item for key, item in value.items() if key != "destination"}
        )
        _selected_workspace(self.runtime, self.request["workspace"], self.request)
        fd = os.open("/dev/tty", os.O_RDWR | os.O_CLOEXEC | os.O_NOCTTY)
        try:
            flags = termios.tcgetattr(fd)[3]
            if os.tcgetpgrp(fd) != os.getpgrp() or not (
                flags & termios.ICANON and flags & termios.ISIG
            ):
                fail("host-terminal-required")
            termios.tcflush(fd, termios.TCIFLUSH)
            # A controlling TTY is not a seekable buffered update stream.
            # Authenticated, bounded, escaped, and written only to this TTY.
            message = memoryview(
                (
                    json.dumps(value, ensure_ascii=True, indent=2)
                    + "\nType RESTORE and press Enter to approve this authenticated archive: "
                ).encode("ascii")
            )
            while message:
                written = os.write(fd, message)
                if written <= 0:
                    fail("host-terminal-required")
                message = message[written:]
            approved = os.read(fd, 16) in (b"RESTORE\n", b"RESTORE\r\n")
        finally:
            os.close(fd)
        if approved:
            _selected_workspace(self.runtime, self.request["workspace"], self.request)
        return approved

    def inspection(self, value):
        if (
            self.summary is None
            or self.restored
            or type(value) is not dict
            or value.keys()
            != {"format", "workspace_id", "destination", "kind", "status"}
            or value["format"] != "workspace"
            or value["destination"] != self.request["destination"]
            or value["kind"] != self.summary["kind"]
            or value["status"] != "stopped"
            or type(value["workspace_id"]) is not str
            or re.fullmatch(r"[a-f0-9]{32}", value["workspace_id"]) is None
            or value["workspace_id"] == self.request["workspace"]
        ):
            fail("restore-completion-unverified")
        self.restored = True


def _reviewed_workspace_effect(runtime, value, track):
    if __package__:
        from . import web_named_protocol
        from .backups import BackupError, _StudioWorkspaceScope
        from .tui_operation_io import disable_core_dumps
    else:
        import web_named_protocol
        from backups import BackupError, _StudioWorkspaceScope
        from tui_operation_io import disable_core_dumps
    _require_foreground()
    if type(value) is not dict or value.keys() - {"workspace_history"} != {
        "request",
        "original",
    }:
        fail("invalid-request")
    request, original = value["request"], value["original"]
    if (
        type(request) is not dict
        or request.get("action") not in {"workspace-backup", "workspace-restore"}
        or type(request.get("workspace")) is not str
        or re.fullmatch(r"[a-f0-9]{32}", request["workspace"]) is None
        or type(request.get("project")) is not str
        or {"host", "include_opencode", "auth_export"} & request.keys()
        or request.get("identities") != []
        or request.get("recipients") != []
        or any(
            request.get(field) is not None for field in ("origin", "store", "session")
        )
        or type(request.get("bindings")) is not dict
    ):
        fail("invalid-request")
    restore = request["action"] == "workspace-restore"
    if restore:
        if (
            original is not None
            or request.get("portable") is not False
            or type(request.get("destination")) is not str
            or request["bindings"].get("backup_file") is None
        ):
            fail("invalid-request")
        project, target = Path(request["project"]), real_path(request["destination"])
        if target.is_relative_to(project) or project.is_relative_to(target):
            fail("protected-destination-path")
        if (
            archive_kind(request["backup"], expected=request["bindings"]["backup_file"])
            != "workspace"
        ):
            fail("unsupported-backup-file")
    elif (
        request.get("destination") is not None
        or type(request.get("portable")) is not bool
        or type(original) is not list
        or len(original) != 2
        or not web_named_protocol._match(web_named_protocol._HEX64, original[0])
        or not web_named_protocol._match(web_named_protocol._STARTED, original[1])
    ):
        fail("invalid-request")
    scoped = {}
    if "workspace_history" in value:
        source = value["workspace_history"]
        if type(source) is not list or len(source) != 3:
            fail("invalid-request")
        try:
            scope = _StudioWorkspaceScope(*source)
        except BackupError:
            fail("invalid-request")
        if scope.workspace != request["workspace"] or (
            not restore and scope.stopped != tuple(original)
        ):
            fail("selection-changed")
        scoped["studio_scope"] = scope
    _, registration = _selected_workspace(runtime, request["workspace"], request)
    disable_core_dumps()
    interaction = _WorkspaceEffect(runtime, request, registration, track)
    code = execute(
        runtime,
        request,
        interaction=interaction,
        reviewed_stopped=tuple(original) if not restore else None,
        reviewed_restore=restore,
        **scoped,
    )
    if (
        type(code) is not int
        or code != 0
        or not track["dispatched"]
        or (restore and not interaction.restored)
    ):
        fail("request-failed")
    _selected_workspace(runtime, request["workspace"], request)
    return 0


def _session_summary(value):
    source = value.get("source", {})
    summary = {
        "format": "session",
        **{
            key: value[key]
            for key in ("session_count", "message_count", "interrupted_assistant_count")
            if key in value
        },
        **{
            "source_" + key: source[key] for key in ("origin", "store") if key in source
        },
    }
    if "id" in source:
        summary["source_session"] = source["id"]
    if isinstance(value.get("destination"), dict):
        summary["destination"] = value["destination"]["directory"]
    if "created_ids" in value:
        summary["planned_ids"] = value["created_ids"]
    return summary


def execute(
    runtime,
    request,
    *,
    progress=None,
    interaction=None,
    reviewed_stopped=None,
    reviewed_restore=False,
    studio_scope=None,
):
    def report(**fields):
        if progress is not None:
            progress(**fields)

    if not isinstance(request, dict) or request.get("version") != 1:
        fail("invalid-request")
    action = request.get("action")
    if action == "backup-delete":
        # Older dashboard reviews must not reach pathname mutation either.
        report(operation=operation_tag(action))
        fail("backup-delete-disabled")
    if action not in ACTIONS | {"workspace-purge"}:
        fail("invalid-request")
    if request.get("state_root") != str(runtime.state_root().resolve()):
        fail("state-root-changed")
    report(operation=operation_tag(action))
    if interaction is not None:
        if action not in ACTIONS:
            fail("unsupported-action")
        interaction.stage("validating")
    if action == "workspace-purge":
        if __package__:
            from . import tui_storage
        else:
            import tui_storage
        plan = tui_storage.prepare_workspace_purge(runtime, request.get("workspace"))
        expected = {
            "version": 1,
            "action": "workspace-purge",
            "workspace": plan.workspace_id,
            "state_root": str(plan.state_root),
            "record_fingerprint": plan.record_fingerprint,
            "record_identity": list(plan.record_identity),
            "registry_identity": [list(value) for value in plan.registry_identity],
            "project_condition": plan.project_condition,
        }
        if request != expected:
            tui_storage.cancel_workspace_purge(plan)
            fail("selection-changed")
        argv = tui_storage.confirm_workspace_purge(runtime, plan, plan.phrase)
        report(dispatched=True)
        code = runtime.main(list(argv))
        if code == 0:
            report(completed=True)
        return code
    controller = OperationController(runtime)
    plan = controller.prepare(
        action,
        workspace=request.get("workspace"),
        backup=request.get("backup"),
        destination=request.get("destination"),
        portable=request.get("portable", False),
        recipients=request.get("recipients", ()),
        identities=request.get("identities", ()),
        origin=request.get("origin"),
        store=request.get("store"),
        session=request.get("session"),
        host=request.get("host", False),
        include_opencode=request.get("include_opencode", False),
        auth_export=request.get("auth_export"),
    )
    if plan.request != request:
        fail("selection-changed")
    archive = request["backup"]
    if action.startswith("workspace-"):
        cli_options = {}
        if reviewed_stopped is not None:
            cli_options["reviewed_stopped"] = reviewed_stopped
        if reviewed_restore:
            cli_options["reviewed_restore"] = True
        if studio_scope is not None:
            cli_options["studio_scope"] = studio_scope
        if interaction is not None:
            cli_options["reviewed_paths"] = {
                name: request["bindings"][name]
                for name in ("backup_parent", "backup_file", "destination_parent")
                if name in request["bindings"]
            }
        if action == "workspace-backup":
            argv = ["backup"]
            if request["workspace"] is not None:
                argv.extend(["--workspace", request["workspace"]])
                cli_options["reviewed_workspace"] = _workspace_revalidator(
                    runtime, request
                )
            argv.extend(["--output", archive])
            if request["portable"]:
                argv.append("--portable")
            if request.get("host"):
                argv.append("--host")
            if "auth_export" in request:
                argv.extend(["--opencode-auth-export", request["auth_export"]])
                cli_options["reviewed_auth_export"] = request["bindings"]["auth_export"]
            for recipient in request["recipients"]:
                argv.extend(["--recipient", recipient])
        elif action == "workspace-restore":
            argv = ["restore", archive]
            if request["destination"] is not None:
                argv.extend(["--project", request["destination"]])
            if request.get("host"):
                argv.append("--host")
            if request.get("include_opencode"):
                argv.append("--include-opencode")
        else:
            argv = ["backup-info", archive]
        if action != "workspace-backup":
            for identity in request["identities"]:
                argv.extend(["--identity", identity])
        if interaction is None:
            report(dispatched=action != "workspace-inspect")
        if interaction is None and not cli_options:
            code = runtime.main(argv)
        else:
            if __package__:
                from . import backups
            else:
                import backups
            code = backups.cli(runtime, argv, interaction=interaction, **cli_options)
        if code == 0:
            report(completed=True)
        return code
    if __package__:
        from . import session_backups
        from .tui_sessions import SessionCatalog
    else:
        import session_backups
        from tui_sessions import SessionCatalog
    if action == "session-inspect":
        metadata = session_backups.inspect(
            archive,
            identities=request["identities"],
            reviewed_parent=request["bindings"]["backup_parent"],
            reviewed_file=request["bindings"]["backup_file"],
        )
        if interaction is None:
            print(json.dumps(metadata, indent=2, ensure_ascii=True))
        else:
            interaction.inspection(_session_summary(metadata))
        report(completed=True)
        return 0
    backend = _OperationBackend(runtime, request=request)
    connection = backend.session_connection(
        request["workspace"] if request["origin"] == "workspace" else None
    )
    try:
        if (connection.origin, connection.store) != (
            request["origin"],
            request["store"],
        ):
            fail("source-changed")
        associations = (
            backend.associations(connection.store)
            if connection.origin == "host"
            else []
        )
        catalog = SessionCatalog(
            connection.request,
            connection.origin,
            connection.store,
            ownership=connection.ownership,
            managed_ids=[item["archive"]["id"] for item in associations],
        )
        sessions = catalog.list()
        if action == "session-backup":
            selected = next(
                (item for item in sessions if item["id"] == request["session"]["id"]),
                None,
            )
            if selected != request["session"]:
                fail("session-changed")
            report(dispatched=True)
            if interaction is not None:
                interaction.stage("encrypting")
            session_backups.backup(
                catalog, selected["id"], archive, recipients=request["recipients"]
            )
        else:
            restore_plan = session_backups.prepare_restore(
                catalog,
                archive,
                request["destination"],
                identities=request["identities"],
                reviewed_parent=request["bindings"]["backup_parent"],
                reviewed_file=request["bindings"]["backup_file"],
            )
            try:
                if interaction is None:
                    print(json.dumps(restore_plan.review, indent=2, ensure_ascii=True))
                    approved = (
                        input(
                            "Review the decrypted session metadata above. Type RESTORE to import fresh IDs: "
                        )
                        == "RESTORE"
                    )
                else:
                    approved = interaction.review(_session_summary(restore_plan.review))
                if not approved:
                    if interaction is None:
                        print(
                            "Session restore cancelled; no session imports were submitted."
                        )
                    report(cancelled=True)
                    return 1
                report(dispatched=True)
                if interaction is not None:
                    interaction.stage("verifying")
                restored = session_backups.restore(catalog, restore_plan)
                if interaction is not None:
                    interaction.recovery(
                        created_ids=restored["created_ids"],
                        attempted_ids=restored["created_ids"],
                    )
            finally:
                restore_plan.close()
        print(
            "Encrypted session history operation completed; no existing session IDs were overwritten."
        )
        report(completed=True)
        return 0
    except session_backups.SessionBackupError as error:
        # Native imports can commit before verification/transport fails. Show
        # only engine-generated recovery IDs, never native errors or history.
        import re

        recovery = {}
        for field in ("created_ids", "attempted_ids"):
            values = getattr(error, field, ())
            if (
                isinstance(values, (tuple, list))
                and len(values) <= 50
                and all(
                    isinstance(value, str) and re.fullmatch(r"ses_[0-9a-f]{32}", value)
                    for value in values
                )
            ):
                recovery[field] = list(values)
        if any(recovery.values()):
            report(uncertain=True)
            if interaction is not None:
                interaction.recovery(
                    created_ids=recovery.get("created_ids", []),
                    attempted_ids=recovery.get("attempted_ids", []),
                )
            else:
                print(
                    json.dumps(
                        {
                            "outcome": "session-import-unverified",
                            "automatic_rollback": False,
                            **recovery,
                        },
                        indent=2,
                    )
                )
        raise
    finally:
        connection.close()


def _checked_memory_fd(descriptor, name):
    info = os.fstat(descriptor)
    if (
        descriptor < 3
        or not stat.S_ISREG(info.st_mode)
        or info.st_nlink != 0
        or info.st_uid != os.getuid()
        or not os.readlink(f"/proc/self/fd/{descriptor}").startswith(
            "/memfd:" + name + " "
        )
    ):
        fail("invalid-request-descriptor")


def _publish_result(descriptor, code, notice):
    _checked_memory_fd(descriptor, "oc-box-dashboard-result")
    content = json.dumps(
        {"code": code, "notice": asdict(notice) if notice else None}, ensure_ascii=True
    ).encode("ascii")
    if len(content) > MAX_RESULT:
        fail("result-too-large")
    with os.fdopen(os.dup(descriptor), "wb") as stream:
        stream.write(content)


def _publish_inspection_result(descriptor, code):
    _checked_memory_fd(descriptor, "oc-box-dashboard-result")
    content = json.dumps({"code": code, "inspected": code == 0}).encode("ascii")
    with os.fdopen(os.dup(descriptor), "wb") as stream:
        stream.write(content)


def _publish_effect_result(descriptor, code, *, dispatched):
    _checked_memory_fd(descriptor, "oc-box-dashboard-result")
    outcome = (
        InspectionOutcome.VERIFIED
        if code == 0
        else InspectionOutcome.UNCONFIRMED
        if dispatched
        else InspectionOutcome.REFUSED
    )
    with os.fdopen(os.dup(descriptor), "wb") as stream:
        stream.write(_effect_response(code, outcome))


def _show_refusal(error):
    """Repeat the CLI's refusal on the user's terminal; True if it is there.

    The notice, the result channel and the logs never carry this text.
    """
    if getattr(error, "history_outcome_reported", False):
        return True
    if not isinstance(error, box.BoxError):
        return False
    text = "".join(
        char
        for char in _ESCAPE_SEQUENCE.sub("", str(error))
        if char == "\n" or char.isprintable()
    )[:MAX_REFUSAL]
    if not text.strip():
        return False
    try:
        box.startup_output.line(f"oc-box: {text}", file=sys.stderr, flush=True)
    except (OSError, ValueError):
        return False
    return True


def _host_guard():
    if (
        os.geteuid() == 0
        or os.environ.get("OC_BOX_CONTAINER") == "1"
        or Path("/.dockerenv").exists()
        or Path("/run/.containerenv").exists()
    ):
        fail("host-only")


def main(argv=None):
    if __package__:
        from .tui_notifications import failure_notice
    else:
        from tui_notifications import failure_notice
    argv = sys.argv[1:] if argv is None else argv
    state = {
        "operation": "mutation",
        "dispatched": False,
        "completed": False,
        "uncertain": False,
        "cancelled": False,
    }
    result_fd, notice, error, code = None, None, None, 1
    foreground_inspection = foreground_effect = False
    try:
        if len(argv) == 8 and argv[::2] == [
            "--request-fd",
            "--event-fd",
            "--control-fd",
            "--tty-fd",
        ]:
            _host_guard()
            if not all(value.isdigit() for value in argv[1::2]):
                fail("invalid-options")
            if __package__:
                from . import tui_operation_io
            else:
                import tui_operation_io
            return tui_operation_io.child(
                box,
                tuple(map(int, argv[1::2])),
                execute=execute,
                check_request=_checked_memory_fd,
            )
        if (
            len(argv) not in (2, 4)
            or argv[0] != "--request-fd"
            or not argv[1].isdigit()
        ):
            fail("invalid-options")
        _host_guard()
        request_fd = int(argv[1])
        os.set_inheritable(request_fd, False)
        if len(argv) == 4:
            if (
                argv[2] != "--result-fd"
                or not argv[3].isdigit()
                or int(argv[3]) == request_fd
            ):
                fail("invalid-options")
            result_fd = int(argv[3])
            os.set_inheritable(result_fd, False)
            _checked_memory_fd(result_fd, "oc-box-dashboard-result")
        _checked_memory_fd(request_fd, "oc-box-dashboard-operation")
        with os.fdopen(os.dup(request_fd), "rb") as stream:
            content = stream.read(MAX_REQUEST + 1)
        if len(content) > MAX_REQUEST:
            fail("request-too-large")
        request = json.loads(content)
        if type(request) is dict and request.keys() == {_FOREGROUND_INSPECT}:
            if result_fd is None:
                fail("invalid-options")
            foreground_inspection = True
            state["operation"] = "inspection"
            code = _reviewed_workspace_inspection(box, request[_FOREGROUND_INSPECT])
        elif type(request) is dict and request.keys() == {_FOREGROUND_EFFECT}:
            if result_fd is None:
                fail("invalid-options")
            foreground_effect = True
            effect = request[_FOREGROUND_EFFECT]
            if type(effect) is dict and type(effect.get("request")) is dict:
                action = effect["request"].get("action")
                if action in ("workspace-backup", "workspace-restore"):
                    state["operation"] = operation_tag(action)
            code = _reviewed_workspace_effect(box, effect, state)
        else:
            code = execute(box, request, progress=state.update)
        if type(code) is not int:
            code = 0 if code is None else 1
    except KeyboardInterrupt:
        code = 130
        state["uncertain"] = state["uncertain"] or state["dispatched"]
        state["cancelled"] = True
    except Exception as caught:
        error = caught
        code = 1
        if (
            isinstance(caught, box.BoxError)
            and str(caught)
            == "This workspace already has an active oc-box process. Exit it before changing its environment."
        ):
            notice = failure_notice(state["operation"], reason="owner-active")
        elif getattr(caught, "nothing_removed", False) is True:
            notice = failure_notice(
                state["operation"],
                reason="purge-refused-shown"
                if _show_refusal(caught)
                else "purge-refused",
            )
    if code != 0 and notice is None:
        notice = failure_notice(
            state["operation"],
            error,
            reason="cancelled" if state["cancelled"] else None,
            dispatched=state["dispatched"],
            completed=state["completed"],
            uncertain=state["uncertain"],
        )
    if notice is not None:
        print(f"{notice.title}: {notice.message}")
    if result_fd is not None:
        try:
            if foreground_inspection:
                _publish_inspection_result(result_fd, code)
            elif foreground_effect:
                _publish_effect_result(result_fd, code, dispatched=state["dispatched"])
            else:
                _publish_result(result_fd, code, notice)
        except Exception:
            print(
                "Dashboard result notification unavailable; inspect the explicit target before any retry."
            )
    return code


if __name__ == "__main__":
    if __package__ or box.PACKAGE.parent.name != "releases":
        raise SystemExit(main())
    from install_ownership import installed_runtime_use, OwnershipError

    try:
        # A parent dashboard can die while its private child is still using
        # the release to finish a reviewed operation and cleanup.
        with installed_runtime_use(box.PACKAGE):
            raise SystemExit(main())
    except OwnershipError as exc:
        raise SystemExit(f"oc-box: {exc}") from None

"""Direct live Studio attachment and owning session launcher for `oc-box web`.

Binds Studio's dual-origin manager + native browser transport directly onto a
live V2 workspace reached either via `workspace_service._attach_control`
(`owning=False`, holding a counted client lease like `oc-box tui`) or via an
active `workspace_service.Owner` (`owning=True`, started by `oc-box web` for a
stopped or new workspace).

Preserves Studio's dual-origin loopback isolation, one-use fragment invite,
non-extractable HMAC-SHA256 subkeys, commit-and-reveal iframe pairing, and
host-side authority for destructive/secret operations, while keeping
stopped-only mutations (`WORKSPACE_BACKUP` while attached, `WORKSPACE_PURGE`)
honestly refused.
"""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import hmac
from importlib import import_module
import json
import math
import os
from pathlib import Path
import re
import secrets
import select
import signal
import subprocess
import sys
import termios
from threading import Event, Lock, current_thread, main_thread
from time import monotonic, sleep
from types import SimpleNamespace
from urllib.parse import quote, urlparse

if __package__:
    from . import (
        native_tabs,
        opencode_compat,
        session_terminal,
        studio_init_offer,
        tui_operations,
        tui_sessions,
        tui_storage,
        ui_state,
        web_guest_worker_drain as workers,
        web_manager_access as access,
        web_manager_archive_receiver as archive_receiver,
        web_manager_document_reads as document_reads,
        web_manager_foreground as foreground,
        web_manager_foreground_settings as settings_driver,
        web_manager_native_pair as pairing,
        web_manager_operations as operations,
        web_manager_owner as owners,
        web_manager_possession as possession,
        web_manager_reservations as ports,
        web_manager_resident_sessions as resident_sessions,
        web_manager_settings as manager_settings,
        web_manager_terminal as manager_terminal,
        web_manager_terminal_browser as terminal_wire,
        web_manager_terminal_frames as terminal_frames,
        web_manager_terminal_stream as terminal_stream,
        web_manager_workspace_actions as workspace_actions,
        web_manager_workspace_proposals as workspace_proposals,
        web_named_protocol,
        web_studio_commands,
        web_studio_file_preview,
        web_studio_compat as compat,
        web_studio_guest_owner as guest,
        workspace_control,
        workspace_preferences,
        workspace_service,
    )
    from .web_manager_access import Capability
    from .web_manager_operations import Operation, State, Status
    from .web_manager_stock_session import is_active_root, valid_session
else:
    import native_tabs
    import opencode_compat
    import session_terminal
    import studio_init_offer
    import tui_operations
    import tui_sessions
    import tui_storage
    import ui_state
    import web_guest_worker_drain as workers
    import web_manager_access as access
    import web_manager_archive_receiver as archive_receiver
    import web_manager_document_reads as document_reads
    import web_manager_foreground as foreground
    import web_manager_foreground_settings as settings_driver
    import web_manager_native_pair as pairing
    import web_manager_operations as operations
    import web_manager_owner as owners
    import web_manager_possession as possession
    import web_manager_reservations as ports
    import web_manager_resident_sessions as resident_sessions
    import web_manager_settings as manager_settings
    import web_manager_terminal as manager_terminal
    import web_manager_terminal_browser as terminal_wire
    import web_manager_terminal_frames as terminal_frames
    import web_manager_terminal_stream as terminal_stream
    import web_manager_workspace_actions as workspace_actions
    import web_manager_workspace_proposals as workspace_proposals
    import web_named_protocol
    import web_studio_commands
    import web_studio_file_preview
    import web_studio_compat as compat
    import web_studio_guest_owner as guest
    import workspace_control
    import workspace_preferences
    import workspace_service
    from web_manager_access import Capability
    from web_manager_operations import Operation, State, Status
    from web_manager_stock_session import is_active_root, valid_session


LIVE_GRANT_SECONDS = 12 * 3600
_CHALLENGE_SECONDS = 30
_SLICE = 0.05
_POLL_GONE = (
    select.POLLERR | select.POLLHUP | select.POLLNVAL | getattr(select, "POLLRDHUP", 0)
)
_TERMINAL_CHALLENGE_DOMAIN = b"oc-box/studio-manager/terminal-challenge/v1\0"
_TERMINAL_DOMAIN = b"oc-box/studio-manager/terminal-selection/v1\0"
_FACTORY_IMPLEMENTATION = "python-implementation"
_FACTORY_IMPLEMENTATION_REVIEWS = ("reviewer", "independent_reviewer")
_FACTORY_IMPLEMENTATION_MODELS = ("implementer", *_FACTORY_IMPLEMENTATION_REVIEWS)
_FACTORY_ARGUMENTS = {
    "start_review": ({"base", "head", "coder", "reviewer"}, set()),
    "start_workflow": (
        {"base", "head", "coder", "reviewer", "request_key", "workspace_id"},
        set(),
    ),
    "start_implementation": (
        {
            "workspace_id",
            "base",
            "path",
            "goal",
            "image",
            *_FACTORY_IMPLEMENTATION_MODELS,
        },
        set(),
    ),
    "configure_review": ({"coder", "reviewer"}, set()),
    "pause_queue": (set(), set()),
    "resume_queue": (set(), set()),
    "cancel_run": ({"run_id"}, set()),
    "reconcile_run": ({"run_id"}, set()),
}
_FACTORY_ACTIVE_RUNS = frozenset({"queued", "running"})
_FACTORY_GENERATION = re.compile(r"[0-9a-f]{32}")
_FACTORY_REQUEST_KEY = re.compile(r"[0-9a-f]{32}\.[0-9a-f]{32}")
_FACTORY_RUN_ID = re.compile(r"F-[0-9a-f]{16}")
_FACTORY_OBJECT_ID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
_FACTORY_FINDING_ROLES = ("coder", "reviewer")
_FACTORY_REVIEW_STAGES = {
    "pin-diff": (),
    "coder": ("pin-diff",),
    "reviewer": ("pin-diff",),
    "collect-findings": ("coder", "reviewer"),
}
_FACTORY_IMPLEMENTATION_STAGES = {
    "plan": (),
    "implement": ("plan",),
    "reviewer": ("implement",),
    "independent_reviewer": ("implement",),
    "test": ("implement",),
    "approve": (*_FACTORY_IMPLEMENTATION_REVIEWS, "test"),
}
_FACTORY_STAGE_GRAPHS = {
    "diff-review": _FACTORY_REVIEW_STAGES,
    _FACTORY_IMPLEMENTATION: _FACTORY_IMPLEMENTATION_STAGES,
}
_FACTORY_STAGE_STATES = frozenset(
    {
        "queued",
        "creating",
        "submitting",
        "running",
        "complete",
        "failed",
        "cancelled",
        "uncertain",
        "blocked",
        "awaiting_approval",
    }
)
_FACTORY_FINDING_MAX = 64 * 1024
_FACTORY_DIGEST = re.compile(r"[0-9a-f]{64}")
_FACTORY_TEST_IMAGE = re.compile(r"sha256:[0-9a-f]{64}")
_FACTORY_TEST_RESULTS = frozenset(
    {"queued", "running", "passed", "failed", "unverified", "cancelled"}
)
_FACTORY_UNSETTLED_STEPS = frozenset({"submitting", "running", "uncertain"})
_FACTORY_REASONS = frozenset(
    {
        "admission",
        "capture",
        "interrupted",
        "outcome",
        "deadline",
        "candidate",
        "artifact",
        "test",
    }
)
_DESKTOP_ENV_KEYS = (
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XAUTHORITY",
    "XDG_SESSION_TYPE",
    "XDG_CURRENT_DESKTOP",
    "DESKTOP_SESSION",
    "XDG_DATA_DIRS",
    "DBUS_SESSION_BUS_ADDRESS",
)
_LIVE_CAPABILITIES = frozenset(
    {
        Capability.STATUS,
        Capability.SESSIONS,
        Capability.LOGS,
        Capability.STORAGE,
        Capability.STORAGE_MEASURE,
    }
)


class AttachedStudioError(ValueError):
    """Fixed-category live Studio error without leaking credentials."""


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _AttachedReady:
    identity: guest.GuestOwnerIdentity
    password: str


class _AttachedOwnerHandle:
    """Thin handle matching the owner attributes expected by Studio modules."""

    def __init__(self, box, path, data, connection, guest_proof, *, owner=None):
        self.box = box
        self.path = path
        self.data = data
        self.connection = connection
        self._guest_proof = guest_proof
        self._live_owner = owner
        self._attached_studio = True


def _probe_live_info(box, data, connection):
    """Authenticate GET /api/info on the live workspace service."""
    info = workspace_service.api(box, data, connection, "GET", "/api/info")
    if not isinstance(info, dict):
        raise AttachedStudioError("Live OpenCode service returned invalid info.")
    pid = info.get("pid")
    version = info.get("version")
    if (
        type(pid) is not int
        or not 0 < pid <= 2**31 - 1
        or not isinstance(version, str)
        or version != connection.get("version")
    ):
        raise AttachedStudioError("Live OpenCode service identity did not match.")
    return pid, version


def _factory_client():
    module = f"{__package__}.factory_client" if __package__ else "factory_client"
    try:
        return import_module(module)
    except ImportError:
        return None


def _factory_orch():
    module = f"{__package__}.web_manager_orch" if __package__ else "web_manager_orch"
    return import_module(module)


def _factory_text(value, limit):
    if type(value) is str and len(value) <= limit and value.isprintable():
        try:
            if len(value.encode("utf-8")) <= limit:
                return value
        except UnicodeError:
            pass
    return ""


def _factory_rows(value, limit):
    if type(value) is list:
        return (row for row in value[:limit] if type(row) is dict)
    return ()


def _factory_fields(row, *fields):
    return {key: _factory_text(row.get(key), 256) for key in fields}


def _factory_stages(value, graph):
    if type(value) is not list or len(value) != len(graph):
        return []
    stages = []
    for (stage_id, dependencies), row in zip(graph.items(), value):
        dependencies = list(dependencies)
        if (
            type(row) is not dict
            or row.get("id") != stage_id
            or row.get("depends_on") != dependencies
        ):
            return []
        stage = _factory_fields(row, "id", "label", "state")
        if stage["state"] not in _FACTORY_STAGE_STATES or (
            stage["state"] == "awaiting_approval" and stage_id != "approve"
        ):
            return []
        stage["depends_on"] = dependencies
        if graph is _FACTORY_IMPLEMENTATION_STAGES:
            outcome = _factory_text(row.get("outcome"), 24)
            if (
                stage_id in _FACTORY_IMPLEMENTATION_REVIEWS
                and outcome in ("accepted", "changes_requested")
            ) or (stage_id == "test" and outcome in _FACTORY_TEST_RESULTS):
                stage["outcome"] = outcome
        stages.append(stage)
    return stages


def _factory_snapshot(client, workspace_id, state_root):
    try:
        value = client.snapshot(workspace_id, state_root=state_root)
    except client.FactoryError:
        return None
    if (
        type(value) is not dict
        or value.get("workspace_id") != workspace_id
        or value.get("ready") is not True
        or type(generation := value.get("generation")) is not str
        or _FACTORY_GENERATION.fullmatch(generation) is None
        or type(value.get("paused")) is not bool
        or type(capabilities := value.get("capabilities")) is not list
    ):
        return None
    workflows = []
    for row in _factory_rows(value.get("workflows"), 8):
        models = row.get("models")
        workflow = {
            **_factory_fields(row, "id", "label"),
            "models": _factory_fields(
                models if type(models) is dict else {}, "coder", "reviewer"
            ),
        }
        if type(row.get("version")) is int and row["version"] == 1:
            if workflow["id"] == "diff-review" or (
                workflow["id"] == _FACTORY_IMPLEMENTATION
                and row.get("model_roles") == list(_FACTORY_IMPLEMENTATION_MODELS)
            ):
                workflow["version"] = 1
        workflows.append(workflow)
    runs = []
    for row in _factory_rows(value.get("runs"), 24):
        reason = _factory_text(row.get("reason"), 32)
        run = {
            **_factory_fields(
                row, "id", "workflow", "label", "state", "source", "base", "head"
            ),
            "reason": reason if reason in _FACTORY_REASONS else "",
            "cancel_requested": row.get("cancel_requested") is True,
            "steps": [
                _factory_fields(
                    step, "id", "label", "model", "state", "activity", "session_id"
                )
                for step in _factory_rows(row.get("steps"), 4)
            ],
        }
        version = row.get("workflow_version")
        graph = _FACTORY_STAGE_GRAPHS.get(run["workflow"])
        if graph is not None and type(version) is int and 0 < version <= 2**31 - 1:
            run["workflow_version"] = version
            run["stages"] = (
                _factory_stages(row.get("stages"), graph) if version == 1 else []
            )
        if run["workflow"] in ("patch-proposal", _FACTORY_IMPLEMENTATION):
            digest = _factory_text(row.get("digest"), 64)
            image = _factory_text(row.get("test_image"), 71)
            result = _factory_text(row.get("test_result"), 10)
            run.update(
                path=_factory_text(row.get("path"), 256),
                digest=digest if _FACTORY_DIGEST.fullmatch(digest) else "",
                patch_available=row.get("patch_available") is True,
                test_image=image if _FACTORY_TEST_IMAGE.fullmatch(image) else "",
                test_result=result if result in _FACTORY_TEST_RESULTS else "",
            )
        runs.append(run)
    advertised = [
        name
        for name in (*_FACTORY_ARGUMENTS, "finding_target", "model_catalog")
        if name != "start_implementation" and name in capabilities
    ]
    if "start_workflow" in advertised and any(
        row["id"] == _FACTORY_IMPLEMENTATION and row.get("version") == 1
        for row in workflows
    ):
        advertised.append("start_implementation")
    return {
        "workspace_id": workspace_id,
        "generation": generation,
        "ready": True,
        "paused": value["paused"],
        "capabilities": advertised,
        "workflows": workflows,
        "runs": runs,
    }


class AttachedStudioOwner:
    """Host-held binding to a live V2 workspace owner or attached client lease.

    When ``owning=False``, this holds a counted client lease on an existing
    running owner's Unix socket (never acquiring ``workspace_lock``, never
    unlocking the vault, and never stopping the container). When ``owning=True``,
    it runs inside an active ``workspace_service.Owner`` launched by ``oc-box web``.
    """

    def __init__(
        self,
        box,
        path,
        data,
        connection,
        *,
        owning=False,
        engine_env=None,
        owner=None,
        control_socket=None,
    ):
        if type(owning) is not bool:
            raise AttachedStudioError("Invalid Studio ownership mode.")
        if not isinstance(path, Path) or not isinstance(data, dict):
            raise AttachedStudioError("Invalid workspace registration.")
        workspace_id = data.get("id")
        container = data.get("container")
        if (
            not web_named_protocol._match(web_named_protocol._HEX32, workspace_id)
            or not web_named_protocol._match(web_named_protocol._NAME, container)
            or data.get("version") != 2
        ):
            raise AttachedStudioError(
                "Studio requires a registered OpenCode 2.x workspace."
            )
        try:
            workspace_service.validate_endpoint(connection)
        except Exception as exc:
            raise AttachedStudioError(
                "Live workspace service endpoint is invalid."
            ) from exc
        version = connection.get("version")
        if (
            not isinstance(version, str)
            or opencode_compat.major(version) != 2
            or not compat.is_supported_studio_version(version)
        ):
            raise AttachedStudioError(
                "'oc-box web' requires a supported OpenCode 2.x workspace release."
            )
        if connection.get("workspace") != workspace_id:
            raise AttachedStudioError("Live service does not match this workspace.")
        env = (
            dict(engine_env)
            if engine_env is not None
            else dict(box.maintenance_host_env())
        )
        container_target = connection.get("_runtime_container") or container
        try:
            container_id, started_at = web_named_protocol._running_instance(
                box, data, container_target, env=env
            )
        except Exception as exc:
            raise AttachedStudioError(
                "Workspace container is not running or failed validation."
            ) from exc
        native_pid, live_version = _probe_live_info(box, data, connection)
        generation = secrets.token_hex(16)
        identity = guest.GuestOwnerIdentity(
            workspace_id,
            generation,
            container_id,
            started_at,
            connection["url"],
            native_pid,
            live_version,
        )
        selected_path, fresh_data = box.find_workspace(None, workspace_id)
        if selected_path == path and isinstance(fresh_data, dict):
            data = fresh_data
        self.data = dict(data)
        self.owning = owning
        self.stop_token = workspace_control.observe(path)
        self._connection = dict(connection)
        self._engine_env = env
        self._foreground = current_thread()
        self._identity = identity
        self._ready = _AttachedReady(identity, connection["password"])
        self._control_socket = control_socket
        self._live_owner = owner
        self._retired = False
        self._gateway_claimed = False
        self._reviewed_gateway = None
        self._factory_local = False
        self._lock = Lock()
        self._status_lock = Lock()
        self._host_sampler = None
        if __package__:
            from . import status_report as _status_report
        else:
            import status_report as _status_report
        self._cpu_sampler = _status_report.ContainerCpuSampler(max_entries=4)
        self.owner = _AttachedOwnerHandle(
            box, path, self.data, self._connection, self, owner=owner
        )

    @property
    def identity(self):
        return self._identity

    @property
    def ready(self):
        return self._ready

    @property
    def workdir(self):
        return self.owner.box.container_project(self.data)

    def pinned_data(self):
        return {**self.data, "container": self._identity.container_id}

    def close(self):
        self._retired = True

    def _socket_alive(self):
        stream = self._control_socket
        if stream is None:
            return True
        try:
            fd = stream.fileno()
            if fd < 0:
                return False
            poller = select.poll()
            poller.register(fd, _POLL_GONE)
            return not poller.poll(0)
        except (OSError, ValueError):
            return False

    def _owner_alive(self):
        live = self._live_owner
        if live is None:
            return True
        child = getattr(live, "child", None)
        if child is not None and child.poll() is not None:
            return False
        if getattr(live, "closing", False):
            return False
        return True

    def _in_original_scope(self):
        if self._retired:
            return False
        if not self._socket_alive() or not self._owner_alive():
            self._retired = True
            return False
        return True

    def current(self, *, deadline=None):
        if deadline is not None and monotonic() >= deadline:
            return None
        if not self._in_original_scope():
            return None
        return self._identity

    def claim_gateway(self, identity):
        with self._lock:
            if (
                self._gateway_claimed
                or identity is not self._identity
                or not self._in_original_scope()
            ):
                return False
            self._gateway_claimed = True
            return True

    def api_request(self, method, target, value=None, *, timeout=None):
        if not self._in_original_scope():
            raise AttachedStudioError("Live workspace service is no longer available.")
        timeout_option = {"timeout": timeout} if timeout is not None else {}
        return workspace_service.api(
            self.owner.box,
            self.pinned_data(),
            self._connection,
            method,
            target,
            value,
            **timeout_option,
        )

    @staticmethod
    def _read_timeout(deadline, maximum):
        if deadline is None:
            return maximum
        remaining = min(maximum, deadline - monotonic())
        if remaining <= 0:
            raise AttachedStudioError("Live workspace read expired.")
        return remaining

    def _live_read_api(self, deadline, check):
        if deadline is None:
            return self.api_request

        def request(method, target, value=None):
            if check is not None:
                check()
            return self.api_request(
                method, target, value, timeout=self._read_timeout(deadline, 60)
            )

        return request

    def session_catalog(self):
        return tui_sessions.SessionCatalog(
            self.api_request,
            "workspace",
            self.data["id"],
            ownership=self._in_original_scope,
        )

    @staticmethod
    def _unwrap_session(detail):
        if isinstance(detail, dict) and isinstance(detail.get("data"), dict):
            return detail["data"]
        return detail

    def _reported_tui_tabs(self, *, deadline=None, check=None):
        """Return a verified live report, including an authoritative empty list."""
        try:
            metadata = ui_state._metadata(self._connection)
            if metadata is not None:
                snap = ui_state.verified_snapshot(
                    {"metadata": metadata, "directory": self.workdir},
                    self._live_read_api(deadline, check),
                )
                if snap.status == "valid":
                    return snap
        except Exception:
            pass
        return None

    def _saved_tui_tabs(self, *, deadline=None, check=None):
        try:
            if check is not None:
                check()
            snap = native_tabs.inspect(
                self.owner.box,
                self.pinned_data(),
                connection=self._connection,
                timeout=self._read_timeout(deadline, 2),
            )
            if snap.status == "valid":
                return list(snap.tabs), "saved", None
            if snap.status == "missing":
                return [], "missing", None
        except Exception:
            pass
        return [], "unavailable", None

    def _open_tui_tabs(self, *, deadline=None, check=None):
        """Read live membership when available, otherwise saved terminal tabs."""
        live = self._reported_tui_tabs(deadline=deadline, check=check)
        if live is not None:
            return list(live.tabs), "valid", live.activeRoot
        return self._saved_tui_tabs(deadline=deadline, check=check)

    @staticmethod
    def _rail_item(row, tab_set, *, running_ids=(), assistant_map=None):
        ident = row.get("id")
        if not isinstance(ident, str) or not valid_session(ident):
            return None
        raw_title = row.get("title")
        if isinstance(raw_title, str) and raw_title.strip():
            clean = "".join(
                ch if ch >= " " and ch != "\x7f" else " " for ch in raw_title.strip()
            )[:256]
        else:
            clean = ident
        times = row.get("time") if isinstance(row.get("time"), dict) else {}
        archived = bool(times.get("archived"))
        raw_updated = times.get("updated")
        updated = (
            raw_updated
            if type(raw_updated) is int and 0 <= raw_updated <= 2**53 - 1
            else 0
        )
        last_assistant = (
            assistant_map.get(ident, "") if isinstance(assistant_map, dict) else ""
        )
        return {
            "id": ident,
            "title": clean or ident,
            "archived": archived,
            "inTabs": ident in tab_set,
            "updated": updated,
            "running": ident in running_ids,
            "lastAssistant": last_assistant,
        }

    def live_session_rail(self, active_session=None, *, deadline=None, check=None):
        """Bounded live Studio session rail catalog (TUI tabs + history + archived)."""
        api_request = self._live_read_api(deadline, check)
        tab_ids, tui_status, _ = self._open_tui_tabs(deadline=deadline, check=check)
        tab_ids = [
            sid for sid in tab_ids if isinstance(sid, str) and valid_session(sid)
        ][:64]
        tab_set = set(tab_ids)
        rows = []
        try:
            query = "/api/session?parentID=null&limit=100&directory=" + quote(
                self.workdir, safe=""
            )
            payload = api_request("GET", query)
            raw_rows = (
                payload.get("data", [])
                if isinstance(payload, dict)
                else payload
                if isinstance(payload, list)
                else []
            )
            rows = [
                row
                for row in raw_rows
                if isinstance(row, dict)
                and isinstance(row.get("id"), str)
                and valid_session(row["id"])
                and not row.get("parentID")
            ]
        except Exception:
            rows = []

        running_ids = set()
        try:
            active_payload = api_request("GET", "/api/session/active")
            active_map = (
                active_payload.get("data")
                if isinstance(active_payload, dict)
                and isinstance(active_payload.get("data"), dict)
                else active_payload
                if isinstance(active_payload, dict)
                else {}
            )
            for sid in active_map:
                if isinstance(sid, str) and valid_session(sid):
                    running_ids.add(sid)
        except Exception:
            pass

        by_id = {row["id"]: row for row in rows}
        for sid in tab_ids:
            if sid not in by_id:
                try:
                    detail = self._unwrap_session(
                        api_request("GET", "/api/session/" + sid)
                    )
                    if isinstance(detail, dict) and detail.get("id") == sid:
                        by_id[sid] = detail
                except Exception:
                    pass

        # Track per-session updated timestamps across polls; for up to 4 open/active
        # non-running sessions whose updated timestamp just increased, check the newest
        # message role so assistant replies trigger a blink without false blinks on /rename.
        prev_updated = getattr(self, "_rail_updated_cache", None)
        assistant_cache = getattr(self, "_rail_assistant_cache", None)
        if not isinstance(assistant_cache, dict):
            assistant_cache = {}
        first_poll = not isinstance(prev_updated, dict)
        if first_poll:
            prev_updated = {}
        current_updated = {}
        for sid, row in by_id.items():
            times = row.get("time") if isinstance(row.get("time"), dict) else {}
            uval = times.get("updated")
            if type(uval) is int and 0 <= uval <= 2**53 - 1:
                current_updated[sid] = uval
        if not first_poll:
            candidates = []
            for sid in list(tab_ids) + (
                [active_session]
                if isinstance(active_session, str)
                and valid_session(active_session)
                and active_session not in tab_set
                else []
            ):
                cur_u = current_updated.get(sid, 0)
                old_u = prev_updated.get(sid, 0)
                if cur_u > old_u and sid not in running_ids and sid not in candidates:
                    candidates.append(sid)
            for sid in candidates[:4]:
                try:
                    mp = api_request(
                        "GET",
                        f"/api/session/{sid}/message?limit=1&order=desc&type=assistant",
                    )
                    mrows = (
                        mp.get("data")
                        if isinstance(mp, dict) and isinstance(mp.get("data"), list)
                        else mp
                        if isinstance(mp, list)
                        else []
                    )
                    if mrows and isinstance(mrows[0], dict):
                        top = mrows[0]
                        if (
                            top.get("type") == "assistant"
                            and isinstance(top.get("id"), str)
                            and re.fullmatch(r"msg[A-Za-z0-9_-]{1,125}", top["id"])
                            is not None
                        ):
                            old_u = prev_updated.get(sid, 0)
                            mtimes = (
                                top.get("time")
                                if isinstance(top.get("time"), dict)
                                else None
                            )
                            if mtimes is not None:
                                m_stamp = max(
                                    mtimes.get("completed")
                                    if type(mtimes.get("completed")) is int
                                    else 0,
                                    mtimes.get("created")
                                    if type(mtimes.get("created")) is int
                                    else 0,
                                )
                                if m_stamp > old_u:
                                    assistant_cache[sid] = top["id"]
                            else:
                                assistant_cache[sid] = top["id"]
                except Exception:
                    pass
        if len(assistant_cache) > 256:
            assistant_cache = {
                k: v for k, v in assistant_cache.items() if k in by_id or k in tab_set
            }
        self._rail_updated_cache = current_updated
        self._rail_assistant_cache = assistant_cache

        tui_tabs = []
        for sid in tab_ids:
            row = by_id.get(sid)
            item = (
                self._rail_item(
                    row,
                    tab_set,
                    running_ids=running_ids,
                    assistant_map=assistant_cache,
                )
                if row is not None
                else {
                    "id": sid,
                    "title": sid,
                    "archived": False,
                    "inTabs": True,
                    "updated": 0,
                    "running": sid in running_ids,
                    "lastAssistant": assistant_cache.get(sid, ""),
                }
            )
            if item is not None:
                tui_tabs.append(item)

        history = []
        archived = []
        for row in rows:
            item = self._rail_item(
                row,
                tab_set,
                running_ids=running_ids,
                assistant_map=assistant_cache,
            )
            if item is None:
                continue
            if item["archived"]:
                archived.append(item)
            else:
                history.append(item)

        leaf = self.workdir.rstrip("/").rsplit("/", 1)[-1]
        workspace = (
            "".join(ch for ch in leaf[:80] if ch.isprintable()).strip() or "Workspace"
        )
        return {
            "workspace": workspace,
            "active": active_session if isinstance(active_session, str) else "",
            "tuiStatus": tui_status,
            "tuiTabs": tui_tabs,
            "history": history[:100],
            "archived": archived[:100],
        }

    def live_session_sidebar(self, active_session=None, *, deadline=None, check=None):
        """Collect OpenCode right-sidebar context for the active Studio session."""
        api_request = self._live_read_api(deadline, check)
        sid = (
            active_session
            if isinstance(active_session, str) and valid_session(active_session)
            else None
        )
        q = "?location%5Bdirectory%5D=" + quote(self.workdir, safe="")
        detail = {}
        usage = {}
        active_map = {}
        diff_rows = []
        job_rows = []
        mcp_rows = []
        plugin_rows = []
        todos = []
        model_label = ""

        def extract_from_messages(msgs):
            nonlocal model_label
            for msg in msgs:
                if not isinstance(msg, dict):
                    continue
                if not model_label and msg.get("type") == "assistant":
                    mdl = msg.get("model")
                    if isinstance(mdl, dict):
                        pid = str(mdl.get("providerID") or "")
                        mid = str(mdl.get("modelID") or "")
                        if mid:
                            model_label = f"{pid}/{mid}" if pid else mid
                if not todos:
                    parts = (
                        msg.get("content")
                        if isinstance(msg.get("content"), list)
                        else []
                    )
                    for part in reversed(parts):
                        if not isinstance(part, dict):
                            continue
                        tool_name = str(part.get("name") or part.get("tool") or "")
                        if tool_name == "todowrite":
                            state = (
                                part.get("state")
                                if isinstance(part.get("state"), dict)
                                else {}
                            )
                            inp = (
                                state.get("input")
                                if isinstance(state.get("input"), dict)
                                else part.get("input")
                            )
                            if isinstance(inp, dict) and isinstance(
                                inp.get("todos"), list
                            ):
                                for t in inp["todos"][:30]:
                                    if isinstance(t, dict) and isinstance(
                                        t.get("content"), str
                                    ):
                                        todos.append(
                                            {
                                                "content": t["content"][:180],
                                                "status": str(
                                                    t.get("status") or "pending"
                                                )[:24],
                                            }
                                        )
                                break
                if model_label and todos:
                    break

        try:
            act = api_request("GET", "/api/session/active")
            if isinstance(act, dict) and isinstance(act.get("data"), dict):
                active_map = act["data"]
        except Exception:
            pass

        if sid is not None:
            try:
                raw_det = self._unwrap_session(
                    api_request("GET", "/api/session/" + sid)
                )
                if isinstance(raw_det, dict):
                    detail = raw_det
            except Exception:
                pass
            try:
                raw_usage = api_request(
                    "GET", f"/api/experimental/session/{sid}/context/usage"
                )
                if isinstance(raw_usage, dict) and isinstance(
                    raw_usage.get("data"), dict
                ):
                    usage = raw_usage["data"]
            except Exception:
                pass
            try:
                raw_diff = api_request("GET", f"/api/session/{sid}/diff")
                items = (
                    raw_diff.get("data", [])
                    if isinstance(raw_diff, dict)
                    else raw_diff
                    if isinstance(raw_diff, list)
                    else []
                )
                for entry in items[:40]:
                    if not isinstance(entry, dict):
                        continue
                    fname = entry.get("file") or entry.get("path") or ""
                    if isinstance(fname, str) and fname:
                        diff_rows.append(
                            {
                                "file": fname[:200],
                                "additions": int(entry.get("additions") or 0),
                                "deletions": int(entry.get("deletions") or 0),
                            }
                        )
            except Exception:
                pass
            try:
                if __package__:
                    from .web_studio_conversation import _job_is_live_running
                else:
                    from web_studio_conversation import _job_is_live_running
                raw_jobs = api_request("GET", f"/api/experimental/job?sessionID={sid}")
                items = (
                    raw_jobs.get("data", [])
                    if isinstance(raw_jobs, dict)
                    else raw_jobs
                    if isinstance(raw_jobs, list)
                    else []
                )
                scoped_items = [
                    j
                    for j in items
                    if isinstance(j, dict)
                    and (
                        not isinstance(j.get("sessionID"), str)
                        or not j["sessionID"]
                        or j["sessionID"] == sid
                    )
                ]
                running_j = [
                    j for j in scoped_items if _job_is_live_running(j, sid, active_map)
                ]
                running_ids = {id(j) for j in running_j}
                other_j = [
                    j for j in reversed(scoped_items) if id(j) not in running_ids
                ]
                for j in (running_j + other_j)[:12]:
                    jid = str(j.get("id") or "")
                    jkind = str(j.get("kind") or "job")
                    jtitle = str(
                        j.get("title") or j.get("description") or j.get("agent") or jid
                    )[:120]
                    is_live_run = id(j) in running_ids
                    raw_status = str(j.get("status") or "unknown")[:24]
                    jstatus = (
                        "running"
                        if is_live_run
                        else ("settled" if raw_status == "running" else raw_status)
                    )
                    job_rows.append(
                        {
                            "id": jid[:80],
                            "kind": jkind[:24],
                            "title": jtitle,
                            "status": jstatus,
                            "running": is_live_run,
                        }
                    )
            except Exception:
                pass
            try:
                raw_ctx = api_request("GET", f"/api/session/{sid}/context")
                ctx_msgs = (
                    raw_ctx.get("data", [])
                    if isinstance(raw_ctx, dict)
                    else raw_ctx
                    if isinstance(raw_ctx, list)
                    else []
                )
                extract_from_messages(reversed(ctx_msgs))
            except Exception:
                pass
            if not todos or not model_label:
                try:
                    raw_msgs = api_request(
                        "GET", f"/api/session/{sid}/message?limit=100&order=desc"
                    )
                    msgs = (
                        raw_msgs.get("data", [])
                        if isinstance(raw_msgs, dict)
                        else raw_msgs
                        if isinstance(raw_msgs, list)
                        else []
                    )
                    extract_from_messages(msgs)
                except Exception:
                    pass

        try:
            raw_mcp = api_request("GET", "/api/mcp" + q)
            data = raw_mcp.get("data") if isinstance(raw_mcp, dict) else raw_mcp
            if isinstance(data, dict):
                for name, info in list(data.items())[:25]:
                    st = info.get("status") if isinstance(info, dict) else info
                    if isinstance(st, dict):
                        st = st.get("status") or st.get("type")
                    mcp_rows.append(
                        {"name": str(name)[:80], "status": str(st or "unknown")[:32]}
                    )
            elif isinstance(data, list):
                for info in data[:25]:
                    if isinstance(info, dict):
                        name = str(info.get("name") or info.get("id") or "")
                        raw_st = info.get("status")
                        if isinstance(raw_st, dict):
                            st = raw_st.get("status") or raw_st.get("type") or "unknown"
                        elif isinstance(raw_st, str):
                            st = raw_st
                        else:
                            st = (
                                (info.get("state") or {}).get("status")
                                if isinstance(info.get("state"), dict)
                                else "unknown"
                            )
                        if name:
                            mcp_rows.append({"name": name[:80], "status": str(st)[:32]})
            mcp_rows.sort(
                key=lambda r: (0 if r["status"] == "connected" else 1, r["name"])
            )
        except Exception:
            pass

        try:
            raw_pl = api_request("GET", "/api/plugin" + q)
            items = (
                raw_pl.get("data", [])
                if isinstance(raw_pl, dict)
                else raw_pl
                if isinstance(raw_pl, list)
                else []
            )
            for pl in items[:30]:
                if isinstance(pl, dict) and pl.get("id"):
                    st = (
                        (pl.get("state") or {}).get("status")
                        if isinstance(pl.get("state"), dict)
                        else "active"
                    )
                    plugin_rows.append(
                        {"id": str(pl["id"])[:80], "status": str(st or "active")[:32]}
                    )
        except Exception:
            pass

        features = []
        try:
            prefs = workspace_preferences.read(self.owner.path, self.data["id"])
            addons = (
                prefs.get("addons") if isinstance(prefs.get("addons"), dict) else {}
            )
            for label, enabled in (
                ("Host drop", bool(prefs.get("host_drop", True))),
                ("Clipboard", bool(prefs.get("host_clipboard", False))),
                ("File open", bool(prefs.get("host_file_open", False))),
                ("Image preview", bool(prefs.get("image_preview", False))),
                ("Live sync", bool(prefs.get("live_history_sync", True))),
                ("Activity timeline", bool(addons.get("activity-timeline", False))),
                ("Inline timestamps", bool(addons.get("inline-timestamps", False))),
            ):
                features.append({"label": label, "enabled": enabled})
        except Exception:
            pass

        tok = detail.get("tokens") if isinstance(detail.get("tokens"), dict) else {}
        cache = tok.get("cache") if isinstance(tok.get("cache"), dict) else {}
        t_in = int(tok.get("input") or 0)
        t_out = int(tok.get("output") or 0)
        t_reas = int(tok.get("reasoning") or 0)
        t_cr = int(cache.get("read") or 0)
        t_cw = int(cache.get("write") or 0)
        win = usage.get("window") if isinstance(usage.get("window"), dict) else {}
        win_measured = int(win.get("measured") or usage.get("estimatedTotal") or 0)
        win_limit = int(win.get("limit") or 0)
        cost = detail.get("cost")
        return {
            "session_id": sid or "",
            "title": str(detail.get("title") or sid or "")[:160],
            "running": bool(sid and sid in active_map),
            "model": model_label[:120],
            "cost": float(cost)
            if isinstance(cost, (int, float)) and math.isfinite(cost)
            else 0.0,
            "context": {
                "used": win_measured,
                "limit": win_limit,
                "percent": round((win_measured / win_limit) * 100.0, 1)
                if win_limit > 0
                else None,
            },
            "tokens": {
                "input": t_in,
                "output": t_out,
                "reasoning": t_reas,
                "cache_read": t_cr,
                "cache_write": t_cw,
                "total": t_in + t_out + t_reas + t_cr + t_cw,
            },
            "todos": todos,
            "diff": diff_rows,
            "jobs": job_rows,
            "mcp": mcp_rows,
            "plugins": plugin_rows,
            "features": features,
        }

    def _collect_workspace_report(
        self, *, sample_metrics=True, deadline=None, check=None
    ):
        """Collect live Podman inspect + stats report for this pinned workspace."""
        if __package__:
            from . import status_report
        else:
            import status_report

        box = self.owner.box
        env = self._engine_env

        def podman(*args, timeout, **kwargs):
            if check is not None:
                check()
            return box.podman(
                *args,
                env=env,
                private=True,
                timeout=self._read_timeout(deadline, timeout),
                **kwargs,
            )

        return status_report.collect_reports(
            [(self.owner.path, self.pinned_data())],
            podman=podman,
            session_state=lambda _path: {},
            scan_storage=False,
            include_storage=False,
            include_filesystems=False,
            sample_metrics=sample_metrics,
            cpu_sampler=self._cpu_sampler if sample_metrics else None,
        )

    def live_status_snapshot(self, *, deadline=None, check=None):
        """Live whole-host + workspace status metrics for auto-updating Studio cards."""
        # A limits receipt must not wait behind a periodic snapshot (or vice
        # versa). Both paths share the host and workspace CPU delta histories.
        if not self._status_lock.acquire(blocking=False):
            return None
        try:
            return self._live_status_snapshot(deadline=deadline, check=check)
        finally:
            self._status_lock.release()

    def _live_status_snapshot(self, *, deadline, check):
        if __package__:
            from . import status_report, tui_backend
        else:
            import status_report
            import tui_backend

        if self._host_sampler is None:
            self._host_sampler = tui_backend.HostSampler()
        host_raw = self._host_sampler.sample() or {}
        home_fs = status_report.filesystem_usage(Path.home()) or {}
        host_mem = host_raw.get("memory_bytes")
        host_total = host_raw.get("memory_total_bytes")
        host_mem_pct = (
            round((host_mem / host_total) * 100.0, 2)
            if isinstance(host_mem, (int, float))
            and isinstance(host_total, (int, float))
            and host_total > 0
            else None
        )
        home_used = home_fs.get("used_bytes")
        home_total = home_fs.get("total_bytes")
        home_pct = (
            round((home_used / home_total) * 100.0, 2)
            if isinstance(home_used, (int, float))
            and isinstance(home_total, (int, float))
            and home_total > 0
            else None
        )
        host = {
            "cpu_percent": host_raw.get("cpu_percent"),
            "memory_bytes": host_mem,
            "memory_total_bytes": host_total,
            "memory_percent": host_mem_pct,
            "swap_bytes": host_raw.get("swap_bytes"),
            "swap_total_bytes": host_raw.get("swap_total_bytes"),
            "home_used_bytes": home_used,
            "home_total_bytes": home_total,
            "home_percent": home_pct,
        }

        wid = self.data["id"]
        sampled_at = None
        item = None
        try:
            report = self._collect_workspace_report(deadline=deadline, check=check)
            sampled_at = report.get("sampled_at")
            for row in report.get("workspaces", ()):
                if isinstance(row, dict) and row.get("workspace_id") == wid:
                    item = row
                    break
        except Exception:
            item = None

        configured = status_report.configured_limits(self.data)
        try:
            if __package__:
                from .version_info import get_version_info
            else:
                from version_info import get_version_info
            oc_box_ver = str(get_version_info(self.owner.box.APP).get("version") or "")
        except Exception:
            oc_box_ver = ""
        leaf = self.workdir.rstrip("/").rsplit("/", 1)[-1]
        ws_name = (
            "".join(ch for ch in leaf[:80] if ch.isprintable()).strip() or "Workspace"
        )
        os_image = str(self.data.get("image") or "")
        distro = str((item or {}).get("distro") or self.data.get("distro") or "")
        os_label = distro
        if os_image and ":" in os_image:
            tag = os_image.rsplit(":", 1)[-1]
            if tag and tag not in ("latest", distro):
                os_label = f"{distro} {tag}" if distro else tag
        if item is None:
            from datetime import datetime, timezone

            sampled_at = sampled_at or datetime.now(timezone.utc).isoformat()
            ws_payload = {
                "name": ws_name,
                "distro": distro,
                "os_label": os_label or "linux",
                "opencode_version": str(self.data.get("opencode_version") or ""),
                "oc_box_version": oc_box_ver,
                "state": "running",
                "project_status": "present",
                "health": None,
                "uptime_seconds": None,
                "restarts": 0,
                "oom_killed": False,
                "restore_incomplete": bool(self.data.get("restore_incomplete")),
                "metrics": {},
                "effective_limits": {},
                "configured_limits": configured,
                "pressure": None,
            }
        else:
            raw_pressure = item.get("pressure")
            pressure = None
            if isinstance(raw_pressure, dict):
                res_map = {}
                for rname in ("cpu", "memory", "swap", "tasks"):
                    entry = (raw_pressure.get("resources") or {}).get(rname)
                    if isinstance(entry, dict):
                        res_map[rname] = {
                            k: entry.get(k)
                            for k in (
                                "level",
                                "used",
                                "limit",
                                "headroom",
                                "denials",
                                "mode",
                                "ceiling",
                            )
                            if k in entry
                        }
                pressure = {
                    "status": raw_pressure.get("status"),
                    "resources": res_map,
                }
            ws_payload = {
                "name": ws_name,
                "distro": distro,
                "os_label": os_label or "linux",
                "opencode_version": str(
                    item.get("opencode_version")
                    or self.data.get("opencode_version")
                    or ""
                ),
                "oc_box_version": oc_box_ver,
                "state": item.get("state") or "unknown",
                "project_status": item.get("project_status") or "unknown",
                "health": item.get("health"),
                "uptime_seconds": item.get("uptime_seconds"),
                "restarts": item.get("restarts"),
                "oom_killed": bool(item.get("oom_killed")),
                "restore_incomplete": bool(item.get("restore_incomplete")),
                "metrics": item.get("metrics") or {},
                "effective_limits": item.get("effective_limits") or {},
                "configured_limits": item.get("configured_limits") or configured,
                "pressure": pressure,
            }
        return {"sampled_at": sampled_at, "host": host, "workspace": ws_payload}

    def apply_live_limits(self, payload, *, deadline=None, check=None):
        """Apply a reviewed in-place update to this exact workspace run."""
        if type(payload) is not dict or not payload.keys() <= {
            "cpu_cores",
            "memory_bytes",
            "pids",
        }:
            return {"ok": False, "message": "Invalid resource limit request."}
        if __package__:
            from . import tui_limit_apply, tui_limits
        else:
            import tui_limit_apply
            import tui_limits

        wid = self.data["id"]
        box = self.owner.box
        try:
            report = self._collect_workspace_report(
                sample_metrics=False, deadline=deadline, check=check
            )
            item = next(
                (
                    row
                    for row in report.get("workspaces", ())
                    if isinstance(row, dict) and row.get("workspace_id") == wid
                ),
                None,
            )
        except Exception:
            return {
                "ok": False,
                "message": "Could not inspect running workspace limits.",
            }

        target = tui_limits.LimitTarget.from_report(item, include_pids=True)
        if target is None:
            return {
                "ok": False,
                "message": "Workspace must be running with a verified project directory to change live limits.",
            }
        if (target.container, target.started_at) != (
            self.identity.container_id,
            self.identity.started_at,
        ):
            return {"ok": False, "message": tui_limits.LIMIT_MESSAGES["stale"]}

        req_cpu = payload.get("cpu_cores")
        req_mem = payload.get("memory_bytes")
        req_pids = payload.get("pids")
        staged_cpu = None
        staged_mem = None
        staged_pids = None
        if req_cpu is not None:
            units = tui_limits._cpu_units(req_cpu)
            if units is None:
                return {"ok": False, "message": "Invalid CPU quota."}
            if target.cpu is None:
                return {
                    "ok": False,
                    "message": "Live CPU limit is currently unlimited or unavailable.",
                }
            if units != target.cpu:
                if (units - target.cpu) % tui_limits.CPU_STEP != 0:
                    return {
                        "ok": False,
                        "message": "Live CPU changes must use 0.5-core steps.",
                    }
                staged_cpu = units
        if req_mem is not None:
            if type(req_mem) is not int:
                return {"ok": False, "message": "Invalid memory limit."}
            if target.memory is None:
                return {
                    "ok": False,
                    "message": "Live memory limit is currently unlimited or unavailable.",
                }
            if req_mem != target.memory:
                if (req_mem - target.memory) % tui_limits.GIB != 0:
                    return {
                        "ok": False,
                        "message": "Live memory changes must use 1 GiB steps.",
                    }
                staged_mem = req_mem

        if req_pids is not None:
            if (
                type(req_pids) is not int
                or not tui_limits.MIN_LIVE_PIDS <= req_pids <= tui_limits.MAX_LIVE_PIDS
            ):
                return {
                    "ok": False,
                    "message": "PIDs limit must be a whole number between 64 and 1,048,576.",
                }
            if target.pids is None:
                return {
                    "ok": False,
                    "message": "Live PIDs limit is currently unlimited or unavailable.",
                }
            if req_pids != target.pids:
                staged_pids = req_pids

        draft = tui_limits.LimitDraft(
            target, cpu=staged_cpu, memory=staged_mem, pids=staged_pids
        )
        if not draft.pending:
            # Inspect alone cannot establish kernel agreement or a clear journal.
            return {"ok": False, "message": "No limit changes requested."}
        if not draft.valid():
            return {"ok": False, "message": "Requested live limit is out of bounds."}
        try:
            tui_limit_apply.apply(
                box, draft, read_only=False, demo=False, deadline=deadline, check=check
            )
        except tui_limits.LimitError as exc:
            return {"ok": False, "message": str(exc)}
        limits = {"pids": draft.pids} if draft.pids is not None else {}
        if draft.cpu is not None:
            limits["cpu_cores"] = draft.cpu / tui_limits.CPU_UNIT
        if draft.memory is not None:
            limits["memory_bytes"] = draft.memory
        return {
            "ok": True,
            "message": tui_limits.LIMIT_MESSAGES["verified"],
            "limits": limits,
            "status": self.live_status_snapshot(deadline=deadline, check=check),
        }

    def live_settings_read(self):
        """Read all live-safe workspace preferences, host logging, and resource ceilings."""
        if __package__:
            from . import (
                host_file_open_policy,
                log_config,
                resource_monitor,
                status_report,
            )
        else:
            import host_file_open_policy
            import log_config
            import resource_monitor
            import status_report

        wid = self.data["id"]
        path = self.owner.path
        try:
            prefs = workspace_preferences.read(path, wid)
        except Exception:
            prefs = {"host_drop": True}
        addons = prefs.get("addons") if isinstance(prefs.get("addons"), dict) else {}
        try:
            default_file_open = bool(host_file_open_policy.enabled())
        except Exception:
            default_file_open = False
        file_open_val = prefs.get("host_file_open")
        preferences = {
            "host_drop": bool(prefs.get("host_drop", True)),
            "host_clipboard": bool(prefs.get("host_clipboard", False)),
            "host_clipboard_symlinks": bool(prefs.get("host_clipboard_symlinks", True)),
            "host_file_open": None if file_open_val is None else bool(file_open_val),
            "host_file_open_default": default_file_open,
            "image_preview": bool(prefs.get("image_preview", False)),
            "live_history_sync": bool(prefs.get("live_history_sync", True)),
            "live_history_sync_sidebar": bool(
                prefs.get("live_history_sync_sidebar", True)
            ),
            "features_sidebar": bool(prefs.get("features_sidebar", True)),
            "factory": bool(prefs.get("factory", True)),
            "startup_logo": str(prefs.get("startup_logo") or "graphics"),
            "activity_timeline": bool(addons.get("activity-timeline", False)),
            "inline_timestamps": bool(addons.get("inline-timestamps", False)),
        }

        try:
            log_snap = log_config.load_host_settings()
            logging_data = {
                "available": True,
                "directory": log_snap.directory,
                "effective_directory": (
                    str(log_snap.effective_directory)
                    if log_snap.effective_directory is not None
                    else ""
                ),
                "journald": bool(log_snap.journald),
            }
        except Exception:
            logging_data = {
                "available": False,
                "directory": None,
                "effective_directory": "",
                "journald": False,
            }

        try:
            policy = resource_monitor.read_policy(path)
            ceilings = {
                "available": True,
                "cpu": policy.get("cpu"),
                "memory": policy.get("memory"),
                "swap": policy.get("swap"),
                "tasks": policy.get("tasks"),
            }
        except Exception:
            ceilings = {
                "available": False,
                "cpu": None,
                "memory": None,
                "swap": None,
                "tasks": None,
            }

        web_prefs = prefs.get("web") if isinstance(prefs.get("web"), dict) else {}
        web_defaults = workspace_preferences.WEB_DEFAULTS
        raw_interval = web_prefs.get(
            "refresh_interval", web_defaults["refresh_interval"]
        )
        interval = (
            raw_interval
            if type(raw_interval) is int and 1 <= raw_interval <= 60
            else web_defaults["refresh_interval"]
        )
        raw_theme = web_prefs.get("theme", web_defaults["theme"])
        theme = (
            raw_theme
            if raw_theme in workspace_preferences.WEB_THEMES
            else web_defaults["theme"]
        )
        dashboard = {
            "auto_refresh": bool(
                web_prefs.get("auto_refresh", web_defaults["auto_refresh"])
            ),
            "refresh_interval": interval,
            "theme": theme,
            "inline_timestamps": bool(
                web_prefs.get("inline_timestamps", web_defaults["inline_timestamps"])
            ),
            "session_blink": bool(
                web_prefs.get("session_blink", web_defaults["session_blink"])
            ),
        }

        configured = status_report.configured_limits(self.data)
        return {
            "dashboard": dashboard,
            "preferences": preferences,
            "logging": logging_data,
            "ceilings": ceilings,
            "configured_limits": configured,
            "workspace": {
                "distro": str(self.data.get("distro") or ""),
                "opencode_version": str(self.data.get("opencode_version") or ""),
                "running": True,
            },
        }

    def live_settings_write(self, payload):
        """Save live-safe workspace preferences, host logging, or resource ceilings."""
        if not isinstance(payload, dict):
            return {"ok": False, "message": "Invalid settings request."}
        section = payload.get("section")
        wid = self.data["id"]
        path = self.owner.path

        if section == "dashboard":
            data = payload.get("values")
            if not isinstance(data, dict):
                return {"ok": False, "message": "Invalid dashboard preference values."}
            web_updates = {}
            if "auto_refresh" in data and data["auto_refresh"] is not None:
                if type(data["auto_refresh"]) is not bool:
                    return {"ok": False, "message": "Invalid value for auto_refresh."}
                web_updates["auto_refresh"] = data["auto_refresh"]
            if "refresh_interval" in data and data["refresh_interval"] is not None:
                val = data["refresh_interval"]
                if type(val) is not int or not 1 <= val <= 60:
                    return {
                        "ok": False,
                        "message": "Refresh interval must be an integer between 1 and 60.",
                    }
                web_updates["refresh_interval"] = val
            if "theme" in data and data["theme"] is not None:
                if data["theme"] not in workspace_preferences.WEB_THEMES:
                    return {"ok": False, "message": "Invalid Studio theme choice."}
                web_updates["theme"] = data["theme"]
            if "inline_timestamps" in data and data["inline_timestamps"] is not None:
                if type(data["inline_timestamps"]) is not bool:
                    return {
                        "ok": False,
                        "message": "Invalid value for inline_timestamps.",
                    }
                web_updates["inline_timestamps"] = data["inline_timestamps"]
            if "session_blink" in data and data["session_blink"] is not None:
                if type(data["session_blink"]) is not bool:
                    return {
                        "ok": False,
                        "message": "Invalid value for session_blink.",
                    }
                web_updates["session_blink"] = data["session_blink"]
            if not web_updates:
                return {"ok": False, "message": "No dashboard preferences provided."}
            try:
                workspace_preferences.set_preferences(path, wid, web=web_updates)
            except workspace_preferences.PreferenceError as exc:
                return {"ok": False, "message": str(exc)}
            except Exception:
                return {
                    "ok": False,
                    "message": "Dashboard preferences could not be saved.",
                }
            return {
                "ok": True,
                "message": "Saved dashboard preferences.",
                "settings": self.live_settings_read(),
            }

        if section == "preferences":
            data = payload.get("values")
            if not isinstance(data, dict):
                return {"ok": False, "message": "Invalid preference values."}
            try:
                kwargs = {}
                for key in (
                    "host_drop",
                    "host_clipboard",
                    "host_clipboard_symlinks",
                    "host_file_open",
                    "image_preview",
                    "live_history_sync",
                    "live_history_sync_sidebar",
                    "features_sidebar",
                    "factory",
                ):
                    if key in data and data[key] is not None:
                        if type(data[key]) is not bool:
                            return {"ok": False, "message": f"Invalid value for {key}."}
                        kwargs[key] = data[key]
                if "startup_logo" in data and data["startup_logo"] is not None:
                    if data["startup_logo"] not in workspace_preferences.STARTUP_LOGOS:
                        return {"ok": False, "message": "Invalid startup logo choice."}
                    kwargs["startup_logo"] = data["startup_logo"]
                if kwargs:
                    workspace_preferences.set_preferences(path, wid, **kwargs)
                for field_name, addon_name in (
                    ("activity_timeline", "activity-timeline"),
                    ("inline_timestamps", "inline-timestamps"),
                ):
                    if field_name in data and data[field_name] is not None:
                        if type(data[field_name]) is not bool:
                            return {
                                "ok": False,
                                "message": f"Invalid value for {addon_name}.",
                            }
                        workspace_preferences.set_preferences(
                            path, wid, addon=(addon_name, data[field_name])
                        )
            except workspace_preferences.PreferenceError as exc:
                return {"ok": False, "message": str(exc)}
            except Exception:
                return {
                    "ok": False,
                    "message": "Workspace preferences could not be saved.",
                }
            return {
                "ok": True,
                "message": "Saved workspace preferences (applies to future client launches).",
                "settings": self.live_settings_read(),
            }

        if section == "logging":
            if __package__:
                from . import log_config
            else:
                import log_config
            data = payload.get("values")
            if not isinstance(data, dict):
                return {"ok": False, "message": "Invalid logging settings."}
            directory = data.get("directory")
            if directory == "":
                directory = None
            journald = data.get("journald")
            if (directory is not None and type(directory) is not str) or type(
                journald
            ) is not bool:
                return {"ok": False, "message": "Invalid host logging values."}
            try:
                current_snap = log_config.load_host_settings()
                log_config.save_host_settings(
                    current_snap, directory=directory, journald=journald
                )
            except log_config.LogConfigError as exc:
                return {"ok": False, "message": str(exc)}
            except Exception:
                return {
                    "ok": False,
                    "message": "Host logging settings could not be saved.",
                }
            return {
                "ok": True,
                "message": "Saved host logging settings.",
                "settings": self.live_settings_read(),
            }

        if section == "ceilings":
            if __package__:
                from . import resource_monitor
            else:
                import resource_monitor
            data = payload.get("values")
            if not isinstance(data, dict):
                return {"ok": False, "message": "Invalid ceiling settings."}
            changes = {}
            for key in ("cpu", "memory", "swap", "tasks"):
                if key in data:
                    val = data[key]
                    if val is not None and (type(val) is not int or val < 0):
                        return {"ok": False, "message": f"Invalid ceiling for {key}."}
                    changes[key] = val
            try:
                resource_monitor.save_policy(path, changes)
            except resource_monitor.PolicyError as exc:
                return {"ok": False, "message": str(exc)}
            except Exception:
                return {
                    "ok": False,
                    "message": "Auto-scaling ceilings could not be saved.",
                }
            return {
                "ok": True,
                "message": "Saved auto-scaling resource ceilings.",
                "settings": self.live_settings_read(),
            }

        return {"ok": False, "message": "Unknown settings section."}

    def resolve_session(self, requested=None):
        """Resolve an eligible explicit, live, remembered, or recent root."""
        directory = self.workdir

        def verify(candidate, request):
            detail = request("GET", "/api/session/" + candidate)
            return (
                type(detail) is dict
                and detail.keys() == {"data"}
                and is_active_root(detail["data"], candidate, directory)
            )

        if requested is not None:
            if not valid_session(requested):
                raise AttachedStudioError(f"Invalid session ID: {requested}")
            try:
                supported = verify(requested, self.api_request)
            except Exception as exc:
                raise AttachedStudioError(
                    f"Session {requested} was not found in this workspace."
                ) from exc
            if not supported:
                raise AttachedStudioError(
                    f"Session {requested} is not an active root session in this workspace."
                )
            return requested

        # A stale saved selection can lead to several fallback reads. Give
        # them one budget instead of waiting a full native timeout per root.
        deadline = monotonic() + 60
        request = self._live_read_api(deadline, None)
        checked = set()

        def eligible(candidate):
            if not valid_session(candidate) or candidate in checked:
                return False
            checked.add(candidate)
            try:
                return verify(candidate, request)
            except Exception:
                return False

        # A remembered admission default may have come from saved tab state.
        # Give the running TUI a bounded check before choosing that default.
        live = self._reported_tui_tabs(deadline=min(deadline, monotonic() + 4))
        if live is not None:
            for candidate in (live.activeRoot, *live.tabs):
                if eligible(candidate):
                    return candidate

        owner_session = self._connection.get("session")
        if eligible(owner_session):
            return owner_session
        if live is None:
            tab_ids, _, _ = self._saved_tui_tabs(deadline=deadline)
            for candidate in tab_ids:
                if eligible(candidate):
                    return candidate

        try:
            query = (
                "/api/session?parentID=null&archived=false&limit=20&directory="
                + quote(directory, safe="")
            )
            payload = request("GET", query)
            rows = (
                payload.get("data", [])
                if isinstance(payload, dict)
                else payload
                if isinstance(payload, list)
                else []
            )
            for row in rows[:20]:
                if type(row) is dict and eligible(row.get("id")):
                    return row["id"]
        except Exception:
            pass
        return None

    def commit_staged_revert(self, session_id):
        """Commit any staged OpenCode revert before delivering a new prompt/command."""
        return web_studio_commands.commit_staged_revert(self, session_id)

    def live_command_catalog(self, active_session=None, *, deadline=None, check=None):
        """Collect bounded slash-command, skill, agent, and model metadata for Studio."""
        return web_studio_commands.live_command_catalog(
            SimpleNamespace(
                workdir=self.workdir, api_request=self._live_read_api(deadline, check)
            ),
            active_session=active_session,
        )

    def live_factory_snapshot(self, *, check):
        """Project only a ready Factory from this verified local workspace."""
        check()
        client = _factory_client() if self._factory_local else None
        value = (
            _factory_snapshot(
                client, self.identity.workspace_id, self.owner.box.state_root()
            )
            if client
            else None
        )
        check()
        return {"factory": value}

    def live_orch_read(self, text, *, check):
        """Answer the orchestrator view for this verified local workspace."""
        check()
        client = _factory_client() if self._factory_local else None
        value = (
            _factory_orch().read(
                client,
                self.owner.box.state_root(),
                self.owner.path,
                self.identity.workspace_id,
                text,
            )
            if client
            else None
        )
        check()
        return {"orch": value}

    def live_orch_write(self, text, *, check):
        check()
        client = _factory_client() if self._factory_local else None
        if client is None:
            return {"orch": {"status": "refused"}}
        return {
            "orch": _factory_orch().write(
                client,
                self.owner.box,
                self.owner.path,
                self.data,
                self.identity.workspace_id,
                text,
            )
        }

    def _factory_models(self, client, generation, check):
        read_models = getattr(client, "read_models", None)
        if not callable(read_models):
            return None
        check()
        try:
            catalog = read_models(
                self.owner.box,
                self.owner.path,
                self.data,
                expected_generation=generation,
            )
        except client.FactoryError:
            return None
        check()
        workspace_id = self.identity.workspace_id
        if (
            type(catalog) is not dict
            or catalog.get("workspace_id") != workspace_id
            or catalog.get("generation") != generation
            or type(rows := catalog.get("models")) is not list
        ):
            return None
        models, seen = [], set()
        for row in rows:
            if (
                type(row) is not dict
                or type(model := row.get("model")) is not str
                or not client.MODEL.fullmatch(model)
                or "#" in model
                or model in seen
            ):
                return None
            seen.add(model)
            models.append(
                {"model": model, "label": _factory_text(row.get("label"), 256) or model}
            )
        return {
            "workspace_id": workspace_id,
            "generation": generation,
            "models": models,
        }

    def live_factory_models(self, text, *, check):
        try:
            request = json.loads(text)
        except (ValueError, RecursionError):
            request = None
        unavailable = {"catalog": None}
        workspace_id = self.identity.workspace_id
        if (
            not self._factory_local
            or type(request) is not dict
            or request.keys() != {"workspace_id", "generation"}
            or request["workspace_id"] != workspace_id
            or type(generation := request["generation"]) is not str
            or _FACTORY_GENERATION.fullmatch(generation) is None
        ):
            return unavailable
        check()
        client = _factory_client()
        if client is None:
            return unavailable
        snapshot = _factory_snapshot(client, workspace_id, self.owner.box.state_root())
        if (
            snapshot is None
            or snapshot["generation"] != generation
            or "model_catalog" not in snapshot["capabilities"]
        ):
            return unavailable
        return {"catalog": self._factory_models(client, generation, check)}

    def _factory_model_error(self, client, generation, models, check):
        catalog = self._factory_models(client, generation, check)
        if catalog is None:
            return {"status": "model-catalog-unavailable"}
        if not set(models) <= {row["model"] for row in catalog["models"]}:
            return {"status": "model-unavailable"}
        return None

    def _factory_finding_context(self, run_id, role, generation, check):
        if (
            not self._factory_local
            or type(run_id) is not str
            or _FACTORY_RUN_ID.fullmatch(run_id) is None
            or role not in (*_FACTORY_FINDING_ROLES, *_FACTORY_IMPLEMENTATION_REVIEWS)
            or type(generation) is not str
            or _FACTORY_GENERATION.fullmatch(generation) is None
        ):
            return None, None
        check()
        client = _factory_client()
        if client is None:
            return None, None
        snapshot = _factory_snapshot(
            client, self.identity.workspace_id, self.owner.box.state_root()
        )
        check()
        if (
            snapshot is None
            or snapshot["generation"] != generation
            or "finding_target" not in snapshot["capabilities"]
        ):
            return None, None
        for run in snapshot["runs"]:
            if run["id"] != run_id:
                continue
            workflow = run["workflow"]
            if not (
                (workflow == "diff-review" and role in _FACTORY_FINDING_ROLES)
                or (
                    workflow == _FACTORY_IMPLEMENTATION
                    and run.get("workflow_version") == 1
                    and role in _FACTORY_IMPLEMENTATION_REVIEWS
                )
            ):
                break
            for step in run["steps"]:
                if (
                    step["id"] == role
                    and step["state"] == "complete"
                    and step["model"]
                    and valid_session(step["session_id"])
                ):
                    return client, {**step, "workflow": workflow}
            break
        return None, None

    def _factory_finding_root(self, session_id, request):
        try:
            metadata = ui_state._metadata(self._connection)
            if metadata is None:
                return None
            row = self._unwrap_session(request("GET", "/api/session/" + session_id))
            return metadata if is_active_root(row, session_id, self.workdir) else None
        except Exception:
            return None

    def live_factory_findings(self, text, *, deadline, check):
        unavailable = {"finding": None}
        try:
            request = json.loads(text)
        except (ValueError, RecursionError):
            return unavailable
        if type(request) is not dict or request.keys() != {
            "run_id",
            "role",
            "generation",
        }:
            return unavailable
        run_id, role, generation = (
            request[key] for key in ("run_id", "role", "generation")
        )
        client, step = self._factory_finding_context(run_id, role, generation, check)
        if step is None:
            return unavailable
        read_findings = getattr(client, "read_findings", None)
        if not callable(read_findings):
            return unavailable
        try:
            finding = read_findings(
                self.owner.box,
                self.owner.path,
                self.data,
                run_id,
                role,
                expected_generation=generation,
            )
            if (
                type(finding) is not dict
                or finding.keys()
                != {"run_id", "role", "session_id", "model", "text", "truncated"}
                or finding["run_id"] != run_id
                or finding["role"] != role
                or finding["session_id"] != step["session_id"]
                or finding["model"] != step["model"]
                or type(finding["truncated"]) is not bool
                or type(finding["text"]) is not str
                or len(finding["text"].encode("utf-8")) > _FACTORY_FINDING_MAX
                or not finding["text"].strip()
            ):
                return unavailable
        except (client.FactoryError, UnicodeError):
            return unavailable
        check()
        can_open = (
            step["workflow"] == "diff-review"
            and self._factory_finding_root(
                step["session_id"], self._live_read_api(deadline, check)
            )
            is not None
        )
        if self._factory_finding_context(run_id, role, generation, check)[1] != step:
            return unavailable
        return {
            "workspace_id": self.identity.workspace_id,
            "generation": generation,
            "finding": finding,
            "can_open": can_open,
        }

    def _open_factory_finding_session(self, payload, generation, *, deadline, check):
        if payload.keys() != {"run_id", "role", "session_id"}:
            return {"status": "refused"}
        run_id, role, session_id = (
            payload[key] for key in ("run_id", "role", "session_id")
        )
        _, step = self._factory_finding_context(run_id, role, generation, check)
        if (
            step is None
            or step["workflow"] != "diff-review"
            or step["session_id"] != session_id
        ):
            return {"status": "unavailable"}
        request = self._live_read_api(deadline, check)
        metadata = self._factory_finding_root(session_id, request)
        if (
            metadata is None
            or self._factory_finding_context(run_id, role, generation, check)[1] != step
        ):
            return {"status": "unavailable"}
        accepted = ui_state.request_tab_action(
            metadata, self.workdir, "open", session_id, request
        )
        return {"status": "accepted" if accepted else "unconfirmed"}

    def _checked_factory_start(
        self,
        client,
        state_root,
        generation,
        payload,
        result,
        check,
        *,
        workflow="diff-review",
    ):
        if (
            type(result) is not dict
            or result.keys() != {"run_id"}
            or type(run_id := result["run_id"]) is not str
            or _FACTORY_RUN_ID.fullmatch(run_id) is None
        ):
            return {"status": "unconfirmed"}
        check()
        workspace_id = self.identity.workspace_id
        snapshot = _factory_snapshot(client, workspace_id, state_root)
        check()
        if snapshot is None or snapshot["generation"] != generation:
            return {"status": "unavailable"}
        run = next((row for row in snapshot["runs"] if row["id"] == run_id), None)
        implementation = workflow == _FACTORY_IMPLEMENTATION
        if implementation:
            models = {
                "plan": payload["implementer"],
                "implement": payload["implementer"],
                **{role: payload[role] for role in _FACTORY_IMPLEMENTATION_REVIEWS},
            }
        else:
            models = {role: payload[role] for role in _FACTORY_FINDING_ROLES}
        if (
            run is None
            or run["source"] != "studio"
            or run["workflow"] != workflow
            or run.get("workflow_version") != 1
            or not run["stages"]
            or len(run["steps"]) != len(models)
            or {step["id"]: step["model"] for step in run["steps"]} != models
        ):
            return {"status": "unconfirmed"}
        if implementation:
            if (
                run["base"] != payload["base"]
                or run["path"] != payload["path"]
                or run["test_image"] != payload["image"]
            ):
                return {"status": "unconfirmed"}
            return {
                "status": "applied",
                "run_id": run_id,
                "workspace_id": workspace_id,
                "generation": generation,
            }
        pinned = run["stages"][0]["state"] == "complete"
        if pinned and (
            len(run["base"]) != len(run["head"])
            or not all(
                _FACTORY_OBJECT_ID.fullmatch(run[field]) for field in ("base", "head")
            )
        ):
            return {"status": "unconfirmed"}
        # A pinned run displays resolved IDs. The coordinator's receipt binds
        # the original symbolic refs; a submitted full ID must still match.
        if any(
            run[field] != payload[field]
            and (not pinned or _FACTORY_OBJECT_ID.fullmatch(payload[field]))
            for field in ("base", "head")
        ):
            return {"status": "unconfirmed"}
        return {
            "status": "applied",
            "run_id": run_id,
            "workspace_id": workspace_id,
            "generation": generation,
            "request_key": payload["request_key"],
        }

    def _start_factory_implementation(
        self, client, state_root, generation, payload, check, *, model_catalog
    ):
        if __package__:
            from . import factory_edit
        else:
            import factory_edit

        workspace_id = self.identity.workspace_id
        goal = payload.pop("goal")
        if (
            payload["workspace_id"] != workspace_id
            or _FACTORY_OBJECT_ID.fullmatch(payload["base"]) is None
            or not factory_edit.valid_path(payload["path"])
            or not factory_edit.valid_goal(goal)
            or _FACTORY_TEST_IMAGE.fullmatch(payload["image"]) is None
        ):
            return {"status": "implementation-invalid"}
        start = getattr(client, "start_implementation_workflow", None)
        new_key = getattr(client, "new_review_request_key", None)
        if not (callable(start) and callable(new_key)):
            return {"status": "refused"}
        models = {role: payload[role] for role in _FACTORY_IMPLEMENTATION_MODELS}
        if model_catalog:
            error = self._factory_model_error(
                client, generation, models.values(), check
            )
            if error is not None:
                return error
        elif not all(client.MODEL.fullmatch(model) for model in models.values()) or len(
            {model.partition("#")[0] for model in models.values()}
        ) != len(models):
            return {"status": "implementation-models-required"}
        check()
        try:
            result = start(
                workspace_id,
                base=payload["base"],
                path=payload["path"],
                goal=goal,
                image=payload["image"],
                **models,
                source="studio",
                request_key=new_key(generation),
                expected_generation=generation,
                state_root=state_root,
            )
        except client.FactoryError as error:
            code = getattr(error, "code", None)
            if code == "invalid":
                return {"status": "implementation-invalid"}
            if code in ("busy", "implementation-models-required", "receipt-capacity"):
                return {"status": code}
            return {"status": "unconfirmed"}
        finally:
            del goal
        return self._checked_factory_start(
            client,
            state_root,
            generation,
            payload,
            result,
            check,
            workflow=_FACTORY_IMPLEMENTATION,
        )

    def live_factory_action(self, text, *, deadline=None, check):
        """Recheck availability and the live capability immediately before a write."""
        try:
            request = json.loads(text)
        except (ValueError, RecursionError):
            return {"status": "refused"}
        if (
            type(request) is not dict
            or request.keys() != {"action", "payload", "generation"}
            or type(generation := request["generation"]) is not str
            or _FACTORY_GENERATION.fullmatch(generation) is None
            or type(action := request["action"]) is not str
            or type(payload := request["payload"]) is not dict
        ):
            return {"status": "refused"}
        if action == "open_finding_session":
            return self._open_factory_finding_session(
                payload, generation, deadline=deadline, check=check
            )
        verify_start = action == "verify_workflow_start"
        if verify_start:
            action = "start_workflow"
        if action not in _FACTORY_ARGUMENTS:
            return {"status": "refused"}
        required, optional = _FACTORY_ARGUMENTS[action]
        if not required <= payload.keys() <= required | optional or any(
            not _factory_text(value, 256).strip()
            for name, value in payload.items()
            if name != "goal"
        ):
            return {"status": "refused"}
        check()
        client = _factory_client() if self._factory_local else None
        if client is None:
            return {"status": "unavailable"}
        workspace_id = self.identity.workspace_id
        state_root = self.owner.box.state_root()
        snapshot = _factory_snapshot(client, workspace_id, state_root)
        if snapshot is None or snapshot["generation"] != generation:
            return {"status": "unavailable"}
        if action not in snapshot["capabilities"]:
            return {"status": "refused"}
        model_catalog = "model_catalog" in snapshot["capabilities"]
        if action == "start_implementation":
            return self._start_factory_implementation(
                client,
                state_root,
                generation,
                payload,
                check,
                model_catalog=model_catalog,
            )
        if action == "start_workflow":
            key = payload["request_key"]
            if (
                payload["workspace_id"] != workspace_id
                or _FACTORY_REQUEST_KEY.fullmatch(key) is None
                or (not verify_start and key.partition(".")[0] != generation)
            ):
                return {"status": "refused"}
            start_workflow = getattr(client, "start_review_workflow", None)
            if not callable(start_workflow):
                return {"status": "refused"}
            if not verify_start:
                review = next(
                    (
                        row
                        for row in snapshot["workflows"]
                        if row["id"] == "diff-review"
                    ),
                    None,
                )
                if review is None or review.get("version") != 1:
                    return {"status": "refused"}
                models = {role: payload[role] for role in _FACTORY_FINDING_ROLES}
                if model_catalog:
                    error = self._factory_model_error(
                        client, generation, models.values(), check
                    )
                    if error is not None:
                        return error
                elif models != review["models"]:
                    return {"status": "models-changed"}
        if action == "start_review" and "start_workflow" in snapshot["capabilities"]:
            return {"status": "refused"}
        if (action == "pause_queue" and snapshot["paused"]) or (
            action == "resume_queue" and not snapshot["paused"]
        ):
            return {"status": "refused"}
        if action in ("cancel_run", "reconcile_run"):
            run = next(
                (row for row in snapshot["runs"] if row["id"] == payload["run_id"]),
                None,
            )
            if run is None or run["cancel_requested"]:
                return {"status": "refused"}
            if action == "cancel_run" and not (
                run["state"] in _FACTORY_ACTIVE_RUNS
                or (
                    run["workflow"] == _FACTORY_IMPLEMENTATION
                    and run["state"] == "awaiting_approval"
                )
            ):
                return {"status": "refused"}
            if action == "reconcile_run" and (
                run["workflow"] in ("patch-proposal", _FACTORY_IMPLEMENTATION)
                or run["state"] != "uncertain"
                or not any(
                    step["state"] in _FACTORY_UNSETTLED_STEPS for step in run["steps"]
                )
            ):
                return {"status": "refused"}
        if action == "start_review":
            payload = {**payload, "source": "studio"}
        check()
        try:
            if action == "start_workflow":
                result = start_workflow(
                    workspace_id,
                    base=payload["base"],
                    head=payload["head"],
                    coder=payload["coder"],
                    reviewer=payload["reviewer"],
                    source="studio",
                    request_key=key,
                    expected_generation=generation,
                    state_root=state_root,
                )
                return self._checked_factory_start(
                    client, state_root, generation, payload, result, check
                )
            result = client.call(
                workspace_id,
                action,
                payload,
                state_root=state_root,
                expected_generation=generation,
            )
        except client.FactoryError as error:
            code = getattr(error, "code", None)
            if code in ("unavailable", "models-required", "models-changed", "busy"):
                return {"status": code}
            if action == "start_workflow" and code in (
                "request-conflict",
                "receipt-expired",
                "receipt-capacity",
            ):
                return {"status": code}
            if code in ("invalid", "not-found", "not-cancellable", "not-reconcilable"):
                return {"status": "refused"}
            return {"status": "unconfirmed"}
        if type(result) is not dict:
            return {"status": "unconfirmed"}
        if result.get("ok") is False:
            return {"status": "refused"}
        if action == "start_review":
            run_id = result.get("run_id")
            if type(run_id) is not str or _FACTORY_RUN_ID.fullmatch(run_id) is None:
                return {"status": "unconfirmed"}
            return {"status": "applied", "run_id": run_id}
        return {"status": "applied"}

    def live_run_command(self, active_session, payload):
        """Execute a server slash command or built-in Studio slash action."""
        return web_studio_commands.live_run_command(self, active_session, payload)

    def live_session_tab_action(self, active_session, payload):
        """Handle Studio new-chat creation (lazy/explicit) and live TUI tab sync."""
        return web_studio_commands.live_session_tab_action(
            self, active_session, payload
        )

    def read_container_png(self, path, *, deadline=None, check=None):
        """Run the bounded image reader in the exact attached container."""
        if __package__:
            from . import file_preview, history_recovery, runtime_safeguard
        else:
            import file_preview
            import history_recovery
            import runtime_safeguard

        box = self.owner.box
        container = self.identity.container_id
        engine = ("podman", "--remote=false")

        def verify():
            if check is not None:
                check()
            if not self._in_original_scope():
                raise AttachedStudioError(
                    "Live workspace service is no longer available."
                )
            running = web_named_protocol._running_instance(
                box,
                self.data,
                container,
                env=self._engine_env,
                deadline=deadline,
                engine=engine,
            )
            if running != (container, self.identity.started_at):
                raise AttachedStudioError(
                    "Live workspace service is no longer available."
                )

        @contextmanager
        def gate():
            verify()
            yield

        mounts = {"roots": []}
        home = self.data.get("home")
        if isinstance(home, str) and path.startswith(home + "/"):
            if check is not None:
                check()
            with history_recovery.budget(self._read_timeout(deadline, 5)):
                binding = file_preview.client_binding(
                    box,
                    self.pinned_data(),
                    self._connection,
                    engine_env=self._engine_env,
                    notify=False,
                )
            if binding is None or binding[0] != container:
                return None
            mounts = binding[1]

        worker = (box.PACKAGE / "file_preview_io.py").read_text()
        command = [
            *engine,
            "exec",
            "-i",
            "--workdir",
            "/",
            container,
            *runtime_safeguard.SYSTEM_HELPER,
            "-c",
            worker,
            "--studio-png",
        ]
        result = history_recovery.run_admitted(
            command,
            gate,
            action_deadline=deadline,
            timeout=12,
            output_limits=(web_studio_file_preview.MAX_BINARY_BYTES, 4096),
            input=json.dumps({"path": path, **mounts}).encode(),
            env=self._engine_env,
            cwd="/",
        )
        if result.returncode or not result.stdout:
            return None
        verify()
        return result.stdout

    def live_file_preview(self, payload, *, deadline=None, check=None):
        """Handle Studio confined workspace file preview or optional host open."""
        return web_studio_file_preview.live_file_preview(
            self, payload, deadline=deadline, check=check
        )

    def live_send_with_files(self, session_id, payload):
        """Queue a live Studio prompt with validated image/PDF/text attachments."""
        if not valid_session(session_id) or not isinstance(payload, dict):
            return {"status": "refused", "message": "Invalid send request."}
        raw_text = payload.get("text", "")
        raw_files = payload.get("files")
        if (
            not isinstance(raw_text, str)
            or len(raw_text.encode("utf-8")) > 16384
            or any(
                (ord(ch) < 32 or 127 <= ord(ch) < 160) and ch not in "\t\n"
                for ch in raw_text
            )
        ):
            return {
                "status": "refused",
                "message": "Attachment request is out of bounds.",
            }
        validated, ferr = web_studio_commands.parse_inline_files(
            raw_files, allow_empty=False
        )
        if ferr is not None:
            return {"status": "refused", "message": ferr}

        # Verify target session exists and is not archived before posting.
        try:
            detail = self.api_request("GET", f"/api/session/{session_id}")
            sess = detail.get("data") if isinstance(detail, dict) else None
            if (
                not isinstance(sess, dict)
                or sess.get("id") != session_id
                or (isinstance(sess.get("time"), dict) and "archived" in sess["time"])
            ):
                return {"status": "refused", "message": "Session is unavailable."}
            if isinstance(sess.get("revert"), dict) and sess["revert"].get("messageID"):
                self.commit_staged_revert(session_id)
        except Exception:
            return {"status": "refused", "message": "Could not verify target session."}

        body = {
            "text": raw_text,
            "files": validated,
            "delivery": "queue",
            "resume": True,
        }
        route = f"/api/session/{session_id}/prompt"
        # Use private-stdin HTTP delivery on real workspaces to avoid Linux
        # MAX_ARG_STRLEN (128 KiB) E2BIG failures and keep prompt/image bytes
        # out of argv. Preserve instance/module api mocks used by unit tests.
        custom_instance_api = "api_request" in getattr(self, "__dict__", {})
        custom_module_api = workspace_service.api is not workspace_service._DEFAULT_API
        default_exec = getattr(self.owner.box, "_DEFAULT_EXEC_COMMAND", None)
        custom_exec = (
            default_exec is not None
            and getattr(self.owner.box, "exec_command", None) is not default_exec
        )
        if custom_instance_api or (custom_module_api and not custom_exec):
            try:
                reply = self.api_request("POST", route, body)
                admitted = reply.get("data") if isinstance(reply, dict) else None
                if (
                    isinstance(admitted, dict)
                    and admitted.get("sessionID") == session_id
                    and admitted.get("type") == "user"
                    and admitted.get("delivery") == "queue"
                ):
                    return {"status": "queued"}
            except Exception:
                return {"status": "unconfirmed"}
            return {"status": "unconfirmed"}

        if not self._in_original_scope():
            return {"status": "refused", "message": "Workspace service is unavailable."}
        res = workspace_service.api_post_stdin(
            self.owner.box,
            self.pinned_data(),
            self._connection,
            route,
            body,
            timeout=60.0,
        )
        admitted = res.get("data") if isinstance(res, dict) else None
        if (
            isinstance(res, dict)
            and res.get("ok") is True
            and isinstance(admitted, dict)
            and admitted.get("sessionID") == session_id
            and admitted.get("type") == "user"
            and admitted.get("delivery") == "queue"
        ):
            return {"status": "queued"}
        if isinstance(res, dict) and res.get("dispatched") is False:
            return {
                "status": "refused",
                "message": "Could not reach native OpenCode to queue attachment.",
            }
        return {"status": "unconfirmed"}


def open_browser_link(url, box):
    """Open Studio URL in the user's browser with a sanitized desktop-only env."""
    env = dict(box.maintenance_host_env())
    for key in _DESKTOP_ENV_KEYS:
        value = os.environ.get(key)
        if value:
            env[key] = value
    try:
        subprocess.run(
            [
                sys.executable,
                "-I",
                "-B",
                "-c",
                "import sys, webbrowser; webbrowser.open(sys.stdin.read())",
            ],
            input=url,
            text=True,
            cwd="/",
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        pass


class _SilentTerminal:
    """Fallback when `oc-box web` runs without a host controlling TTY."""

    interactive = False

    def check(self):
        return None

    def discard_typeahead(self):
        return None

    def write(self, text, *, deadline=None):
        try:
            sys.stdout.write(text)
            sys.stdout.flush()
        except OSError:
            pass

    def line(self, *, deadline, cancelled=lambda: False):
        while monotonic() < deadline and not cancelled():
            sleep(_SLICE)
        return None


@dataclass(frozen=True, slots=True)
class _LiveTerminalPending:
    nonce: bytes
    expires_at: float


class AttachedTerminalBroker:
    """Reconnectable (`single_lifetime=False`) persistent session PTY broker."""

    def __init__(self, owner, transport, reads, grant, session_id):
        self._owner = owner
        self._transport = transport
        self._reads = reads
        self._grant = grant
        self._session_id = session_id
        self._lock = Lock()
        self._pending = None
        self._active = None
        self._closed = Event()

    def _current(self, use, deadline):
        coordinator = self._transport._coordinator
        return (
            not self._closed.is_set()
            and monotonic() < deadline
            and coordinator is not None
            and coordinator._worker_current(self._transport._pair.manager, use)
            and self._reads._grant_is_current(self._grant)
            and self._owner.current(deadline=deadline) is self._owner.identity
        )

    def challenge(self, use, *, deadline, proof):
        if (
            type(use) is not workers.AcceptedWorker
            or type(proof) is not bytes
            or len(proof) != 32
            or type(deadline) not in (int, float)
            or not math.isfinite(deadline)
            or not self._current(use, deadline)
        ):
            raise manager_terminal.ManagerTerminalError("Terminal challenge refused.")
        with self._reads._lock:
            key = self._reads._key
            valid = (
                self._reads._live()
                and self._reads._grant is self._grant
                and key is not None
                and hmac.compare_digest(
                    proof,
                    hmac.digest(key, _TERMINAL_CHALLENGE_DOMAIN, "sha256"),
                )
            )
        if not valid:
            raise manager_terminal.ManagerTerminalError("Terminal challenge invalid.")
        with self._lock:
            if self._closed.is_set() or monotonic() >= deadline:
                raise manager_terminal.ManagerTerminalError(
                    "Terminal challenge closed."
                )
            nonce = secrets.token_bytes(32)
            self._pending = _LiveTerminalPending(
                nonce, min(self._grant.expires_at, monotonic() + _CHALLENGE_SECONDS)
            )
            return nonce

    def set_session(self, session_id):
        if not valid_session(session_id):
            raise manager_terminal.ManagerTerminalError("Invalid terminal session ID.")
        with self._lock:
            self._session_id = session_id

    def serve(self, use, upgrade, *, deadline):
        if (
            type(use) is not workers.AcceptedWorker
            or type(upgrade) is not terminal_wire.Upgrade
            or upgrade.origin != self._transport._pair.manager.origin
            or not self._current(use, deadline)
        ):
            return
        with self._lock:
            pending = self._pending
            if (
                pending is None
                or monotonic() >= pending.expires_at
                or not hmac.compare_digest(upgrade.challenge, pending.nonce)
            ):
                return
            self._pending = None
            session_id = self._session_id
        with self._reads._lock:
            key = self._reads._key
            launch = self._reads._launch
            approved = (
                self._reads._live()
                and self._reads._grant is self._grant
                and self._reads._approval_reported
                and launch is not None
                and key is not None
            )
        if not approved or not hmac.compare_digest(
            upgrade.proof,
            hmac.digest(
                key,
                _TERMINAL_DOMAIN + pending.nonce + session_id.encode("ascii"),
                "sha256",
            ),
        ):
            return
        if not self._current(use, deadline):
            return

        owner = self._owner
        box = owner.owner.box
        pinned = owner.pinned_data()
        connection = owner._connection
        coordinator = self._transport._coordinator

        if __package__:
            from . import tui_backend
            from .web_admission import BrowserSession
        else:
            import tui_backend
            from web_admission import BrowserSession

        def check_current():
            return (
                not self._closed.is_set()
                and not use.cancelled
                and self._reads._grant_is_current(self._grant)
                and owner._in_original_scope()
                and coordinator._worker_current(self._transport._pair.manager, use)
            )

        scope = access.AttachedTerminalScope(owner, coordinator, deadline=deadline)
        browser = BrowserSession(
            "live-studio", self._grant.expires_at, secrets.token_urlsafe(32)
        )
        registry = access.ManagerAccess(
            scope,
            observe_owner=lambda: (
                scope if check_current() and scope._pair_current() else None
            ),
            observe_browser=lambda claimant: (
                browser if claimant is browser and check_current() else None
            ),
        )
        grant = registry.approve(browser, access._TERMINAL_ONLY)
        target = terminal_frames.TerminalTarget(scope, session_id)
        approval = terminal_frames.TerminalApproval(grant, target)
        admission = terminal_stream.TerminalStreamAdmission(
            coordinator._workers,
            use,
            launch.document,
            registry,
            approval,
            browser,
            scope.manager_origin,
            upgrade=upgrade,
            single_lifetime=False,
        )

        issued = None
        closed = False

        def close_handle():
            nonlocal closed
            closed = True

        def attach_pty(workspace, session, *, existing_only=False):
            nonlocal issued
            if workspace != owner.data["id"] or session != session_id:
                raise manager_terminal.ManagerTerminalError(
                    "Mismatched terminal target."
                )
            if not check_current():
                raise manager_terminal.ManagerTerminalError(
                    "Workspace service stopped."
                )
            target_args = [
                "/usr/bin/python3",
                "-I",
                "-S",
                "-B",
                "-c",
                (box.PACKAGE / "session_terminal.py").read_text(),
                connection["url"],
                session_id,
                box.container_project(pinned),
            ]
            command = workspace_service.client_command(
                box,
                pinned,
                connection,
                target_args,
                force_tty=True,
            )
            issued = tui_backend.TerminalHandle(
                list(command),
                dict(command.environment),
                close_handle,
                session_id,
                existing_only=True,
            )
            return issued

        def observe(original, *, lease, deadline):
            if (
                original is admission
                and (lease is None or (lease is issued and not closed))
                and monotonic() < deadline
                and check_current()
            ):
                return admission
            return None

        def observe_released(original, *, lease, deadline):
            if (
                original is admission
                and lease is issued
                and closed
                and monotonic() < deadline
            ):
                return lease
            return None

        with self._lock:
            previous = self._active
            self._active = registry
        if previous is not None:
            try:
                previous.close()
            except Exception:
                pass
        try:
            terminal_stream.pump_terminal_stream(
                admission,
                observe=observe,
                attach=attach_pty,
                observe_released=observe_released,
            )
        except Exception:
            pass
        finally:
            registry.close()
            with self._lock:
                if self._active is registry:
                    self._active = None

    def close(self):
        self._closed.set()
        with self._lock:
            active, self._active = self._active, None
            self._pending = None
        if active is not None:
            try:
                active.close()
            except Exception:
                pass


def _auto_arm_settings(state, grant):
    """Arm Settings proposals immediately for default live Studio."""
    if not state._reads._observe_grant(
        grant, deadline=min(grant.expires_at, monotonic() + 5)
    ):
        return None
    return state.arm_manager_settings(grant)


def _wait_interactive(
    terminal,
    *,
    owner,
    coordinator,
    expires_at,
    settings_broker,
    session_actions,
):
    """Service live Studio proposal reviews until Enter, Ctrl-C, or owner loss."""

    def held():
        return owners._foreground(owner) and coordinator._live()

    def service_all():
        if session_actions is not None:
            session_actions.service(terminal, held=held)
        return None

    if not getattr(terminal, "interactive", True):
        while held() and monotonic() < expires_at:
            service_all()
            sleep(_SLICE)
        return None

    if settings_broker is not None:
        settings_driver.wait(
            terminal,
            settings_broker,
            settings_broker._grant,
            identity=owner.identity,
            held=held,
            service_session=service_all,
        )
        return None

    # No settings broker (e.g. --read-only / --send-only): wait for Enter/Ctrl-C.
    while held() and monotonic() < expires_at:
        service_all()
        if not held():
            break
        ended = terminal.line(
            deadline=min(expires_at, monotonic() + _SLICE),
            cancelled=lambda: not held(),
        )
        if ended is not None:
            break
    return None


def run_live_studio(
    box,
    path,
    data,
    connection,
    *,
    owning=False,
    owner=None,
    control_socket=None,
    engine_env=None,
    requested_session=None,
    port=0,
    no_open=False,
    read_only=False,
    send_only=False,
    ssh_mode=False,
    port_hints=None,
    ssh_nonce=None,
    ssl_mode=False,
    ssl_ca_mode="ephemeral-ca",
):
    """Serve Studio directly against a live attached or owned V2 workspace.

    Returns ``(exit_code, pending_owned_backup)``.
    """
    if current_thread() is not main_thread():
        raise AttachedStudioError("Studio must run on the main thread.")
    if read_only and send_only:
        raise AttachedStudioError("--read-only and --send-only cannot be combined.")
    if not isinstance(port, int) or not 0 <= port <= 65535:
        raise AttachedStudioError("Invalid Studio loopback port.")
    if ssh_mode:
        no_open = True
    validated_nonce = (
        ssh_nonce
        if ssh_mode
        and isinstance(ssh_nonce, str)
        and len(ssh_nonce) == 32
        and all(ch in "0123456789abcdef" for ch in ssh_nonce)
        else None
    )
    manager_hint = 0
    native_hint = 0
    if (
        isinstance(port_hints, tuple)
        and len(port_hints) == 2
        and all(type(value) is int and 1024 <= value <= 65535 for value in port_hints)
        and port_hints[0] != port_hints[1]
    ):
        manager_hint, native_hint = port_hints

    attached = AttachedStudioOwner(
        box,
        path,
        data,
        connection,
        owning=owning,
        engine_env=engine_env,
        owner=owner,
        control_socket=control_socket,
    )
    selected_root = attached.resolve_session(requested_session)
    full_mode = not read_only and not send_only
    has_session = selected_root is not None
    attached._factory_local = full_mode and has_session and not ssh_mode

    allocation = None
    transport = None
    state = None
    terminal_broker = None

    with ExitStack() as stack:
        tty = stack.enter_context(studio_init_offer.terminal())
        if isinstance(tty, int) and not isinstance(tty, bool):
            terminal = foreground._Terminal(tty)
        elif tty is not None:
            terminal = tty
        else:
            terminal = _SilentTerminal()
        if tty is not None:
            terminal.interactive = True

        try:
            reserve_kwargs = {
                "manager_port": port,
                **({"scheme": "https"} if ssl_mode else {}),
            }
            if not port and manager_hint:
                reserve_kwargs["manager_port_hint"] = manager_hint
            if native_hint:
                reserve_kwargs["native_port_hint"] = native_hint
            allocation = ports.DualReservations(**reserve_kwargs)
            pair = allocation.take()
            if pair is None:
                raise AttachedStudioError("Could not reserve Studio loopback origins.")
            tls_contexts = None
            tls_bundle = None
            if ssl_mode:
                if __package__:
                    from . import web_ssl
                else:
                    import web_ssl
                effective_ssl_mode = "self-signed" if ssh_mode else ssl_ca_mode
                try:
                    tls_bundle = stack.enter_context(
                        web_ssl.open_studio_tls(
                            pair.manager.hostname,
                            pair.native.hostname,
                            mode=effective_ssl_mode,
                        )
                    )
                except web_ssl.WebSSLError as exc:
                    raise AttachedStudioError(str(exc)) from None
                tls_contexts = {
                    ports.Role.MANAGER: tls_bundle.manager_ctx,
                    ports.Role.NATIVE: tls_bundle.native_ctx,
                }
            transport = pairing.OriginalPairTransport(attached, allocation, pair)
            attached._reviewed_gateway = transport

            state = transport.bind(
                before_mount=True,
                stock_mount=not full_mode,
                stock_events=not full_mode,
                stock_session=selected_root,
                stock_send=(has_session and send_only),
                stock_composer=False,
                manager_page=True,
                manager_workspace_reads=True,
                manager_settings=full_mode,
                chat=has_session,
                read_only_chat=(has_session and read_only),
                send_only_chat=(has_session and send_only),
                manager_terminal=(has_session and full_mode),
                auto_panels=full_mode,
                single_lifetime_terminal=False,
                grant_seconds=LIVE_GRANT_SECONDS,
                **({"reserve_ttl": 300} if (ssh_mode or ssl_mode) else {}),
                **({"tls": tls_contexts} if tls_contexts is not None else {}),
                **(
                    {"tls_bounce": True}
                    if ssl_mode
                    and (tls_bundle is None or not tls_bundle.ca_signed or ssh_mode)
                    else {}
                ),
            )
            coordinator = state.coordinator
            if full_mode:
                state._reads.expect_attached_review()
            if not coordinator.start():
                raise AttachedStudioError("Could not start Studio loopback listeners.")

            invite = state.take_invitation()
            if invite is None:
                raise AttachedStudioError("Could not create Studio invitation link.")
            import base64

            fragment = base64.urlsafe_b64encode(invite).rstrip(b"=").decode("ascii")
            url = f"{pair.manager.origin}/studio#{fragment}"
            del invite, fragment

            mode_desc = (
                "read-only"
                if read_only
                else "send-only"
                if send_only
                else "attached"
                if not owning
                else "owning"
            )
            session_desc = selected_root or "native Home"
            disconnect_hint = (
                "Press Enter or Ctrl-C to disconnect.\n"
                if tty is not None
                else "Press Ctrl-C to disconnect.\n"
            )
            try:
                ssh_header = ""
                ssh_guide = ""
                ssl_note = ""
                if ssl_mode and (not ssh_mode or validated_nonce is None):
                    warning_line = (
                        f"{tls_bundle.warning}\n"
                        if tls_bundle is not None and tls_bundle.warning
                        else ""
                    )
                    if tls_bundle is not None and tls_bundle.mode == "ephemeral-ca":
                        nss_count = int(tls_bundle.nss_database_count)
                        ssl_note = (
                            warning_line
                            + "HTTPS enabled with a burn-after-signing ephemeral session CA "
                            + f"(active in {nss_count:d} browser NSS database(s); "
                            + "burned after signing, auto-removed on exit).\n"
                        )
                    elif tls_bundle is not None and tls_bundle.mode == "persistent-ca":
                        ssl_note = (
                            f"{warning_line}"
                            "HTTPS enabled using your persistent encrypted oc-box Studio CA "
                            "(no browser warning expected if trusted).\n"
                        )
                    else:
                        ssl_note = (
                            f"{warning_line}"
                            "Transient self-signed HTTPS enabled for this run; accept the browser "
                            "warning twice in the same tab.\n"
                        )
                if ssh_mode:
                    mgr_port = pair.manager.address[1]
                    nat_port = pair.native.address[1]
                    ref_suffix = (
                        f" ref={validated_nonce}" if validated_nonce is not None else ""
                    )
                    ssh_header = (
                        f"SSH ports: manager={mgr_port} native={nat_port}{ref_suffix}\n"
                    )
                    if validated_nonce is None:
                        disconnect_keys = (
                            "press Enter or Ctrl-C here"
                            if tty is not None
                            else "press Ctrl-C here"
                        )
                        disconnect_effect = (
                            "Disconnecting an owning Studio syncs history and stops the container cleanly."
                            if owning
                            else "Disconnecting an attached Studio leaves the running workspace untouched."
                        )
                        ssl_flag = " --ssl" if ssl_mode else ""
                        ssl_step = (
                            "     Accept the transient self-signed certificate warning twice in the same tab.\n"
                            if ssl_mode
                            else ""
                        )
                        ssh_guide = (
                            "\nTo open Studio from your local machine:\n"
                            "  1. Run this tunnel in a local terminal (replace <remote-host> with user@host\n"
                            "     or an ~/.ssh/config alias; ssh -N stays silent with no prompt -- leave it open):\n"
                            f"       ssh -N -L 127.0.0.1:{mgr_port}:127.0.0.1:{mgr_port} "
                            f"-L 127.0.0.1:{nat_port}:127.0.0.1:{nat_port} <remote-host>\n"
                            "  2. Within 5 minutes, paste the full URL above (including #...) into Chromium\n"
                            "     or Brave on that local machine.\n"
                            f"{ssl_step}"
                            f"  3. When finished, {disconnect_keys} (and Ctrl-C on the local ssh tunnel).\n"
                            f"     {disconnect_effect}\n"
                            "\n"
                            "Tip: If oc-box is installed on your local machine (no Podman or OpenCode needed there),\n"
                            "run one command locally instead for automatic forwarding and browser launch:\n"
                            f"  oc-box web --ssh-host <remote-host> --workspace {attached.data['id']}{ssl_flag}\n"
                            "\n"
                        )
                terminal.write(
                    f"oc-box Studio ({mode_desc}, workspace {attached.data['id']}, session {session_desc}):\n"
                    f"{ssh_header}"
                    f"{url}\n"
                    f"{ssl_note if not ssh_mode else ''}"
                    f"{ssh_guide}"
                    f"{disconnect_hint}",
                    deadline=monotonic() + 5,
                )
                if not no_open:
                    open_browser_link(url, box)

                def live_pre_enroll():
                    return owners._foreground(attached) and coordinator._live()

                def enroll_ready():
                    return state._review_ready() or (
                        has_session and state._chat_ready()
                    )

                while live_pre_enroll() and monotonic() < state._expires:
                    if enroll_ready():
                        break
                    if tty is not None:
                        ended = terminal.line(
                            deadline=min(state._expires, monotonic() + _SLICE),
                            cancelled=lambda: not live_pre_enroll() or enroll_ready(),
                        )
                        if ended is not None:
                            return 0, None
                    else:
                        sleep(_SLICE)
                else:
                    return 0, None

                # Auto-approve read capabilities immediately in default live mode;
                # keep explicit review for --read-only / --send-only when interactive.
                def confirm_reads(review, *, deadline, cancelled):
                    if full_mode or not getattr(terminal, "interactive", False):
                        return review
                    terminal.discard_typeahead()
                    terminal.write(
                        f"\nStudio read review for workspace {attached.data['id']}\n"
                        f"Project: {review.project!a}\n"
                        "Type APPROVE and press Enter to allow these reads: ",
                        deadline=deadline,
                    )
                    answer = terminal.line(
                        deadline=deadline,
                        cancelled=lambda: not live_pre_enroll() or cancelled(),
                    )
                    return (
                        review
                        if answer in (b"APPROVE\n", b"APPROVE\r\n")
                        and live_pre_enroll()
                        and not cancelled()
                        else None
                    )

                grant = state.approve_manager_reads(
                    _LIVE_CAPABILITIES,
                    confirm_local=confirm_reads,
                    grant_seconds=LIVE_GRANT_SECONDS,
                )
                if grant is None:
                    return 0, None

                settings_broker = None
                session_actions = None

                if full_mode:
                    session_actions = state._reads.arm_session_actions(grant)
                    if has_session:
                        terminal_broker = AttachedTerminalBroker(
                            attached, transport, state._reads, grant, selected_root
                        )
                        state._terminal_broker = terminal_broker
                    settings_broker = _auto_arm_settings(state, grant)
                    state._reads.finish_attached_review(grant)

                _wait_interactive(
                    terminal,
                    owner=attached,
                    coordinator=coordinator,
                    expires_at=grant.expires_at,
                    settings_broker=settings_broker,
                    session_actions=session_actions,
                )
                return 0, None
            except (EOFError, OSError, TimeoutError, termios.error):
                return 0, None
        except KeyboardInterrupt:
            return 0, None
        finally:
            if terminal_broker is not None:
                try:
                    terminal_broker.close()
                except Exception:
                    pass
            if state is not None:
                try:
                    state.close()
                except Exception:
                    pass
            if allocation is not None:
                try:
                    allocation.close()
                except Exception:
                    pass
            attached.close()

"""Workspace-only read data for a separately authorized host manager adapter.

Both scopes are host-owned: one is pinned to the original grant and the other
is a fresh observation of that owner, not a browser assertion. These helpers
neither acquire nor verify owner leases or generations. The adapter must keep
its admission live and recheck the owner before releasing a result.
"""

from dataclasses import dataclass
from datetime import datetime
import re
from typing import Literal

if __package__:
    from . import activity_log
else:
    import activity_log


_WORKSPACE = re.compile(r"[0-9a-f]{32}")
_CONTAINER = re.compile(r"[0-9a-f]{64}")
_SAMPLED_AT = re.compile(
    r"[0-9]{4}(?:-[0-9]{2}){2}T[0-9]{2}(?::[0-9]{2}){2}"
    r"(?:\.[0-9]{6})?\+00:00"
)
_MAX_SAFE_INT = 2**53 - 1
_MAX_COUNT = 2**31 - 1
_MAX_CORES = 65536
_STATES = frozenset(
    {
        "configured",
        "created",
        "running",
        "stopped",
        "paused",
        "exited",
        "removing",
        "stopping",
        "missing",
        "unavailable",
    }
)
_PROJECT_STATES = frozenset(
    {
        "present",
        "missing directory",
        "replaced directory",
        "invalid marker",
        "marker mismatch",
        "marker missing",
        "identity changed",
        "inaccessible",
    }
)
_HOME_STATES = frozenset({"present", "missing", "unavailable"})
_HEALTH = frozenset({"starting", "healthy", "unhealthy"})

LogSource = Literal["activity", "preparation"]
LogLevel = Literal["debug", "info", "warn", "error"]
LOG_LIMIT = 100


class ManagerDataError(ValueError):
    """Fixed refusal, never containing host input or diagnostics."""

    def __init__(self):
        super().__init__("The workspace data could not be verified.")


@dataclass(frozen=True, slots=True, repr=False)
class WorkspaceScope:
    workspace_id: str
    container_id: str

    def __post_init__(self):
        if not (
            type(self.workspace_id) is str
            and _WORKSPACE.fullmatch(self.workspace_id)
            and type(self.container_id) is str
            and _CONTAINER.fullmatch(self.container_id)
        ):
            raise ManagerDataError()


def require_current(scope: WorkspaceScope, live_scope: WorkspaceScope) -> None:
    """Refuse any change of the workspace or full container pin."""
    if (
        type(scope) is not WorkspaceScope
        or type(live_scope) is not WorkspaceScope
        or scope != live_scope
    ):
        raise ManagerDataError()


def _row(snapshot, scope, live_scope):
    require_current(scope, live_scope)
    if type(snapshot) is not dict:
        raise ManagerDataError()
    rows = snapshot.get("workspaces")
    if type(rows) is not list or len(rows) != 1 or type(rows[0]) is not dict:
        raise ManagerDataError()
    row = rows[0]
    workspace, container = row.get("workspace_id"), row.get("container_id")
    if (
        type(workspace) is not str
        or type(container) is not str
        or workspace != scope.workspace_id
        or container != scope.container_id
    ):
        raise ManagerDataError()
    return row


def _choice(value, choices):
    return value if type(value) is str and value in choices else None


def _number(value, maximum, *, fractional=False):
    kind = type(value)
    if (kind is int or (fractional and kind is float)) and 0 <= value <= maximum:
        return value
    return None


def _fields(value):
    return value if type(value) is dict else {}


def _sampled_at(snapshot):
    value = snapshot.get("sampled_at")
    if type(value) is str and _SAMPLED_AT.fullmatch(value):
        try:
            return datetime.fromisoformat(value).isoformat()
        except ValueError:
            pass
    return None


def project_status(
    snapshot: dict, scope: WorkspaceScope, *, live_scope: WorkspaceScope
) -> dict:
    """Project a trusted one-registration ``status_report.collect_reports`` result."""
    row = _row(snapshot, scope, live_scope)
    state = _choice(row.get("state"), _STATES)
    metrics = _fields(row.get("metrics")) if state == "running" else {}
    limits = _fields(row.get("effective_limits"))
    oom = row.get("oom_killed")
    restore = row.get("restore_incomplete")
    return {
        "sampled_at": _sampled_at(snapshot),
        "state": state,
        "project_status": _choice(row.get("project_status"), _PROJECT_STATES),
        "health": _choice(row.get("health"), _HEALTH),
        "restore_incomplete": restore if type(restore) is bool else None,
        "uptime_seconds": (
            _number(row.get("uptime_seconds"), _MAX_SAFE_INT)
            if state == "running"
            else None
        ),
        "exit_code": _number(row.get("exit_code"), 255),
        "oom_killed": oom if type(oom) is bool else None,
        "restarts": _number(row.get("restarts"), _MAX_COUNT),
        "metrics": {
            # Podman uses 100% per core, not per container CPU quota.
            "cpu_percent": _number(
                metrics.get("cpu_percent"), _MAX_CORES * 100, fractional=True
            ),
            "memory_bytes": _number(metrics.get("memory_bytes"), _MAX_SAFE_INT),
            "memory_limit_bytes": _number(
                metrics.get("memory_limit_bytes"), _MAX_SAFE_INT
            ),
            "memory_percent": _number(
                metrics.get("memory_percent"), 100, fractional=True
            ),
            "pids": _number(metrics.get("pids"), _MAX_COUNT),
            "block_read_bytes": _number(metrics.get("block_read_bytes"), _MAX_SAFE_INT),
            "block_write_bytes": _number(
                metrics.get("block_write_bytes"), _MAX_SAFE_INT
            ),
        },
        "effective_limits": {
            "cpu_cores": _number(limits.get("cpu_cores"), _MAX_CORES, fractional=True),
            "memory_bytes": _number(limits.get("memory_bytes"), _MAX_SAFE_INT),
            "pids": _number(limits.get("pids"), _MAX_COUNT),
        },
    }


def project_storage(
    snapshot: dict, scope: WorkspaceScope, *, live_scope: WorkspaceScope
) -> dict:
    """Project sizes only; never paths, mounts, or shared filesystem usage."""
    row = _row(snapshot, scope, live_scope)
    storage = _fields(row.get("storage"))
    project = _choice(row.get("project_status"), _PROJECT_STATES)
    home = _choice(storage.get("private_home_state"), _HOME_STATES)
    return {
        "sampled_at": _sampled_at(snapshot),
        "project_status": project,
        "private_home_state": home,
        "writable_layer_bytes": _number(
            storage.get("writable_layer_bytes"), _MAX_SAFE_INT
        ),
        "rootfs_bytes": _number(storage.get("rootfs_bytes"), _MAX_SAFE_INT),
        "private_home_bytes": (
            _number(storage.get("private_home_bytes"), _MAX_SAFE_INT)
            if home == "present"
            else None
        ),
        "project_bytes": (
            _number(storage.get("project_bytes"), _MAX_SAFE_INT)
            if project == "present"
            else None
        ),
    }


def read_logs(
    scope: WorkspaceScope,
    *,
    live_scope: WorkspaceScope,
    source: LogSource,
    level: LogLevel = "debug",
    root=None,
) -> dict:
    """Read one bounded, validated workspace activity or preparation snapshot.

    ``level`` is a minimum severity. The private journal reader deliberately
    does not distinguish an empty match from an unavailable/unsafe source.
    ``truncated`` signals an extra retained match, not loss from ring rotation.
    ``root``, when supplied, is the already validated host state root.
    """
    require_current(scope, live_scope)
    if (
        _choice(source, ("activity", "preparation")) is None
        or _choice(level, activity_log.LEVELS) is None
    ):
        raise ManagerDataError()
    preparation = source == "preparation"
    records = activity_log.read_events(
        root,
        workspace=scope.workspace_id,
        level=level,
        limit=LOG_LIMIT + 1,
        strict_snapshot=True,
        preparation_only=preparation,
    )
    if type(records) is not list or len(records) > LOG_LIMIT + 1:
        raise ManagerDataError()
    minimum = activity_log.LEVELS.index(level)
    entries = []
    for record in records:
        if type(record) is not dict:
            raise ManagerDataError()
        workspace, event = record.get("workspace"), record.get("event")
        if (
            type(workspace) is not str
            or workspace != scope.workspace_id
            or type(event) is not str
            or (event in activity_log.PREPARATION_EVENTS) != preparation
        ):
            raise ManagerDataError()
        # Don't render even the authorized workspace ID. The formatter
        # revalidates the remaining record before producing closed metadata.
        display = record.copy()
        del display["workspace"]
        message = activity_log.format_event(display)
        if not message:
            raise ManagerDataError()
        severity = activity_log.event_level(display)
        if activity_log.LEVELS.index(severity) < minimum:
            raise ManagerDataError()
        entries.append(
            {
                "timestamp": display["timestamp"],
                "level": severity,
                "message": message,
            }
        )
    return {
        "source": source,
        "level": level,
        "state": "available" if entries else "empty-or-unavailable",
        "truncated": len(entries) > LOG_LIMIT,
        "entries": entries[-LOG_LIMIT:],
    }

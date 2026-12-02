"""Build a read-only fix review from a workspace's pressure report."""

from dataclasses import dataclass
import math
from pathlib import Path

if __package__:
    from . import resource_monitor, tui_limits
else:
    import resource_monitor
    import tui_limits


_STEPS = resource_monitor._STEPS
_CAPS = {
    "tasks": 2**31 - 1,
    "cpu": tui_limits.MAX_CPU // 100,
    "memory": tui_limits.MAX_MEMORY,
    "swap": tui_limits.MAX_MEMORY,
}
_PRESSURE = ("critical", "warning")
_STOPPED = ("stopped", "exited")
_ERRORS = {
    "readonly": "This view cannot change workspace limits.",
    "stale": "The workspace or its limits changed. Open a new Fix review.",
    "reserve": "There is not enough verified host or parent cgroup headroom for this increase.",
    "busy": "The workspace is busy. Wait for the current host operation to finish.",
    "unavailable": "An in-place update could not be verified as supported for this workspace.",
    "unverified": "The update could not be verified and may have changed limits. Check Status before retrying.",
}


class FixError(ValueError):
    """Fixed error categories; never display native output in the review."""

    def __init__(self, reason):
        self.reason = (
            reason if isinstance(reason, str) and reason in _ERRORS else "unavailable"
        )
        super().__init__(_ERRORS[self.reason])


@dataclass(frozen=True)
class FixProposal:
    kind: str
    resource: str
    current: int
    target: int
    available: bool
    reason: str


@dataclass(frozen=True)
class FixReview:
    workspace_id: str
    project: str
    container_id: str
    started_at: str
    state: str
    observed_at: float
    proposals: tuple[FixProposal, ...]


def _quantity(value):
    return value if type(value) is int and value >= 0 else None


def _blocked_by_parent(row, limit):
    used = _quantity(row.get("used"))
    headroom = _quantity(row.get("headroom"))
    local_denials = row.get("denial_scope") == "local" and bool(
        _quantity(row.get("new_denials"))
    )
    return (
        not local_denials
        and used is not None
        and headroom is not None
        and used * 100 < limit * 80
        and headroom < limit - used
    )


def _saved_limit(configured, resource):
    if resource == "cpu":
        saved = configured.get("cpu_cores")
        if type(saved) not in (str, int, float):
            return None
        try:
            units = tui_limits._cpu_units(float(saved))
            return units / 100 if units is not None else None
        except (ValueError, TypeError, OverflowError):
            return None
    key = {"tasks": "pids", "memory": "memory_bytes", "swap": "swap_bytes"}[resource]
    return _quantity(configured.get(key))


def _proposals(resources, configured, running):
    # Put critical remedies first when more than one resource needs attention.
    for level in _PRESSURE:
        for resource, step in _STEPS.items():
            row = resources.get(resource)
            if not isinstance(row, dict) or row.get("level") != level:
                continue
            limit = _quantity(row.get("limit"))
            if (
                limit is None
                or limit >= _CAPS[resource]
                or row.get("limit_kind") in ("unlimited", "unknown")
            ):
                continue
            target = min(_CAPS[resource], limit + step)
            parent = _blocked_by_parent(row, limit)
            room = _quantity(row.get("increase_room"))
            if parent:
                live_reason = "The shared parent is under pressure; a workspace-only increase would not address it."
            elif not running:
                live_reason = "The workspace is stopped."
            elif room is None:
                live_reason = "Host and parent cgroup headroom could not be verified."
            elif room < target - limit:
                live_reason = "The proposed increase exceeds verified host or parent cgroup headroom."
            else:
                live_reason = ""
            saved = _saved_limit(configured, resource)
            if saved is not None and saved >= target:
                permanent_reason = (
                    "This workspace already saves at least the proposed limit."
                )
            elif parent:
                permanent_reason = live_reason
            elif running:
                permanent_reason = "Stop the workspace normally, then review the retained warning. Fixed limits are applied only while stopped."
            else:
                permanent_reason = ""
            yield FixProposal(
                "live",
                resource,
                limit,
                target,
                not live_reason,
                live_reason
                or "Raise the limit on the current running container. The saved workspace setting is unchanged.",
            )
            yield FixProposal(
                "permanent",
                resource,
                limit,
                target,
                not permanent_reason,
                permanent_reason
                or "Apply and save a fixed limit on the stopped container. Its OS and private home are retained.",
            )


def plan(item):
    """Expose choices for the exact run shown in Status, without engine reads."""
    if not isinstance(item, dict):
        return None
    state = item.get("state")
    running = state == "running"
    if not running and state not in _STOPPED:
        return None
    pressure = item.get("pressure" if running else "last_pressure")
    workspace = item.get("workspace_id")
    container = item.get("container_id")
    started = item.get("started_at")
    project = item.get("project")
    if (
        not isinstance(pressure, dict)
        or type(pressure.get("version")) is not int
        or pressure["version"] != 1
        or pressure.get("status") not in _PRESSURE
        or not tui_limits._identity(workspace, container, started)
        or pressure.get("container") != container
        or pressure.get("started_at") != started
        or not isinstance(project, str)
        or not project.isprintable()
        or len(project) > 4096
        or not Path(project).is_absolute()
    ):
        return None
    observed = pressure.get("observed_at")
    resources = pressure.get("resources")
    if (
        type(observed) not in (int, float)
        or not 0 < observed <= 2**53
        or not math.isfinite(observed)
        or not isinstance(resources, dict)
    ):
        return None
    configured = item.get("configured_limits")
    return FixReview(
        workspace,
        project,
        container,
        started,
        state,
        observed,
        tuple(
            _proposals(
                resources, configured if isinstance(configured, dict) else {}, running
            )
        ),
    )


def valid_choice(review, proposal):
    """Check the request shape, separate from the host's actual readback."""
    return (
        type(review) is FixReview
        and type(proposal) is FixProposal
        and type(review.proposals) is tuple
        and proposal in review.proposals
        and proposal.available is True
        and tui_limits._identity(
            review.workspace_id, review.container_id, review.started_at
        )
        and isinstance(proposal.resource, str)
        and proposal.resource in _STEPS
        and (
            (proposal.kind == "live" and review.state == "running")
            or (proposal.kind == "permanent" and review.state in _STOPPED)
        )
        and type(proposal.current) is int
        and type(proposal.target) is int
        and 0 <= proposal.current < proposal.target <= _CAPS[proposal.resource]
        and proposal.target
        == min(_CAPS[proposal.resource], proposal.current + _STEPS[proposal.resource])
    )

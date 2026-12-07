"""Build a read-only fix review from a workspace's pressure report."""

from dataclasses import dataclass, field, replace
import math
from pathlib import Path
import re
import shlex

if __package__:
    from . import resource_monitor, tui_limits, workspace_reset
    from .resource_monitor_guest import WARNING_PERCENT
else:
    import resource_monitor
    import tui_limits
    import workspace_reset
    from resource_monitor_guest import WARNING_PERCENT


_STEPS = resource_monitor._STEPS
_CAPS = {
    "tasks": 2**31 - 1,
    "cpu": tui_limits.MAX_CPU // 100,
    "memory": tui_limits.MAX_MEMORY,
    "swap": tui_limits.MAX_MEMORY,
}
_PRESSURE = ("critical", "warning")
_STOPPED = ("stopped", "exited")
_RESET_FLAGS = {
    "tasks": "--pids-limit",
    "cpu": "--cpus",
    "memory": "--memory",
    "swap": "--swap",
}
_MEMORY_ALIGNMENT = 4096
_REVIEW_EPOCH = "_fix_review_epoch"
_STOP_FIRST = (
    "Stop the workspace normally, then review the retained warning. "
    "Fixed limits are applied only while stopped."
)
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
    maximum: int | None = None
    minimum: int | None = None


@dataclass(frozen=True)
class FixReview:
    workspace_id: str
    project: str
    container_id: str
    started_at: str
    state: str
    observed_at: float
    proposals: tuple[FixProposal, ...]
    memory_limit: int | None = None
    swap_limit: int | None = None
    swap_unlimited: bool = False
    collection_epoch: int | None = field(default=None, repr=False)


def _quantity(value):
    return value if type(value) is int and value >= 0 else None


def _blocked_by_parent(row, limit):
    used = _quantity(row.get("used"))
    headroom = _quantity(row.get("headroom"))
    local_denials = row.get("subgroup_denial") is True or (
        row.get("denial_scope") == "local" and bool(_quantity(row.get("new_denials")))
    )
    return (
        not local_denials
        and used is not None
        and headroom is not None
        and used * 100 < limit * WARNING_PERCENT
        and headroom < limit - used
    )


def _saved_limit(configured, resource):
    if resource == "cpu":
        saved = configured.get("cpu_cores")
        if type(saved) not in (str, int, float):
            return None
        try:
            units = tui_limits._cpu_units(float(saved))
            return (units + 99) // 100 if units is not None else None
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
            fractional = resource == "cpu" and row.get("limit_exact") is False
            room = _quantity(row.get("increase_room"))
            maximum = min(_CAPS[resource], limit + (room or 0))
            if resource in ("memory", "swap"):
                maximum -= maximum % _MEMORY_ALIGNMENT
                target -= target % _MEMORY_ALIGNMENT
                if target <= limit:
                    continue
            if fractional:
                live_reason = (
                    "This CPU quota is not an exact whole number of millicores."
                )
            elif parent:
                live_reason = "The shared parent is under pressure; a workspace-only increase would not address it."
            elif not running:
                live_reason = "The workspace is stopped."
            elif room is None:
                live_reason = "Host and parent cgroup headroom could not be verified."
            elif maximum <= limit:
                live_reason = "The proposed increase exceeds verified host or parent cgroup headroom."
            else:
                live_reason = ""
            saved = _saved_limit(configured, resource)
            if saved is not None and saved >= target:
                permanent_reason = (
                    "This workspace already saves at least the proposed limit."
                )
            elif parent or fractional:
                permanent_reason = live_reason
            elif running:
                permanent_reason = _STOP_FIRST
            else:
                permanent_reason = ""
            yield FixProposal(
                "live",
                resource,
                limit,
                min(target, maximum) if not live_reason else target,
                not live_reason,
                live_reason
                or "Raise the limit on the current running container. The saved workspace setting is unchanged.",
                maximum if not live_reason else None,
            )
            yield FixProposal(
                "permanent",
                resource,
                limit,
                target,
                not permanent_reason,
                permanent_reason
                or "Apply and save a fixed limit on the stopped container. Its OS and private home are retained.",
                _CAPS[resource],
                saved if saved is not None and saved > limit else None,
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
    memory = resources.get("memory")
    swap = resources.get("swap")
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
        _quantity(memory.get("limit")) if isinstance(memory, dict) else None,
        _quantity(swap.get("limit")) if isinstance(swap, dict) else None,
        isinstance(swap, dict) and swap.get("limit_kind") == "unlimited",
        item.get(_REVIEW_EPOCH),
    )


def _template(review, proposal):
    if (
        type(review) is not FixReview
        or type(proposal) is not FixProposal
        or type(review.proposals) is not tuple
        or not isinstance(proposal.resource, str)
        or proposal.resource not in _CAPS
    ):
        return None
    identity = (proposal.kind, proposal.resource, proposal.current)
    return next(
        (
            candidate
            for candidate in review.proposals
            if type(candidate) is FixProposal
            and (candidate.kind, candidate.resource, candidate.current) == identity
        ),
        None,
    )


def _bounded(template, target):
    maximum = template.maximum if template.maximum is not None else template.target
    minimum = template.minimum if template.minimum is not None else template.current
    return (
        type(template.current) is int
        and type(target) is int
        and type(maximum) is int
        and type(minimum) is int
        and 0 <= template.current < target <= min(maximum, _CAPS[template.resource])
        and target > minimum
        and (
            template.resource not in ("memory", "swap")
            or target % _MEMORY_ALIGNMENT == 0
        )
    )


def valid_choice(review, proposal):
    """Check the request shape, separate from the host's actual readback."""
    template = _template(review, proposal)
    return (
        template is not None
        and template.available is True
        and proposal.available is True
        and tui_limits._identity(
            review.workspace_id, review.container_id, review.started_at
        )
        and (
            (proposal.kind == "live" and review.state == "running")
            or (proposal.kind == "permanent" and review.state in _STOPPED)
        )
        and _bounded(template, proposal.target)
    )


def text_value(proposal):
    """Render a typed target using the same units as the corresponding CLI."""
    return _cli_value(proposal.resource, proposal.target)


def _cli_value(resource, value):
    if resource == "cpu":
        whole, fraction = divmod(value, 1000)
        return f"{whole}.{fraction:03d}".rstrip("0").rstrip(".")
    if resource in ("memory", "swap"):
        for suffix, unit in (("g", 1024**3), ("m", 1024**2), ("k", 1024)):
            if value and value % unit == 0:
                return f"{value // unit}{suffix}"
    return str(value)


def edit(review, proposal, text):
    """Keep edits within the selected proposal's bounds, without applying."""
    template = _template(review, proposal)
    if template is None or not isinstance(text, str) or len(text) > 40:
        return None
    value = text.strip()
    if template.resource == "tasks":
        target = int(value) if re.fullmatch(r"[0-9]{1,10}", value) else None
    elif template.resource == "cpu":
        target = workspace_reset._millicores(value)
    else:
        target = workspace_reset.memory_bytes(value)
    return replace(template, target=target) if _bounded(template, target) else None


def fixed_command(workspace, limits):
    """Render a stopped-limit command from verified, typed resource values."""
    if (
        not isinstance(workspace, str)
        or not re.fullmatch(r"[a-f0-9]{32}", workspace)
        or not isinstance(limits, dict)
        or not limits
        or limits.keys() - _CAPS.keys()
        or any(
            type(value) is not int or not 0 <= value <= _CAPS[key]
            for key, value in limits.items()
        )
    ):
        return None
    args = ["oc-box", "reset", "--workspace", workspace]
    for kind, flag in _RESET_FLAGS.items():
        if kind in limits:
            args.extend((flag, _cli_value(kind, limits[kind])))
    return shlex.join(args)


def command(review, proposal):
    """Describe the corresponding command; this function never runs it."""
    template = _template(review, proposal)
    if (
        template is None
        or not _bounded(template, proposal.target)
        or not tui_limits._identity(
            review.workspace_id, review.container_id, review.started_at
        )
    ):
        return None
    name = proposal.resource
    if proposal.kind == "permanent":
        if not template.available and template.reason != _STOP_FIRST:
            return None
        return fixed_command(review.workspace_id, {name: proposal.target})
    if not valid_choice(review, proposal):
        return None
    target = proposal.target
    if name == "tasks":
        flags = (f"--pids-limit={target}",)
    elif name == "cpu":
        flags = workspace_reset.cpu_create_args(text_value(proposal))
    elif name == "memory":
        swap_limit = _quantity(review.swap_limit)
        if swap_limit is None and review.swap_unlimited is not True:
            return None
        combined = -1 if review.swap_unlimited is True else target + swap_limit
        flags = (f"--memory={target}", f"--memory-swap={combined}")
    else:
        memory_limit = _quantity(review.memory_limit)
        if not memory_limit:
            return None
        flags = (
            f"--memory={memory_limit}",
            f"--memory-swap={memory_limit + target}",
        )
    return shlex.join(
        ("podman", "--remote=false", "update", *flags, "--", review.container_id)
    )

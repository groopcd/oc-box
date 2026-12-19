"""Dashboard models and input validation for workspace limits."""

from dataclasses import dataclass, replace
import math
import os
import re

if __package__:
    from . import workspace_reset
else:
    import workspace_reset


CPU_UNIT = 100_000
CPU_STEP = CPU_UNIT // 2
GIB = 1024**3
MAX_CPU = 1024 * CPU_UNIT
MAX_MEMORY = 1024**5
PIDS_STEP = 512
MIN_LIVE_PIDS = 64
MAX_LIVE_PIDS = 2**20
SAVED_FIELDS = (
    ("cpus", "CPU (cores)", "e.g. 2.5"),
    ("memory", "RAM", "e.g. 8g"),
    ("pids", "Tasks (PIDs)", "e.g. 2048"),
    ("swap", "Swap only", "e.g. 2g, or 0 to disable"),
)
_SAVED_REPORT_KEYS = ("cpu_cores", "memory_bytes", "pids", "swap_bytes")

LIMIT_MESSAGES = {
    "verified": "Live limits updated and verified. Saved workspace settings were not changed.",
    "stale": "Live limits not updated: the running workspace or its limits changed. Refresh Status before staging again.",
    "busy": "Live limits not updated: the workspace is busy. Refresh Status before staging again.",
    "pending": "Live limits not updated: this run has an unresolved live update. Check Status and stop the workspace normally before requesting another adjustment.",
    "unsupported": "Live limits not updated: a matching local rootless Podman container and its cgroup limits could not be verified.",
    "unverified": "Live limit update could not be verified. Limits may have changed; refresh Status and check the container before staging again. No automatic retry ran.",
    "tasks-in-use": "Live PIDs limit not updated: the new limit must be above the current task count.",
}
LIMIT_MESSAGES.update(
    {
        reason: f"Live limits not updated ({reason}): {message}"
        for reason, message in {
            "host-scope": "Use the normal unprivileged Linux host session.",
            "engine-selectors": "A Podman or Docker engine environment override is present; no substitute engine was used.",
            "engine-binary": "The local Podman executable could not be pinned and verified.",
            "engine-info": "The local Podman engine could not report a valid configuration.",
            "engine-capabilities": "The selected engine did not establish local rootless Podman with cgroup v2 and supported storage.",
            "graph-root": "The selected Podman graph root could not be verified.",
            "run-root": "The selected Podman run root could not be verified.",
            "volume-root": "The selected Podman volume root could not be verified.",
            "engine-scope": "The Podman store configuration changed during verification.",
            "workspace-record": "The selected workspace registration or runtime guard could not be verified.",
            "transition-lock": "The workspace update lock could not be verified.",
            "container-inspect": "The selected local container could not be inspected.",
            "volume-inspect": "The selected private home volume could not be inspected.",
            "container-witness": "The running container and its owned mounts could not be verified.",
            "cgroup-path": "Podman did not report a cgroup path bound to the exact container.",
            "process-identity": "The container process generation could not be verified.",
            "cgroup-access": "The kernel cgroup files could not be opened or read safely.",
            "cgroup-controllers": "CPU, memory, or swap limits were unavailable in the container's cgroup.",
            "subgroup-limit": "The process subgroup has limits that do not match Podman's container scope.",
            "subgroup-cpu": "The requested CPU quota cannot be verified in this container's cgroup layout.",
            "podman-limits": "Podman did not report all CPU, memory, and swap settings in the expected format.",
        }.items()
    }
)


class LimitError(ValueError):
    """Fixed diagnostic only; Podman output is not presentation data."""

    def __init__(self, reason):
        self.reason = reason if reason in LIMIT_MESSAGES else "unsupported"
        super().__init__(LIMIT_MESSAGES[self.reason])


def _identity(workspace, container, started):
    return all(
        type(value) is str and re.fullmatch(pattern, value)
        for value, pattern in (
            (workspace, r"[0-9a-f]{32}"),
            (container, r"[0-9a-f]{64}"),
            (
                started,
                r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
                r"(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})",
            ),
        )
    )


def _cpu_units(value):
    if type(value) not in (int, float) or not 0 < value <= MAX_CPU / CPU_UNIT:
        return None
    scaled = round(value * CPU_UNIT)
    if scaled > 0 and math.isclose(value, scaled / CPU_UNIT, rel_tol=0, abs_tol=1e-10):
        return scaled
    return None


def _memory_bytes(value):
    return value if type(value) is int and 0 < value <= MAX_MEMORY else None


def cpu_text(units):
    whole, fraction = divmod(units, CPU_UNIT)
    return f"{whole}.{fraction:05d}".rstrip("0").rstrip(".")


class SavedLimitError(ValueError):
    """Fixed user-facing guidance; never wraps raw engine output."""


@dataclass(frozen=True)
class SavedLimitSelection:
    workspace_id: str
    project: str
    container_id: str
    started_at: str
    state: str
    configured: tuple

    @classmethod
    def from_report(cls, item):
        if (
            not item
            or item.get("state") not in ("created", "exited")
            or item.get("project_status") != "present"
            or item.get("restore_incomplete")
        ):
            return None
        workspace, container, started = (
            item.get(key) for key in ("workspace_id", "container_id", "started_at")
        )
        project = item.get("project")
        if not _identity(workspace, container, started) or not isinstance(project, str):
            return None
        configured = item.get("configured_limits") or {}
        return cls(
            workspace,
            project,
            container,
            started,
            item["state"],
            tuple(configured.get(key) for key in _SAVED_REPORT_KEYS),
        )

    def matches_configured(self, configured):
        return self.configured == tuple(
            configured.get(key) for key in _SAVED_REPORT_KEYS
        )


def parse_saved_limits(values):
    """Blank fields leave limits alone; validate fixed sizes before review."""
    limits = {}
    page_size = os.sysconf("SC_PAGE_SIZE")
    for name, label, example in SAVED_FIELDS:
        raw = values.get(name, "")
        if type(raw) is not str or len(raw) > 40:
            raise SavedLimitError(f"Enter a valid {label} limit ({example}).")
        value = raw.strip()
        if not value:
            continue
        if name == "cpus":
            number = workspace_reset._millicores(value)
            valid = number is not None and number > 0
        elif name == "pids":
            number = int(value) if re.fullmatch(r"[0-9]{1,10}", value) else 0
            valid = 32 <= number <= 2**31 - 1
        else:
            number = workspace_reset.memory_bytes(value)
            valid = (
                number is not None
                and number >= (page_size if name == "memory" else 0)
                and number % page_size == 0
            )
        if not valid:
            raise SavedLimitError(f"Enter a valid {label} limit ({example}).")
        limits[name] = number
    if not limits:
        raise SavedLimitError("Enter at least one fixed limit to review.")
    return limits


@dataclass(frozen=True)
class LimitTarget:
    workspace: str
    container: str
    started_at: str
    cpu: int | None
    memory: int | None
    pids: int | None = None

    def same_run(self, item):
        return (
            item.get("state") == "running"
            and item.get("workspace_id") == self.workspace
            and item.get("container_id") == self.container
            and item.get("started_at") == self.started_at
        )

    @classmethod
    def from_report(cls, item, *, include_pids=False):
        if (
            not item
            or item.get("state") != "running"
            or item.get("project_status") != "present"
            or item.get("restore_incomplete")
        ):
            return None
        workspace, container, started = (
            item.get(key) for key in ("workspace_id", "container_id", "started_at")
        )
        if not _identity(workspace, container, started):
            return None
        limits = item.get("effective_limits") or {}
        pids = limits.get("pids") if include_pids else None
        return cls(
            workspace,
            container,
            started,
            _cpu_units(limits.get("cpu_cores")),
            _memory_bytes(limits.get("memory_bytes")),
            pids if type(pids) is int and 0 < pids < 2**31 else None,
        )


@dataclass(frozen=True)
class LimitDraft:
    target: LimitTarget
    cpu: int | None = None
    memory: int | None = None
    pids: int | None = None

    @property
    def pending(self):
        return self.cpu is not None or self.memory is not None or self.pids is not None

    def valid(self):
        if (
            type(self.target) is not LimitTarget
            or not _identity(
                self.target.workspace, self.target.container, self.target.started_at
            )
            or not self.pending
        ):
            return False
        for base, staged, step, maximum in (
            (self.target.cpu, self.cpu, CPU_STEP, MAX_CPU),
            (self.target.memory, self.memory, GIB, MAX_MEMORY),
        ):
            if base is not None and (type(base) is not int or not 0 < base <= maximum):
                return False
            if staged is not None and (
                type(staged) is not int
                or not step <= staged <= maximum
                or base is None
                or staged == base
                or (staged - base) % step
            ):
                return False
        return self.pids is None or (
            type(self.target.pids) is int
            and 0 < self.target.pids < 2**31
            and type(self.pids) is int
            and MIN_LIVE_PIDS <= self.pids <= MAX_LIVE_PIDS
            and self.pids != self.target.pids
        )

    def step(self, resource, direction):
        step, minimum, maximum = {
            "cpu": (CPU_STEP, CPU_STEP, MAX_CPU),
            "memory": (GIB, GIB, MAX_MEMORY),
            "pids": (PIDS_STEP, MIN_LIVE_PIDS, MAX_LIVE_PIDS),
        }[resource]
        base = getattr(self.target, resource)
        if base is None:
            return self
        current = getattr(self, resource)
        current = base if current is None else current
        candidate = current + step * direction
        if resource == "pids":
            bounded = max(minimum, min(maximum, candidate))
            # A clamped step may not line up with the observed baseline.
            reverting = (base - current) * direction > 0
            if reverting and (
                (candidate - base) * direction >= 0 or bounded == current
            ):
                return replace(self, pids=None)
            if (bounded - current) * direction <= 0:
                return self
            candidate = bounded
        if candidate == base:
            return replace(self, **{resource: None})
        if not minimum <= candidate <= maximum:
            return self
        return replace(self, **{resource: candidate})

    def captions(self):
        return (
            "" if self.cpu is None else f"[{cpu_text(self.cpu)}]",
            "" if self.memory is None else f"[{self.memory / GIB:.8g}]",
            "" if self.pids is None else f"[{self.pids}]",
        )

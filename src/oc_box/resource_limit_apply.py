"""Host-only, exact-resource compute limit updates through local Podman."""

from contextlib import contextmanager
from dataclasses import dataclass, field
from fractions import Fraction
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time

if __package__:
    from . import (
        entrypoint_migration,
        runtime_safeguard,
        status_report,
        tui_limits,
        workspace_podman,
        workspace_service,
    )
    from . import tui_limit_apply as verified
else:
    import entrypoint_migration
    import runtime_safeguard
    import status_report
    import tui_limit_apply as verified
    import tui_limits
    import workspace_podman
    import workspace_service


LimitError = tui_limits.LimitError
_check = verified._check
_require = verified._require
_HEX_ID = re.compile(r"[0-9a-f]{64}")
_RANGES = {
    "tasks": (32, 2**31 - 1),
    "cpu": (1, tui_limits.MAX_CPU // 100),
    "memory": (1, tui_limits.MAX_MEMORY),
    "swap": (0, tui_limits.MAX_MEMORY),
}
_OCI_LIMITS = {
    "cpu": {"quota": "CpuQuota", "period": "CpuPeriod"},
    "memory": {"limit": "Memory", "swap": "MemorySwap"},
    "pids": {"limit": "PidsLimit"},
}


class ReserveError(LimitError):
    """The interactive increase exceeded the verified shared budget."""

    def __init__(self):
        super().__init__("unsupported")


@dataclass
class _Dispatch:
    started: bool = False
    verified_noop: bool = False


@dataclass(frozen=True)
class ReviewedTarget:
    """Bind an interactive update to the registration and its action epoch."""

    record: verified.tui_storage.WorkspaceActionRecord
    container: str
    state: str
    started_at: str
    resource: str | None
    current: int | None
    stop_token: str | None
    dispatch: _Dispatch = field(default_factory=_Dispatch, compare=False)
    stopped_witness: str | None = None

    def verify_registration(self, box):
        _require(
            _check(
                "workspace-record",
                verified._workspace_record,
                box,
                self.record.row.workspace_id,
            )
            == self.record,
            "stale",
        )

    def verify_stop(self):
        _require(
            stop_observation(self.record.row.record_path, self.record.data)
            == self.stop_token,
            "stale",
        )

    @contextmanager
    def publication_gate(self, box):
        """Recheck at the registry rename, serialized with stop publication."""
        control = verified.workspace_control
        try:
            with control.retirement_gate(self.record.row.record_path, timeout=0):
                self.verify_registration(box)
                self.verify_stop()
                yield
        except control.ControlError:
            raise LimitError("busy") from None


def stop_observation(path, data):
    """Observe stop intent, including its absence for ordinary legacy V1."""
    control = verified.workspace_control
    version = data.get("opencode_version", "1.0.0")
    if verified.opencode_compat.major(version) != 2 and not os.path.lexists(
        path.with_name("control")
    ):
        return None
    try:
        token, uncertain = control.disposal_observation(path)
    except control.ControlError:
        raise LimitError("busy") from None
    _require(not uncertain, "busy")
    return token


def _requested(changes):
    _require(type(changes) is dict and 0 < len(changes) <= len(_RANGES))
    _require(changes.keys() <= _RANGES.keys())
    _require(
        all(
            type(value) is int and _RANGES[name][0] <= value <= _RANGES[name][1]
            for name, value in changes.items()
        )
    )
    return changes.copy()


def _limits(host):
    _require(type(host) is dict, "podman-limits")
    tasks, quota, period, memory, combined, nano = (
        host.get(key)
        for key in (
            "PidsLimit",
            "CpuQuota",
            "CpuPeriod",
            "Memory",
            "MemorySwap",
            "NanoCpus",
        )
    )
    _require(
        all(type(value) is int for value in (tasks, quota, period, memory, combined)),
        "podman-limits",
    )
    _require(
        -1 <= tasks < 2**31
        and -1 <= quota < 2**63
        and 0 <= period <= 1_000_000
        and (quota <= 0 or period > 0)
        and 0 <= memory < 2**63
        and (combined in (-1, 0) or 0 < memory <= combined < 2**63)
        # Native inspect derives NanoCpus from the quota at the default period.
        and (
            nano is None
            or type(nano) is int
            and nano in (0, quota * 10_000 if period == 100_000 and quota > 0 else 0)
        )
        and verified._supported_unified(host),
        "podman-limits",
    )
    return {
        "tasks": tasks or -1,
        "cpu": Fraction(quota * 1000, period) if quota > 0 else -1,
        "memory": memory or -1,
        "swap": -1 if combined in (-1, 0) else combined - memory,
    }


def _verify_kernel(cgroup, host, limits):
    _require(
        None not in (cgroup.cpu, cgroup.memory, cgroup.swap, cgroup.tasks),
        "cgroup-controllers",
    )
    quota, period = host["CpuQuota"], host["CpuPeriod"]
    _require(
        cgroup.cpu[0] == (quota if quota > 0 else -1)
        and period in (0, cgroup.cpu[1])
        and cgroup.memory == limits["memory"]
        and cgroup.swap == limits["swap"]
        and cgroup.tasks == limits["tasks"],
        "stale",
    )


def _registration(box, workspace, path, data):
    record = verified._workspace_record(box, workspace)
    if path is not None:
        _require(record.row.record_path == path and record.data == data, "stale")
        # The normal launcher owns the lifetime lock through registry publication.
        held = workspace_service.LIFECYCLE_LOCK.get()
        _require(held is not None and held[0] == path, "busy")
        pin = os.fstat(held[1].fileno())
        named = path.with_name("lock").lstat()
        _require(
            stat.S_ISREG(named.st_mode)
            and named.st_uid == os.geteuid()
            and named.st_nlink == 1
            and not named.st_mode & 0o022
            and verified._dir_stamp(pin) == verified._dir_stamp(named),
            "transition-lock",
        )
    guard = runtime_safeguard.load(box, record.row.record_path)
    if guard is not None:
        _require(guard.ready and guard.volume == record.row.home_volume, "stale")
    return record, guard


@dataclass(frozen=True)
class _Snapshot:
    ident: str
    generation: tuple
    host: dict
    limits: dict
    resources: dict | None = None
    cgroup: verified._Live | None = None


def _persisted_resources(engine, record, ident, host):
    # A stopped inspect can still read the last runtime spec from disk. Podman's
    # public generate-spec command uses ConfigToSpec/ConfigWithNetworks instead;
    # resource_limits comes from the persisted OCI resource specification.
    generated = workspace_podman._json(
        engine._run(
            ("generate", "spec", "--compact", "--name=false", "--", ident),
            verified._META_BYTES,
        )
    )
    resources = generated["resource_limits"]
    labels = generated["labels"]
    _require(
        type(resources) is dict
        and generated["name"] == record.row.container
        and type(labels) is dict
        and labels.get(status_report.LABEL) == record.row.workspace_id
        and generated.get("pod", "") == "",
        "podman-limits",
    )
    unified = resources.get("unified", {})
    _require(
        type(unified) is dict
        and all(type(value) is str for value in unified.values())
        and generated.get("unified", unified) == unified,
        "podman-limits",
    )
    projected = {**host, "CgroupConf": unified}
    projected.pop("NanoCpus", None)
    for group, fields in _OCI_LIMITS.items():
        section = resources.get(group, {})
        _require(type(section) is dict, "podman-limits")
        for field, key in fields.items():
            projected[key] = section.get(field, 0)
    return projected, resources


def _normalized_resources(resources, limits):
    if resources is None or limits["swap"] != -1:
        return resources
    normalized = resources.copy()
    memory = normalized.pop("memory", {}).copy()
    memory.pop("swap", None)
    if memory:
        normalized["memory"] = memory
    return normalized


def _planned_resources(before, planned):
    if before.resources is None:
        return None
    expected = before.resources.copy()
    for group, fields in _OCI_LIMITS.items():
        updates = {
            field: planned[key]
            for field, key in fields.items()
            if planned[key] != before.host[key]
        }
        if updates:
            expected[group] = {**expected.get(group, {}), **updates}
    return expected


def _digest(value):
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(encoded.encode()).hexdigest()


def _snapshot(engine, box, record, guard, scope, container, started_at):
    info = verified._owned_container(engine, record)
    ident, state = info["Id"], info["State"]
    _require(
        type(ident) is str
        and _HEX_ID.fullmatch(ident) is not None
        and container in (None, ident)
        and (guard is None or guard.container == ident),
        "stale",
    )
    host = info["HostConfig"].copy()
    resources = None
    cgroup = None
    if started_at is not None:
        _require(
            entrypoint_migration.running_replacement(info)
            and state["StartedAt"] == started_at,
            "stale",
        )
    else:
        _require(
            entrypoint_migration._stopped(info, ("created", "exited"))
            # Podman omits ConmonPid when its native value is zero.
            and type(state.get("ConmonPid", 0)) is int
            and info.get("Pod") in (None, "")
            and host.get("AutoRemove", False) is False
            and host["RestartPolicy"]["Name"] in ("", "no", "none")
            and all(
                tui_limits._identity(record.row.workspace_id, ident, state.get(field))
                for field in ("StartedAt", "FinishedAt")
            ),
            "stale",
        )
        host, resources = _check(
            "podman-limits", _persisted_resources, engine, record, ident, host
        )
        _require(verified._owned_container(engine, record) == info, "stale")
    volume = verified._owned_volume(engine, box, record, info)
    mount = volume["Mountpoint"]
    _require(
        volume.get("Scope") == "local"
        and volume.get("Options") in (None, {})
        and mount == str(Path(scope[2]) / record.row.home_volume / "_data"),
        "stale",
    )
    with workspace_podman._path_fd(mount, os.geteuid(), directory=True) as (
        fd,
        metadata,
    ):
        _require(metadata.st_uid == os.geteuid(), "stale")
        home = workspace_podman._stamp(fd, metadata, directory=True)
    if started_at is not None:
        cgroup = _check(
            "cgroup-access",
            verified._cgroup,
            state["Pid"],
            state.get("CgroupPath"),
            ident,
            tasks=True,
        )
        generation = (started_at, cgroup.identity, home)
    else:
        generation = (state["Status"], state["StartedAt"], state["FinishedAt"], home)
    limits = _limits(host)
    if cgroup is not None:
        _verify_kernel(cgroup, host, limits)
    # Keep one semantic encoding for an unlimited swap-only allowance. On the
    # live path the kernel had to agree before normalizing the native value.
    host.pop("NanoCpus", None)
    if limits["swap"] == -1:
        host["MemorySwap"] = -1
    return _Snapshot(
        ident,
        generation,
        host,
        limits,
        _normalized_resources(resources, limits),
        cgroup,
    )


def _plan(before, changes):
    host = before.host.copy()
    flags = []
    if "tasks" in changes:
        host["PidsLimit"] = changes["tasks"]
        flags.append(f"--pids-limit={host['PidsLimit']}")
    if "cpu" in changes:
        # A CFS quota must be at least one millisecond. Use the supported
        # one-second period to represent smaller fractions of a CPU exactly.
        period = tui_limits.CPU_UNIT if changes["cpu"] >= 10 else 1_000_000
        quota = changes["cpu"] * (period // 1000)
        host.update(CpuPeriod=period, CpuQuota=quota)
        flags.extend((f"--cpu-period={period}", f"--cpu-quota={quota}"))
    if "memory" in changes:
        host["Memory"] = changes["memory"]
        flags.append(f"--memory={host['Memory']}")
    if "swap" in changes or "memory" in changes:
        # Podman takes a combined ceiling. Keep the existing swap-only allowance
        # explicit on every RAM edit, including zero and unlimited allowances.
        memory, swap = host["Memory"], changes.get("swap", before.limits["swap"])
        _require(0 < memory and memory + swap < 2**53, "podman-limits")
        host["MemorySwap"] = -1 if swap == -1 else memory + swap
        if "memory" not in changes:
            flags.append(f"--memory={memory}")
        flags.append(f"--memory-swap={host['MemorySwap']}")
    return tuple(flags), host


def _binding(engine, scope, before):
    evidence = (scope, tuple(pin.stamp for pin in engine.roots), before.generation)
    return {"container": before.ident, "binding": _digest(evidence)}


def _apply(
    box,
    workspace,
    changes,
    *,
    container=None,
    started_at=None,
    path=None,
    data=None,
    expected=None,
    expected_cgroup=None,
    admit=None,
    dispatch=None,
    prepare=None,
    reviewed=None,
    admit_cgroup=None,
    preview=False,
):
    attempted = False
    try:
        deadline = time.monotonic() + verified._SECONDS

        def registration():
            current = _check(
                "workspace-record", _registration, box, workspace, path, data
            )
            if reviewed is not None:
                record, guard = current
                _require(record == reviewed.record, "stale")
                _require(
                    guard is None
                    and runtime_safeguard.current() is None
                    and not entrypoint_migration.durable_registry(record.data)
                )
            return current

        original = registration()
        record, guard = original

        def verify_stop():
            if reviewed is not None:
                reviewed.verify_stop()

        verify_stop()
        with (
            verified._engine(box, deadline) as (engine, scope),
            verified._admission(record, include_v1_control=True) as allowed,
            verified._serialize(record) as lock_current,
        ):

            def recheck():
                _require(registration() == original, "stale")
                _require(_check("engine-info", engine.scope) == scope, "engine-scope")
                allowed()
                lock_current()
                verify_stop()

            def snapshot():
                return _check(
                    "container-witness",
                    _snapshot,
                    engine,
                    box,
                    record,
                    guard,
                    scope,
                    container if reviewed is None else reviewed.container,
                    started_at,
                )

            recheck()
            before = snapshot()
            if reviewed is not None:
                # The stopped path additionally requires the exact reviewed
                # state and start rather than accepting any verified stopped run.
                if reviewed.resource is not None:
                    _require(
                        before.limits[reviewed.resource] == reviewed.current,
                        "stale",
                    )
                _require(
                    started_at == reviewed.started_at and reviewed.state == "running"
                    if started_at is not None
                    else before.generation[:2] == (reviewed.state, reviewed.started_at),
                    "stale",
                )
            same = all(before.limits[name] == value for name, value in changes.items())
            manual_stopped = (
                path is not None and reviewed is not None and reviewed.resource is None
            )
            if manual_stopped:
                witness = _digest(
                    (_binding(engine, scope, before), before.host, before.resources)
                )
                if preview:
                    if not same:
                        _plan(before, changes)
                    recheck()
                    return witness
                _require(witness == reviewed.stopped_witness, "stale")
            if path is None:
                _require(
                    expected_cgroup is None
                    or (
                        before.cgroup is not None
                        and before.cgroup.identity == expected_cgroup
                    ),
                    "stale",
                )
                _require(
                    expected is None
                    or all(
                        before.limits[name] == value for name, value in expected.items()
                    ),
                    "stale",
                )
                if "cpu" in changes:
                    _require(before.cgroup.permits_cpu(changes["cpu"]), "subgroup-cpu")
            elif expected is not None:
                _require(
                    all(
                        expected[key] == value
                        for key, value in _binding(engine, scope, before).items()
                    ),
                    "stale",
                )
                _require(
                    same
                    and _digest((before.host, before.resources)) == expected["post"],
                    "unverified",
                )
            if same and not manual_stopped:
                allowed()
                lock_current()
                return {name: int(before.limits[name]) for name in changes}
            flags, planned = ((), before.host) if same else _plan(before, changes)
            # Bind every saved/observed resource, including those absent from
            # HostConfig, to the planned after-state before journaling.
            post = _digest((planned, _planned_resources(before, planned)))
            if prepare is not None:
                prepare({**_binding(engine, scope, before), "post": post})
            if admit is not None:
                admit()
            if admit_cgroup is not None:
                admit_cgroup(before.cgroup.identity)
            recheck()
            _require(snapshot() == before, "stale")
            if dispatch is not None:
                dispatch()
            allowed()
            lock_current()
            verify_stop()
            if same:
                # Settings may save limits already persisted by a prior live
                # adjustment. Fence registry publication without a native write.
                reviewed.dispatch.verified_noop = True
                return {name: int(before.limits[name]) for name in changes}
            # A competing external Podman user still need not honor oc-box's
            # locks. Bind dispatch to the full ID and treat failed readback as
            # uncertain; never retry inside this pass.
            if reviewed is not None:
                reviewed.dispatch.started = True
            attempted = True
            engine.update(before.ident, flags)
            after = snapshot()
            _require(
                after.ident == before.ident
                and after.generation == before.generation
                and (
                    before.cgroup is None
                    or "cpu" in changes
                    or after.cgroup.scope_cpu == before.cgroup.scope_cpu
                )
                and _digest((after.host, after.resources)) == post
                and all(after.limits[name] == value for name, value in changes.items())
            )
            recheck()
            return {name: int(after.limits[name]) for name in changes}
    except KeyboardInterrupt:
        if not attempted:
            raise
        raise LimitError("unverified") from None
    except Exception as error:
        if not attempted and isinstance(error, LimitError):
            raise error from None
        raise LimitError("unverified" if attempted else "unsupported") from None


def live(
    box,
    workspace_id: str,
    container: str,
    started_at: str,
    changes: dict[str, int],
    *,
    expected: dict[str, int] | None = None,
    expected_cgroup: tuple | None = None,
    admit=None,
    dispatch=None,
    reviewed: ReviewedTarget | None = None,
    admit_cgroup=None,
) -> dict[str, int]:
    """Verify live updates to one generation; CPU is millicores and swap is swap-only.

    Check supplied old limits (-1 denotes unlimited) and the sampled cgroup
    identity when supplied. The automation
    caller supplies its trusted policy/capacity recheck as ``admit()``. After
    this callback the actuator verifies the full snapshot again, then calls
    ``dispatch()`` for the caller's final owning-policy and stop checks. Both
    callbacks run inside the gates and raise to abort. ``LimitError`` reason
    ``unverified`` means a dispatch may already have changed limits. An
    interactive review pins the registration, old limit and stop observation;
    ``admit_cgroup(identity)`` checks capacity for the verified live cgroup.
    """
    _require(tui_limits._identity(workspace_id, container, started_at))
    _require(reviewed is None or reviewed.resource is not None)
    changes = _requested(changes)
    page_size = os.sysconf("SC_PAGE_SIZE")
    _require(all(changes.get(name, 0) % page_size == 0 for name in ("memory", "swap")))
    if expected is not None:
        _require(
            type(expected) is dict
            and expected.keys() <= _RANGES.keys()
            and all(
                type(value) is int and -1 <= value < 2**63
                for value in expected.values()
            )
        )
        expected = expected.copy()
    return _apply(
        box,
        workspace_id,
        changes,
        container=container,
        started_at=started_at,
        expected=expected,
        expected_cgroup=expected_cgroup,
        admit=admit,
        dispatch=dispatch,
        reviewed=reviewed,
        admit_cgroup=admit_cgroup,
    )


def offline(
    box,
    path,
    data,
    changes: dict[str, int],
    *,
    expected=None,
    prepare=None,
    reviewed: ReviewedTarget | None = None,
    preview=False,
) -> dict[str, int] | str:
    """Verify persisted engine limits under the caller's lifetime workspace lock.

    ``prepare(witness)`` may durably record intent in a separate sidecar before
    dispatch. It receives a private JSON-safe binding to the exact stopped
    resource and expected limits, and is skipped for an already verified no-op.
    ``expected`` verifies the same binding and full planned after-state on an
    explicit retry; it never dispatches an update. The caller publishes registry
    changes only after the verified result. ``LimitError.reason`` is a fixed
    category; ``unverified`` means a dispatch may already have changed limits.
    An interactive review additionally requires the exact stopped generation,
    prior persisted cap and stop observation before preparing intent.
    The explicit Settings preview returns a fingerprint of the whole persisted
    snapshot. A confirmed Settings update must match that fingerprint.
    """
    _require(type(data) is dict and type(data.get("id")) is str)
    _require(isinstance(path, (str, Path)))
    if preview:
        _require(
            reviewed is not None
            and reviewed.resource is None
            and expected is None
            and prepare is None
        )
    changes = _requested(changes)
    page_size = os.sysconf("SC_PAGE_SIZE")
    _require(all(changes.get(name, 0) % page_size == 0 for name in ("memory", "swap")))
    if expected is not None:
        _require(
            type(expected) is dict
            and set(expected) == {"container", "binding", "post"}
            and all(
                type(value) is str and _HEX_ID.fullmatch(value)
                for value in expected.values()
            )
        )
        expected = expected.copy()
    return _apply(
        box,
        data["id"],
        changes,
        path=Path(path),
        data=data.copy(),
        expected=expected,
        prepare=prepare,
        reviewed=reviewed,
        preview=preview,
    )

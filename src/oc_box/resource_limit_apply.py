"""Host-only, exact-resource compute limit updates through local Podman."""

from dataclasses import dataclass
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
        tui_limits,
        workspace_podman,
        workspace_service,
    )
    from . import tui_limit_apply as verified
else:
    import entrypoint_migration
    import runtime_safeguard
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
_OVERRIDES = frozenset(("pids.max", "cpu.max", "memory.max", "memory.swap.max"))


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
    unified = host.get("CgroupConf")
    _require(
        -1 <= tasks < 2**31
        and -1 <= quota < 2**63
        and 0 <= period <= 1_000_000
        and (quota <= 0 or period > 0)
        and 0 <= memory < 2**63
        and (combined in (-1, 0) or 0 < memory <= combined < 2**63)
        and (nano is None or type(nano) is int and nano == 0)
        and (
            unified is None
            or type(unified) is dict
            and not _OVERRIDES.intersection(unified)
        ),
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


def _require_saved_inspect(info, scope):
    # Podman inspect can source HostConfig from the generated OCI spec, even
    # after the container exits. That file is not the persisted engine config
    # rewritten by a stopped update. Never accept it as persistence evidence.
    generated = info.get("OCIConfigPath", "")
    if generated == "":
        return
    _require(type(generated) is str and len(generated) <= 4096, "podman-limits")
    spec = Path(generated)
    _require(
        str(spec) == generated
        and ".." not in spec.parts
        and spec.name == "config.json"
        and str(spec.parent) == info.get("StaticDir")
        and spec.parent.is_relative_to(Path(scope[0])),
        "podman-limits",
    )
    with workspace_podman._path_fd(str(spec.parent), os.geteuid(), directory=True) as (
        fd,
        _,
    ):
        try:
            os.stat(spec.name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            return
    raise LimitError("podman-limits")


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
    host = info["HostConfig"]
    limits = _limits(host)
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
        _require_saved_inspect(info, scope)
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
        _verify_kernel(cgroup, host, limits)
        generation = (started_at, cgroup.identity, home)
    else:
        generation = (state["Status"], state["StartedAt"], state["FinishedAt"], home)
    return _Snapshot(ident, generation, host, limits)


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
        flags.append(f"--memory-swap={host['MemorySwap']}")
    return tuple(flags), host


def _binding(engine, scope, before):
    evidence = (scope, tuple(pin.stamp for pin in engine.roots), before.generation)
    encoded = json.dumps(
        evidence, sort_keys=True, separators=(",", ":"), allow_nan=False
    )
    return {
        "container": before.ident,
        "binding": hashlib.sha256(encoded.encode()).hexdigest(),
    }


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
    admit=None,
    prepare=None,
):
    attempted = False
    try:
        deadline = time.monotonic() + verified._SECONDS

        def registration():
            return _check("workspace-record", _registration, box, workspace, path, data)

        original = registration()
        record, guard = original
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

            def snapshot():
                return _check(
                    "container-witness",
                    _snapshot,
                    engine,
                    box,
                    record,
                    guard,
                    scope,
                    container,
                    started_at,
                )

            recheck()
            before = snapshot()
            same = all(before.limits[name] == value for name, value in changes.items())
            witness = None
            if path is None:
                _require(
                    expected is None
                    or all(
                        before.limits[name] == value for name, value in expected.items()
                    ),
                    "stale",
                )
            elif expected is not None or prepare is not None:
                witness = _binding(engine, scope, before)
                _require(expected is None or expected == witness, "stale")
            if same:
                allowed()
                lock_current()
                return {name: int(before.limits[name]) for name in changes}
            flags, planned = _plan(before, changes)
            if prepare is not None and witness is not None:
                prepare(witness)
                recheck()
                _require(snapshot() == before, "stale")
            if admit is not None:
                admit()
            allowed()
            lock_current()
            # A competing external Podman user still need not honor oc-box's
            # locks. Bind dispatch to the full ID and treat failed readback as
            # uncertain; never retry inside this pass.
            attempted = True
            engine.update(before.ident, flags)
            after = snapshot()
            _require(
                after.ident == before.ident
                and after.generation == before.generation
                and after.host == planned
                and all(after.limits[name] == value for name, value in changes.items())
            )
            recheck()
            return {name: int(after.limits[name]) for name in changes}
    except KeyboardInterrupt:
        if not attempted:
            raise
        raise LimitError("unverified") from None
    except Exception as error:
        reason = error.reason if isinstance(error, LimitError) else "unsupported"
        raise LimitError("unverified" if attempted else reason) from None


def live(
    box,
    workspace_id: str,
    container: str,
    started_at: str,
    changes: dict[str, int],
    *,
    expected: dict[str, int] | None = None,
    admit=None,
) -> dict[str, int]:
    """Verify live updates to one generation; CPU is millicores and swap is swap-only.

    Check supplied old limits exactly (-1 denotes unlimited). The automation
    caller supplies its trusted policy/capacity recheck as ``admit()``; it runs
    inside both gates just before a mutation and raises to abort. Raises
    ``LimitError``; ``unverified`` means a dispatch may already have changed limits.
    """
    _require(tui_limits._identity(workspace_id, container, started_at))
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
        admit=admit,
    )


def offline(
    box, path, data, changes: dict[str, int], *, expected=None, prepare=None
) -> dict[str, int]:
    """Verify persisted engine limits under the caller's lifetime workspace lock.

    ``prepare(witness)`` may durably record intent in a separate sidecar before
    dispatch. It receives a private JSON-safe binding to the exact stopped
    resource and is skipped for an already verified no-op. ``expected`` requires
    the same binding on an explicit retry. The caller publishes registry changes
    only after the verified result. ``LimitError.reason`` is a fixed category;
    ``unverified`` means a dispatch may already have changed limits.
    """
    _require(type(data) is dict and type(data.get("id")) is str)
    _require(isinstance(path, (str, Path)))
    changes = _requested(changes)
    if expected is not None:
        _require(
            type(expected) is dict
            and set(expected) == {"container", "binding"}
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
    )

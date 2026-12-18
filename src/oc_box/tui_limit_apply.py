"""One bounded local Podman update for a reviewed running container."""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from fractions import Fraction
import os
from pathlib import Path
import re
import shutil
import time

if __package__:
    from . import (
        entrypoint_migration,
        opencode_compat,
        resource_monitor,
        resource_sampler,
        runtime_safeguard,
        status_report,
        tui_limits,
        tui_storage,
        workspace_control,
        workspace_podman,
        workspace_preferences,
    )
else:
    import entrypoint_migration
    import opencode_compat
    import resource_monitor
    import resource_sampler
    import runtime_safeguard
    import status_report
    import tui_limits
    import tui_storage
    import workspace_control
    import workspace_podman
    import workspace_preferences


_SYSTEM_PATH = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
_XDG_SEARCH_DIRS = ("XDG_CONFIG_DIRS", "XDG_DATA_DIRS")
_SCOPE_KEYS = ("graphRoot", "runRoot", "volumePath")
_CGROUP_ROOT = "/sys/fs/cgroup"
_RESOURCE_OVERRIDES = frozenset(
    ("pids.max", "cpu.max", "memory.max", "memory.swap.max")
)
_META_BYTES = 1024 * 1024
_SECONDS = 24


def _require(condition, reason="unsupported"):
    if not condition:
        raise tui_limits.LimitError(reason)


def _check(reason, function, *args, **kwargs):
    """Local diagnostics may identify the failed check, never its raw inputs."""
    try:
        return function(*args, **kwargs)
    except tui_limits.LimitError as exc:
        if exc.reason != "unsupported":
            raise
    except Exception:
        pass
    raise tui_limits.LimitError(reason) from None


def _dir_stamp(info):
    return info.st_dev, info.st_ino


class _Engine:
    def __init__(self, executable, environment, deadline):
        self.executable, self.environment, self.deadline = (
            executable,
            environment,
            deadline,
        )
        self.flags = ("--remote=false",)
        self.roots = ()

    def _run(self, args, limit):
        self.executable.recheck()
        for root in self.roots:
            root.recheck()
        code, result = workspace_podman._capture_pinned(
            self.executable,
            (*self.flags, *args),
            self.environment,
            self.deadline,
            limit,
            detach_terminal=True,
        )
        self.executable.recheck()
        _require(code == 0)
        return result

    def scope(self):
        info = workspace_podman._json(
            self._run(("info", "--format", "json"), _META_BYTES)
        )
        host, store = info["host"], info["store"]
        _require(
            host["serviceIsRemote"] is False
            and host["security"]["rootless"] is True
            and host["cgroupVersion"] == "v2"
            and store.get("transientStore", False) is False
            and store.get("graphDriverName") in ("overlay", "vfs", "btrfs"),
            "engine-capabilities",
        )
        return (
            *[store[key] for key in _SCOPE_KEYS],
            store["graphDriverName"],
            store.get("graphOptions"),
            store.get("configFile"),
        )

    def inspect(self, kind, selector):
        rows = workspace_podman._json(
            self._run((kind, "inspect", "--", selector), _META_BYTES)
        )
        _require(type(rows) is list and len(rows) == 1 and type(rows[0]) is dict)
        return rows[0]

    def update(self, ident, flags):
        # Only the validated caller supplies these flags and an exact full ID.
        self._run(("update", *flags, "--", ident), 4096)


def _local_environment(box):
    policy = workspace_podman
    _require(
        not (os.environ.keys() & policy._ROUTING_NAMES.difference(_XDG_SEARCH_DIRS))
        and not any(key.startswith(policy._ROUTING_PREFIXES) for key in os.environ),
        "engine-selectors",
    )
    environment = box.maintenance_host_env()
    # Keep ordinary desktop search paths in every command on this engine.
    # Removing them could silently change which local configuration is used.
    # Other selectors remain refused, and the exact running container is
    # independently verified on the engine opened with this environment.
    for name in _XDG_SEARCH_DIRS:
        if name in os.environ:
            value = os.environ[name]
            _require(
                len(value) <= 16_384
                and value.isprintable()
                and all(
                    not component or component.startswith("/")
                    for component in value.split(":")
                ),
                "engine-selectors",
            )
            environment[name] = value
    return environment


@contextmanager
def _engine(box, deadline):
    policy = workspace_podman
    uid = _check("host-scope", policy._host_uid, os.environ)
    environment = _local_environment(box)
    path = shutil.which("podman", path=environment.get("PATH", _SYSTEM_PATH))
    _require(path is not None, "engine-binary")
    path = str(_check("engine-binary", Path(path).resolve, strict=True))
    environment = {**environment, "PATH": _SYSTEM_PATH, "LC_ALL": "C"}
    with ExitStack() as stack:
        binary = _check(
            "engine-binary", policy._pin, stack, path, uid, owner=0, directory=False
        )
        _require(
            binary.stamp[4] & 0o111
            and not binary.stamp[4] & 0o6000
            and _check("engine-binary", policy._read_pin, binary, 4) == b"\x7fELF",
            "engine-binary",
        )
        engine = _Engine(binary, environment, deadline)
        scope = _check("engine-info", engine.scope)
        engine.roots = tuple(
            _check(category, policy._pin, stack, entry, uid, owner=uid, directory=True)
            for category, entry in zip(
                ("graph-root", "run-root", "volume-root"), scope[:3], strict=True
            )
        )
        # Passing --root/--storage-driver would clear native graph driver
        # options. Keep the same effective config throughout this operation.
        _require(_check("engine-info", engine.scope) == scope, "engine-scope")
        yield engine, scope


def _workspace_record(box, workspace):
    record = tui_storage.read_workspace_action(box, workspace)
    _require(
        record.project_condition == "present"
        and record.data.get("ready") is True
        and not record.data.get("restore_incomplete")
        and not entrypoint_migration.in_progress(record.data),
        "stale",
    )
    return record


def _registration(box, target):
    record = _workspace_record(box, target.workspace)
    guard = runtime_safeguard.load(box, record.row.record_path)
    if guard is not None:
        _require(
            guard.container == target.container
            and guard.volume == record.row.home_volume,
            "stale",
        )
    return record, guard


@contextmanager
def _serialize(record):
    try:
        with workspace_control.live_limit_gate(
            record.row.record_path, timeout=0
        ) as check:
            yield check
    except workspace_control.ControlError as error:
        raise tui_limits.LimitError(
            "busy" if error.category == "control-timeout" else "transition-lock"
        ) from None


@contextmanager
def _admission(record, *, include_v1_control=False):
    path = record.row.record_path
    version = record.data.get("opencode_version", "1.0.0")
    if opencode_compat.major(version) != 2 and not (
        include_v1_control and os.path.lexists(path.with_name("control"))
    ):
        yield lambda: None
        return
    try:
        token, uncertain = workspace_control.disposal_observation(path)
        _require(not uncertain, "busy")
        with workspace_control.admission(path, timeout=0):

            def recheck():
                _require(workspace_control.unchanged(path, token), "stale")

            recheck()
            yield recheck
    except workspace_control.ControlError:
        raise tui_limits.LimitError("busy") from None


def _read(fd, filename, *, optional=False):
    name = filename.encode("ascii")
    if optional and not resource_sampler._exists(fd, name):
        return None
    return resource_sampler._read(fd, name).decode("ascii")


def _positive_number(raw, *, maximum=2**63 - 1):
    _require(re.fullmatch(r"[0-9]{1,19}", raw) is not None)
    number = int(raw)
    _require(number <= maximum)
    return number


def _ceiling(fd, name):
    value = _read(fd, name, optional=True)
    if value is None:
        return None
    return -1 if value == "max" else _positive_number(value)


@dataclass(frozen=True)
class _Live:
    identity: tuple
    cpu: tuple | None
    memory: int | None
    swap: int | None
    tasks: int | None = None
    scope_cpu: tuple | None = None
    subgroup_cpu: bool = False
    tasks_current: int | None = field(default=None, compare=False)

    def cpu_units(self):
        if self.cpu is None:
            return None
        quota, period = self.cpu
        return tui_limits._cpu_units(quota / period)

    def permits_cpu(self, millicores):
        return self.scope_cpu is None or (
            millicores >= 10 and (self.subgroup_cpu or millicores % 10 == 0)
        )


def _cpu_ceiling(directory):
    cpu = _read(directory, "cpu.max", optional=True)
    if cpu is None:
        return None
    quota, period = cpu.split(" ")
    period = _positive_number(period)
    _require(period > 0)
    return (-1 if quota == "max" else _positive_number(quota), period)


def _cgroup(pid, path, ident, *, tasks=False, task_usage=False):
    encoded, parts = _check(
        "cgroup-path", resource_sampler._scope_parts, ident, pid, path
    )
    with ExitStack() as stack:
        binding = resource_sampler._pin(stack, ident, pid, encoded, parts)
        directory = binding.directories[0]
        member = directory if binding.subgroup is None else binding.subgroup
        member_path = path if binding.subgroup is None else path + "/container"
        # Preserve the write-side ownership and permissions checks in addition
        # to the shared kernel mount, scope and process membership proof.
        with workspace_podman._path_fd(
            f"{_CGROUP_ROOT}{member_path}", os.geteuid(), directory=True
        ) as (_, info):
            _require(_dir_stamp(info) == _dir_stamp(os.fstat(member)), "stale")
        cpu = scope_cpu = _cpu_ceiling(directory)
        memory = _ceiling(directory, "memory.max")
        swap = _ceiling(directory, "memory.swap.max")
        pids = (
            _ceiling(directory, "pids.max")
            if tasks or binding.subgroup is not None
            else None
        )
        used = _read(directory, "pids.current", optional=True) if task_usage else None
        subgroup_cpu = resource_sampler._subgroup_controller(binding, b"cpu.max")
        if subgroup_cpu:
            cpu = _cpu_ceiling(binding.subgroup)
            _require(
                resource_sampler._cpu_scope_matches(scope_cpu, cpu), "subgroup-limit"
            )
        if binding.subgroup is not None:
            for name, value in (
                ("memory.max", memory),
                ("memory.swap.max", swap),
                ("pids.max", pids),
            ):
                if resource_sampler._subgroup_controller(binding, name.encode("ascii")):
                    _require(
                        value is not None and _ceiling(binding.subgroup, name) == value,
                        "subgroup-limit",
                    )
        result = _Live(
            (pid, binding.identity[1], path, tuple(binding.identity[2:])),
            cpu,
            memory,
            swap,
            pids,
            scope_cpu if binding.subgroup is not None else None,
            subgroup_cpu,
            _positive_number(used) if used is not None else None,
        )
        _require(
            resource_sampler._pin(stack, ident, pid, encoded, parts).identity
            == binding.identity,
            "stale",
        )
        return result


def _supported_unified(host):
    unified = host.get("CgroupConf")
    return unified is None or (
        type(unified) is dict and not _RESOURCE_OVERRIDES.intersection(unified)
    )


def _configured_limits(live, limits):
    """Podman re-applies the full resource spec, not just flags in this call."""
    quota, period, memory, combined = (
        limits.get(key) for key in ("CpuQuota", "CpuPeriod", "Memory", "MemorySwap")
    )
    _require(
        all(type(value) is int for value in (quota, period, memory, combined))
        and _supported_unified(limits),
        "podman-limits",
    )
    _require(
        live.cpu is not None and live.memory is not None and live.swap is not None,
        "cgroup-controllers",
    )
    observed_cpu = status_report.observed_cpu_limit(limits)
    if quota > 0:
        cpu = tui_limits._cpu_units(observed_cpu)
        _require(
            cpu is not None and live.cpu == (quota, period) and live.cpu_units() == cpu,
            "stale",
        )
    else:
        _require(
            quota in (0, -1)
            and observed_cpu == 0
            and live.cpu[0] == -1
            and period in (0, live.cpu[1]),
            "stale",
        )
        cpu = None
    _require(memory >= 0 and live.memory == (memory or -1), "stale")
    if combined in (-1, 0):
        _require(live.swap == -1, "stale")
    else:
        _require(combined >= memory and live.swap == combined - memory, "stale")
    if live.scope_cpu is not None or live.tasks is not None:
        pids = limits.get("PidsLimit")
        _require(type(pids) is int and live.tasks == (pids or -1), "stale")
    return cpu, tui_limits._memory_bytes(memory), combined


def _owned_container(engine, record):
    info = _check(
        "container-inspect", engine.inspect, "container", record.row.container
    )
    _require(
        info["Name"] == record.row.container
        and info["Config"]["Labels"][status_report.LABEL] == record.row.workspace_id,
        "stale",
    )
    return info


def _owned_volume(engine, box, record, info):
    data = record.data
    mounts = info["Mounts"]
    project, home = box.container_project(data), data["home"]
    project_mounts, home_mounts = (
        [mount for mount in mounts if mount.get("Destination") == dest]
        for dest in (project, home)
    )
    _require(
        project != home
        and len(project_mounts) == len(home_mounts) == 1
        and project_mounts[0].get("Type") == "bind"
        and project_mounts[0].get("Source") == data["project"]
        and home_mounts[0].get("Type") == "volume"
        and home_mounts[0].get("Name") == record.row.home_volume,
        "stale",
    )
    volume = _check("volume-inspect", engine.inspect, "volume", record.row.home_volume)
    _require(
        volume["Name"] == record.row.home_volume
        and volume["Driver"] == "local"
        and volume["Labels"][status_report.LABEL] == record.row.workspace_id
        and type(volume["Mountpoint"]) is str
        and volume["Mountpoint"].startswith("/")
        and volume["Mountpoint"] == home_mounts[0].get("Source"),
        "stale",
    )
    return volume


def _snapshot(engine, box, record, target, *, tasks=False):
    info = _owned_container(engine, record)
    _require(
        info["Id"] == target.container
        and entrypoint_migration.running_replacement(info)
        and info["State"]["StartedAt"] == target.started_at,
        "stale",
    )
    _owned_volume(engine, box, record, info)
    state = info["State"]
    live = _check(
        "cgroup-access",
        _cgroup,
        state["Pid"],
        state.get("CgroupPath"),
        target.container,
        **({"tasks": True, "task_usage": True} if tasks else {}),
    )
    return live, *_configured_limits(live, info["HostConfig"])


def apply(box, draft, *, read_only, demo, deadline=None, check=None):
    """Validate, dispatch once, and verify both Podman and the live cgroup."""
    _require(read_only is False and demo is False)
    _require(type(draft) is tui_limits.LimitDraft and draft.valid())
    target = draft.target
    latest = time.monotonic() + _SECONDS
    deadline = latest if deadline is None else min(deadline, latest)
    attempted = False

    def caller_current():
        _require(time.monotonic() < deadline, "busy")
        if check is not None:
            check()

    def verify_task_decrease(live):
        if draft.pids is not None and draft.pids < target.pids:
            _require(live.tasks_current is not None, "cgroup-controllers")
            _require(draft.pids > live.tasks_current, "tasks-in-use")

    try:
        caller_current()
        original = _check("workspace-record", _registration, box, target)
        record, _ = original
        path = record.row.record_path
        name = resource_monitor.manual_intent_name(target.container, target.started_at)
        with resource_monitor._budget(path) as admitted:
            _require(admitted, "busy")
            with (
                _engine(box, deadline) as (engine, scope),
                _admission(record) as allowed,
                _serialize(record) as lock_current,
                workspace_preferences._OwnedIntent(
                    box, path, target.workspace, name
                ) as intent,
            ):
                _require(
                    not resource_monitor.manual_update_pending(
                        path, target.container, target.started_at
                    ),
                    "pending",
                )

                def snapshot():
                    return _check(
                        "container-witness",
                        _snapshot,
                        engine,
                        box,
                        record,
                        target,
                        **({"tasks": True} if draft.pids is not None else {}),
                    )

                before, cpu, memory, combined = snapshot()
                _require((cpu, memory) == (target.cpu, target.memory), "stale")
                if draft.cpu is not None:
                    _require(
                        before.permits_cpu(Fraction(draft.cpu, 100)), "subgroup-cpu"
                    )
                flags = []
                if draft.pids is not None:
                    _require(before.tasks == target.pids, "stale")
                    verify_task_decrease(before)
                    flags.append(f"--pids-limit={draft.pids}")
                if draft.cpu is not None:
                    flags.extend(
                        (
                            f"--cpu-period={tui_limits.CPU_UNIT}",
                            f"--cpu-quota={draft.cpu}",
                        )
                    )
                expected_combined = combined
                if draft.memory is not None:
                    _require(before.memory == memory, "stale")
                    _require(before.swap is not None)
                    # Preserve the live *swap-only* allowance. Podman's option
                    # takes RAM + swap and may otherwise set twice the new RAM.
                    if before.swap == -1:
                        _require(combined in (-1, 0))
                        expected_combined = -1
                    else:
                        _require(combined == memory + before.swap)
                        expected_combined = draft.memory + before.swap
                        _require(expected_combined < 2**53)
                    flags.extend(
                        (
                            f"--memory={draft.memory}",
                            f"--memory-swap={expected_combined}",
                        )
                    )
                _require(
                    _check("workspace-record", _registration, box, target) == original,
                    "stale",
                )
                _require(_check("engine-info", engine.scope) == scope, "engine-scope")
                allowed()
                lock_current()
                caller_current()
                try:
                    intent.publish(
                        {
                            "version": 1,
                            "workspace": target.workspace,
                            "container": target.container,
                            "started_at": target.started_at,
                        }
                    )
                    final = snapshot()
                    _require(final == (before, cpu, memory, combined), "stale")
                    verify_task_decrease(final[0])
                    allowed()
                    lock_current()
                    caller_current()
                except (Exception, KeyboardInterrupt):
                    if intent.directory is not None:
                        try:
                            intent.remove(record.data, never_dispatched=True)
                        except (OSError, ValueError):
                            raise tui_limits.LimitError("pending") from None
                    raise
                # External Podman users or normal exit can still race a CLI
                # update. Never report success after losing the live generation.
                attempted = True
                engine.update(target.container, flags)
                after, new_cpu, new_memory, new_combined = snapshot()
                _require(
                    after.identity == before.identity
                    and after.swap == before.swap
                    and after.tasks
                    == (before.tasks if draft.pids is None else draft.pids)
                )
                if draft.cpu is None:
                    _require(
                        new_cpu == cpu
                        and after.cpu == before.cpu
                        and after.scope_cpu == before.scope_cpu
                    )
                else:
                    _require(new_cpu == draft.cpu and after.cpu_units() == draft.cpu)
                if draft.memory is None:
                    _require(
                        (new_memory, after.memory, new_combined)
                        == (memory, before.memory, combined)
                    )
                else:
                    _require(new_memory == after.memory == draft.memory)
                    _require(
                        new_combined == expected_combined
                        or expected_combined == -1
                        and new_combined == combined
                    )
                _require(
                    engine.scope() == scope and _registration(box, target) == original
                )
                allowed()
                lock_current()
                intent.remove(record.data)
    except (Exception, KeyboardInterrupt) as error:
        if isinstance(error, KeyboardInterrupt) and not attempted:
            raise
        reason = (
            error.reason if isinstance(error, tui_limits.LimitError) else "unsupported"
        )
        raise tui_limits.LimitError("unverified" if attempted else reason) from None

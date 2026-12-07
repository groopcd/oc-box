"""Bounded host cgroup-v2 observations for an already inspected local container."""

from contextlib import ExitStack
from dataclasses import dataclass
import os
import re
import stat
import time

if __package__:
    from . import file_preview_io as linux, history_overlap_domains
    from .resource_monitor_guest import CRITICAL_PERCENT, WARNING_PERCENT
else:
    import file_preview_io as linux
    import history_overlap_domains
    from resource_monitor_guest import CRITICAL_PERCENT, WARNING_PERCENT


_DIR = os.O_PATH | os.O_DIRECTORY
_MOUNT = b"/sys/fs/cgroup"
_MAX_DEPTH = 24
_MAX_NUMBER = 2**64 - 1
_MAX_CPUS = 65536
_UNLIMITED = -1
_MIN_INTERVAL_NS = 250_000_000
_MAX_INTERVAL_NS = 60_000_000_000
_SAMPLE_NS = 2_000_000_000
_AUTO_CONSTRAINED_PERCENT = 95
_LEVELS = ("healthy", "unavailable", "warning", "critical")
_GAUGES = {
    "tasks": (b"pids", (b"pids.events.local", b"pids.events")),
    "memory": (b"memory", (b"memory.events.local", b"memory.events")),
    "swap": (b"memory.swap", (b"memory.swap.events",)),
}
_CPU_KEYS = (b"usage_usec", b"nr_periods", b"nr_throttled", b"throttled_usec")
_DELEGATED_CONTROLLERS = (b"cpu", b"cpuset", b"memory", b"pids")


class SampleUnavailable(RuntimeError):
    """The live resource binding could not be verified."""

    def __init__(self):
        super().__init__("Live cgroup sample unavailable.")


def _require(condition):
    if not condition:
        raise SampleUnavailable()


def _scope_parts(container, pid, path):
    _require(
        type(container) is str
        and re.fullmatch(r"[a-f0-9]{64}", container)
        and type(pid) is int
        and 0 < pid < 2**31
        and type(path) is str
        and len(path) <= 4095
        and path.startswith("/")
    )
    raw = os.fsencode(path)
    parts = raw[1:].split(b"/")
    ident = container.encode("ascii")
    markers = {ident, b"libpod-" + ident, b"libpod-" + ident + b".scope"}
    _require(
        len(raw) <= 4095
        and len(parts) <= _MAX_DEPTH
        and all(part not in (b"", b".", b"..") and len(part) <= 255 for part in parts)
        and all(byte >= 32 and byte != 127 for byte in raw)
        and parts[-1] in markers
        and sum(part in markers for part in parts) == 1
    )
    return raw, parts


def _stamp(fd):
    info = os.fstat(fd)
    _require(stat.S_ISDIR(info.st_mode) and info.st_nlink > 0)
    return info.st_dev, info.st_ino


@dataclass(frozen=True)
class _PinnedScope:
    proc: int
    root: int
    directories: tuple[int, ...]
    subgroup: int | None
    delegated: frozenset[bytes]
    pids_attributed: bool
    identity: list[int]


def _pin(stack, container, pid, path, parts):
    root = linux._keep(stack, os.open("/", _DIR | os.O_CLOEXEC))
    proc = linux._keep(stack, linux._openat2(root, b"proc", _DIR, cross=True))
    self_pid = str(os.getpid()).encode("ascii")
    _require(linux._procfs(proc) and os.readlink(b"self", dir_fd=proc) == self_pid)
    observer = linux._keep(stack, linux._openat2(proc, self_pid, _DIR))
    process = linux._keep(stack, linux._openat2(proc, str(pid).encode("ascii"), _DIR))
    start = history_overlap_domains._process_start(process, pid)
    membership = linux._proc_read(process, b"cgroup", 8192)
    delegated = membership == b"0::" + path + b"/container\n"
    _require(
        membership == b"0::" + path + b"\n"
        or (
            delegated
            and len(parts) < _MAX_DEPTH
            and len(path) + len(b"/container") <= 4095
            and parts[-1] == f"libpod-{container}.scope".encode("ascii")
        )
    )

    cgroup = linux._keep(stack, linux._openat2(root, _MOUNT[1:], _DIR, cross=True))
    mounts = linux._mounts(linux._proc_read(observer, b"mountinfo", 1024 * 1024))
    proc_mount, _, proc_line = linux._exact_mount(mounts, b"/proc")
    mount, _, line = linux._exact_mount(mounts, _MOUNT)
    _require(
        _mount_type(proc_line) == (b"/", b"proc")
        and linux._mount_id(observer, proc) == proc_mount
        and _mount_type(line) == (b"/", b"cgroup2")
        and linux._mount_id(observer, cgroup) == mount
    )
    # A cgroup namespace can report "/" for a subtree. A non-root cgroup still
    # has cgroup.type; its hidden ancestors cannot be assessed on this mount.
    _require(not _exists(cgroup, b"cgroup.type"))
    directories = [cgroup]
    for part in parts:
        directories.append(
            linux._keep(stack, linux._openat2(directories[-1], part, _DIR))
        )
    subgroup = None
    controllers = frozenset()
    if delegated:
        # crun uses an immediate /container subgroup of the systemd scope.
        # The scope remains Podman's limit target; pin the member separately.
        subgroup = linux._keep(
            stack, linux._openat2(directories[-1], b"container", _DIR)
        )
        _require(
            _read(directories[-1], b"cgroup.type") == b"domain"
            and _read(subgroup, b"cgroup.type") == b"domain"
            and str(pid).encode("ascii")
            in _read(subgroup, b"cgroup.procs", 1024 * 1024).splitlines()
        )
        controllers = frozenset(
            _read(directories[-1], b"cgroup.subtree_control").split()
        )
    _require(
        linux._proc_read(process, b"cgroup", 8192) == membership
        and history_overlap_domains._process_start(process, pid) == start
    )
    pids_attributed = b"pids_localevents" not in line.rsplit(b" ", 1)[-1].split(b",")
    identity = [
        pid,
        start,
        proc_mount,
        mount,
        int(pids_attributed),
        *_stamp(proc),
        *_stamp(process),
    ]
    for directory in directories:
        identity.extend(_stamp(directory))
    if subgroup is not None:
        identity.append(
            sum(
                1 << bit
                for bit, name in enumerate(_DELEGATED_CONTROLLERS)
                if name in controllers
            )
        )
        identity.extend(_stamp(subgroup))
    _require(all(_integer(value) for value in identity))
    # All non-root cgroups through the Podman scope, innermost first.
    return _PinnedScope(
        proc,
        cgroup,
        tuple(directories[:0:-1]),
        subgroup,
        controllers,
        pids_attributed,
        identity,
    )


def _mount_type(line):
    return line.split(b" ", 5)[3], line.split(b" - ", 1)[1].split(b" ", 1)[0]


def _exists(directory, name):
    try:
        os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def _subgroup_controller(binding, name):
    if binding.subgroup is None:
        return False
    delegated = name.partition(b".")[0] in binding.delegated
    _require(_exists(binding.subgroup, name) == delegated)
    return delegated


def _read(directory, name, maximum=4096):
    fd = linux._openat2(directory, name, os.O_RDONLY | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError()
        raw = stream.read(maximum + 1)
    if len(raw) > maximum or not raw.endswith(b"\n"):
        raise ValueError()
    return raw[:-1]


def _optional(function, *args):
    try:
        return function(*args)
    except (OSError, ValueError):
        return None


def _integer(value):
    return type(value) is int and 0 <= value <= _MAX_NUMBER


def _number(raw):
    if not re.fullmatch(rb"[0-9]{1,20}", raw) or not _integer(int(raw)):
        raise ValueError()
    return int(raw)


def _value(directory, name, ceiling=False):
    raw = _read(directory, name)
    return _UNLIMITED if ceiling and raw == b"max" else _number(raw)


def _fields(raw, keys):
    result = {}
    for line in raw.split(b"\n"):
        key, _, value = line.partition(b" ")
        if key in keys:
            if key in result:
                raise ValueError()
            result[key] = _number(value)
    return result


def _events(directory, name):
    return _fields(_read(directory, name), (b"max",)).get(b"max")


@dataclass(frozen=True)
class _Gauge:
    used: int | None
    limit: int | None
    peak: int | None = None
    denials: int | None = None
    denial_scope: str = "unavailable"


def _gauge(directory, resource, *, leaf=False, pids_attributed=False):
    prefix, event_files = _GAUGES[resource]
    used = _optional(_value, directory, prefix + b".current")
    limit = _optional(_value, directory, prefix + b".max", True)
    if not leaf:
        return _Gauge(used, limit)
    peak = _optional(_value, directory, prefix + b".peak")
    for name in event_files:
        denials = _optional(_events, directory, name)
        if denials is not None:
            # Swap max can be counted against the originating cgroup even
            # when an ancestor's cap was hit. pids_localevents likewise
            # counts failed forks at their origin, including in .local.
            attributed = name.endswith(b".local") and (
                resource == "memory" or pids_attributed
            )
            scope = "local" if attributed else "unattributed"
            return _Gauge(used, limit, peak, denials, scope)
    return _Gauge(used, limit, peak)


def _cpu_quota(directory):
    quota, period = _read(directory, b"cpu.max").split(b" ")
    period = _number(period)
    quota = _UNLIMITED if quota == b"max" else _number(quota)
    if not period or not quota:
        raise ValueError()
    return [quota, period]


def _cpu_stat(directory):
    return _fields(_read(directory, b"cpu.stat"), _CPU_KEYS)


def _cpu_count(raw):
    count = 0
    last = -1
    for entry in raw.split(b","):
        first, dash, end = entry.partition(b"-")
        first = _number(first)
        end = _number(end) if dash else first
        if not last < first <= end < _MAX_CPUS:
            raise ValueError()
        count += end - first + 1
        last = end
    return count


def _cpuset(directories, root):
    for directory in (*directories, root):
        # A controller need not be delegated to every leaf. The nearest
        # present effective mask is still an upper bound on the leaf.
        if _exists(directory, b"cpuset.cpus.effective"):
            return _cpu_count(_read(directory, b"cpuset.cpus.effective"))
    return None


def _host_tasks(proc):
    threads = _value(proc, b"sys/kernel/threads-max")
    pid_max = _value(proc, b"sys/kernel/pid_max")
    fields = _read(proc, b"loadavg").split()
    if len(fields) != 5 or pid_max <= 1:
        raise ValueError()
    running, total = map(_number, fields[3].split(b"/"))
    if not 0 < running <= total:
        raise ValueError()
    capacity = min(threads, pid_max - 1)
    return capacity, max(0, capacity - total)


def _host_memory(proc):
    keys = (b"MemTotal", b"MemAvailable", b"SwapTotal", b"SwapFree")
    values = {}
    for line in _read(proc, b"meminfo", 16384).split(b"\n"):
        key, _, field = line.partition(b":")
        if key in keys:
            value, units = field.split()
            amount = _number(value) * 1024
            if key in values or units != b"kB" or not _integer(amount):
                raise ValueError()
            values[key] = amount
    return values


def _memory_budget(values, total, free):
    capacity, spare = values.get(total), values.get(free)
    if capacity is not None and spare is not None and spare <= capacity:
        return capacity, spare
    return None


def _host_cpu(proc):
    lines = _read(proc, b"stat", 256 * 1024).split(b"\n")
    aggregate = lines[0].split()
    if len(aggregate) < 5 or aggregate[0] != b"cpu":
        raise ValueError()
    count = sum(bool(re.match(rb"cpu[0-9]+ ", line)) for line in lines[1:])
    ticks = os.sysconf("SC_CLK_TCK")
    if not 0 < count <= _MAX_CPUS or not 0 < ticks <= 10000:
        raise ValueError()
    return [_number(aggregate[4]), count, ticks]


def _delta(new, old):
    if _integer(new) and _integer(old) and new >= old:
        return new - old
    return None


def _rate(new, old, elapsed):
    change = _delta(new, old)
    if change is not None and elapsed:
        rate = change * 1_000_000 // elapsed
        if rate <= _MAX_CPUS * 1000:
            return rate
    return None


def _cpu_budget(current, previous, cpus, elapsed):
    if current is None or cpus is None or not elapsed:
        return None
    if type(previous) is not list or len(previous) != 3:
        return None
    idle, total, ticks = current
    if previous[1:] != current[1:] or cpus > total:
        return None
    idle = _delta(idle, previous[0])
    if idle is None:
        return None
    spare = min(total * 1000, idle * 10**12 // (ticks * elapsed))
    # Idle time may be on CPUs outside the container's set. Assume the
    # excluded CPUs account for as much of the idle time as possible.
    return cpus * 1000, max(0, spare - (total - cpus) * 1000)


def _level(used, limit):
    if used is None or limit is None:
        return "unavailable"
    if limit == _UNLIMITED or used == limit == 0:
        return "healthy"
    if used * 100 >= limit * CRITICAL_PERCENT:
        return "critical"
    if used * 100 >= limit * WARNING_PERCENT:
        return "warning"
    return "healthy"


def _headroom(gauges):
    spare = []
    uncertain = False
    for gauge in gauges:
        if gauge.limit == _UNLIMITED:
            continue
        if gauge.limit is None or gauge.used is None:
            uncertain = True
        else:
            spare.append(max(0, gauge.limit - gauge.used))
    if spare and (not uncertain or min(spare) == 0):
        return min(spare)
    return None


def _increase_room(leaf, parents, host):
    if leaf.limit == _UNLIMITED:
        return 0
    if leaf.limit is None or leaf.used is None or host is None:
        return None
    capacity, spare = host
    # Keep half the observed spare capacity for other work. An increase that
    # exceeds any hard ceiling has no verified effective benefit.
    room = min(max(0, capacity - leaf.limit), spare // 2)
    for parent in parents:
        if parent.limit == _UNLIMITED:
            continue
        if parent.limit is None or parent.used is None:
            return None
        room = min(
            room,
            max(0, parent.limit - leaf.limit),
            max(0, parent.limit - parent.used) // 2,
        )
    return room


def _limit_kind(limit):
    if limit == _UNLIMITED:
        return "unlimited"
    return "unknown" if limit is None else "finite"


def _row(
    leaf,
    parents,
    host,
    previous,
    *,
    subgroup=None,
    subgroup_bound=False,
    subgroup_denied=False,
    cpu_intervals=None,
):
    kind = _limit_kind(leaf.limit)
    limit = leaf.limit if kind == "finite" else None
    comparable = (
        previous.get("limit_kind") == kind
        and previous.get("limit") == limit
        and previous.get("denial_scope") == leaf.denial_scope
    )
    new_denials = _delta(leaf.denials, previous.get("denials")) if comparable else None
    local_denial = bool(new_denials and leaf.denial_scope == "local") or subgroup_denied
    # Display levels and the opt-in automatic update trigger are independent.
    constrained = kind == "finite" and (
        local_denial
        or leaf.used is not None
        and leaf.used > 0
        and leaf.used * 100 >= limit * _AUTO_CONSTRAINED_PERCENT
    )
    if cpu_intervals is not None:
        constrained = kind == "finite" and cpu_intervals >= 2
    constraints = (leaf, *parents)
    if subgroup is not None:
        constraints += (subgroup,)
    effective_level = max(
        (_level(gauge.used, gauge.limit) for gauge in constraints), key=_LEVELS.index
    )
    room = _increase_room(leaf, parents, host)
    if subgroup_bound:
        # A divergent subgroup may be under separate pressure. Increasing the
        # scope is not an authorized way to rewrite its independent cap.
        room = None if subgroup.limit is None else 0
    if constrained and (local_denial or cpu_intervals):
        effective_level = "critical"
    elif new_denials and effective_level in ("healthy", "unavailable"):
        effective_level = "warning"
    result = {
        "used": leaf.used,
        "limit": limit,
        "limit_kind": kind,
        "headroom": _headroom(constraints),
        "peak": leaf.peak,
        "denials": leaf.denials,
        "new_denials": new_denials,
        "denial_scope": leaf.denial_scope,
        "level": effective_level,
        "increase_room": room,
        "constrained": constrained,
    }
    if subgroup_denied:
        result["subgroup_denial"] = True
    return result


def _cpu_limit(quota):
    if quota is None or quota[0] == _UNLIMITED:
        return None if quota is None else _UNLIMITED
    limit = quota[0] * 1000 // quota[1]
    return limit if 0 < limit <= _MAX_NUMBER else None


def _cpu_scope_matches(scope, member):
    if scope == member:
        return scope is not None
    # crun translates a default-period CPU limit to a whole CPU percentage
    # at the systemd scope. The delegated file retains the exact CFS quota.
    return (
        scope is not None
        and member is not None
        and scope[1] == member[1] == 100_000
        and member[0] > 0
        and scope[0] == ((member[0] + 999) // 1000) * 1000
    )


def _prior_list(state, key, size):
    value = state.get(key)
    return value if type(value) is list and len(value) == size else [None] * size


def _throttle_intervals(quota, counters, previous, rate, elapsed):
    old_quota, previous_counters, previous_intervals = previous
    period_delta, throttle_delta, time_delta = map(_delta, counters, previous_counters)
    sustained = bool(
        elapsed
        and rate
        and quota is not None
        and quota == old_quota
        and quota[0] > 0
        and period_delta is not None
        and throttle_delta is not None
        and time_delta is not None
        and 2 <= throttle_delta <= period_delta
        and throttle_delta * 5 >= period_delta
        # At least 5% of the elapsed interval in reported throttle time.
        and time_delta * 1000 * 20 >= elapsed
    )
    if sustained and type(previous_intervals) is int and previous_intervals in (1, 2):
        return 2
    return int(sustained)


def _cpu_rows(quotas, stats, host, cpus, previous, elapsed, *, subgroup_cpu=False):
    old_state, old_row = previous
    quota = quotas[0]
    counters = [stats[0].get(key) for key in _CPU_KEYS[1:]]
    usage = [row.get(b"usage_usec") for row in stats]
    old_usage = _prior_list(old_state, "cpu_usage_usec", len(usage))
    rates = [_rate(new, old, elapsed) for new, old in zip(usage, old_usage)]
    same_quota = quota is not None and quota == old_state.get("cpu_quota")
    intervals = _throttle_intervals(
        quota,
        counters,
        (
            old_state.get("cpu_quota"),
            _prior_list(old_state, "cpu_counters", 3),
            old_state.get("scope_intervals"),
        ),
        rates[0],
        elapsed,
    )
    denial_scope = "local" if counters[1] is not None else "unavailable"
    leaf = _Gauge(
        rates[0], _cpu_limit(quota), denials=counters[1], denial_scope=denial_scope
    )
    other_gauges = [
        _Gauge(rate, _cpu_limit(cap)) for rate, cap in zip(rates[1:], quotas[1:])
    ]
    child = None
    child_bound = False
    child_intervals = 0
    child_state = {}
    if subgroup_cpu:
        child = other_gauges.pop()
        child_quota = quotas[-1]
        child_bound = not _cpu_scope_matches(quota, child_quota)
        child_counters = [stats[-1].get(key) for key in _CPU_KEYS[1:]]
        if not child_bound:
            child_intervals = _throttle_intervals(
                child_quota,
                child_counters,
                (
                    old_state.get("child_quota"),
                    _prior_list(old_state, "child_cpu_counters", 3),
                    old_state.get("child_intervals"),
                ),
                rates[-1],
                elapsed,
            )
        child_state = {
            "child_quota": child_quota,
            "child_cpu_counters": child_counters,
            "child_intervals": child_intervals,
        }
    budget = _cpu_budget(host, old_state.get("host_cpu"), cpus, elapsed)
    workspace_intervals = max(intervals, child_intervals)
    row = _row(
        leaf,
        other_gauges,
        budget,
        old_row if same_quota else {},
        subgroup=child,
        subgroup_bound=child_bound,
        cpu_intervals=workspace_intervals,
    )
    row["throttle_intervals"] = workspace_intervals
    observed_quota = quotas[-1] if subgroup_cpu and not child_bound else quota
    if subgroup_cpu and not child_bound and quota != observed_quota:
        # Use each cap and usage pair for headroom. The editable value is
        # the exact delegated limit even when systemd rounds its own quota.
        row["limit"] = child.limit
    room = row["increase_room"]
    if (
        subgroup_cpu
        and not child_bound
        and quota[1] == 100_000
        and type(room) is int
        and row["limit"] is not None
    ):
        # Bound the increase for the next rounded scope ceiling too.
        maximum = (leaf.limit + room) // 10 * 10
        row["increase_room"] = min(room, max(0, maximum - row["limit"]))
    if observed_quota is not None and observed_quota[0] > 0:
        row["limit_exact"] = observed_quota[0] * 1000 % observed_quota[1] == 0
    return row, {
        "cpu_usage_usec": usage,
        "cpu_counters": counters,
        "cpu_quota": quota,
        "host_cpu": host,
        "scope_intervals": intervals,
        **child_state,
    }


def _previous(previous, container, started_at, identity, now):
    if (
        type(previous) is dict
        and previous.get("version") == 1
        and previous.get("container") == container
        and previous.get("started_at") == started_at
    ):
        state = previous.get("state")
        rows = previous.get("resources")
        if type(state) is dict and type(rows) is dict:
            prior_identity = _prior_list(state, "identity", len(identity))
            elapsed = _delta(now, state.get("monotonic_ns"))
            if (
                prior_identity == identity
                and elapsed is not None
                and _MIN_INTERVAL_NS <= elapsed <= _MAX_INTERVAL_NS
            ):
                return state, rows, elapsed
    return {}, {}, None


def _prior_row(rows, name):
    row = rows.get(name)
    return row if type(row) is dict else {}


def sample(
    container: str,
    started_at: str,
    pid: int,
    cgroup_path: str,
    previous: dict | None = None,
) -> dict:
    """Sample a fresh, already verified local Podman inspection.

    ``limit`` is the Podman scope cap; ``headroom`` includes other constraints.
    ``increase_room`` bounds an increase to that cap in the resource's units.
    A positive value is an observation, not a reservation or write authority.
    Pass the previous result unchanged to compare recent counters. The
    caller must correlate the result with the same live Podman generation.
    """
    try:
        deadline = time.monotonic_ns() + _SAMPLE_NS
        _require(
            type(started_at) is str
            and re.fullmatch(
                r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
                r"(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})",
                started_at,
            )
        )
        path, parts = _scope_parts(container, pid, cgroup_path)
        with ExitStack() as stack:
            binding = _pin(stack, container, pid, path, parts)
            proc, directories, subgroup = (
                binding.proc,
                binding.directories,
                binding.subgroup,
            )
            identity = binding.identity
            now, observed_at = time.monotonic_ns(), time.time()
            state, previous_rows, elapsed = _previous(
                previous, container, started_at, identity, now
            )
            meminfo = _optional(_host_memory, proc) or {}
            host = {
                "tasks": _optional(_host_tasks, proc),
                "memory": _memory_budget(meminfo, b"MemTotal", b"MemAvailable"),
                "swap": _memory_budget(meminfo, b"SwapTotal", b"SwapFree"),
            }
            rows = {}
            subgroup_events = {}
            prior_events = state.get("subgroup_events")
            if not isinstance(prior_events, dict):
                prior_events = {}
            for name in _GAUGES:
                leaf = _gauge(
                    directories[0],
                    name,
                    leaf=True,
                    pids_attributed=binding.pids_attributed,
                )
                parents = [_gauge(directory, name) for directory in directories[1:]]
                child = None
                child_bound = child_denied = False
                if _subgroup_controller(binding, _GAUGES[name][0] + b".max"):
                    child = _gauge(
                        subgroup,
                        name,
                        leaf=True,
                        pids_attributed=binding.pids_attributed,
                    )
                    child_bound = child.limit != leaf.limit
                    prior = prior_events.get(name)
                    subgroup_events[name] = [
                        child.limit,
                        child.denial_scope,
                        child.denials,
                    ]
                    child_denied = (
                        not child_bound
                        and child.denial_scope == "local"
                        and isinstance(prior, list)
                        and len(prior) == 3
                        and prior[:2] == [child.limit, child.denial_scope]
                        and bool(_delta(child.denials, prior[2]))
                    )
                rows[name] = _row(
                    leaf,
                    parents,
                    host[name],
                    _prior_row(previous_rows, name),
                    subgroup=child,
                    subgroup_bound=child_bound,
                    subgroup_denied=child_denied,
                )
            cpu_dirs, cpuset_dirs = directories, directories
            if _subgroup_controller(binding, b"cpuset.cpus.effective"):
                cpuset_dirs = (subgroup, *directories)
            subgroup_cpu = _subgroup_controller(binding, b"cpu.max")
            if subgroup_cpu:
                cpu_dirs = (*directories, subgroup)
            quotas = [_optional(_cpu_quota, directory) for directory in cpu_dirs]
            stats = [_optional(_cpu_stat, directory) or {} for directory in cpu_dirs]
            rows["cpu"], cpu_state = _cpu_rows(
                quotas,
                stats,
                _optional(_host_cpu, proc),
                _optional(_cpuset, cpuset_dirs, binding.root),
                (state, _prior_row(previous_rows, "cpu")),
                elapsed,
                subgroup_cpu=subgroup_cpu,
            )
            _require(_pin(stack, container, pid, path, parts).identity == identity)
            _require(time.monotonic_ns() <= deadline)
    except (OSError, ValueError):
        raise SampleUnavailable() from None
    return {
        "version": 1,
        "container": container,
        "started_at": started_at,
        "observed_at": observed_at,
        "status": max((row["level"] for row in rows.values()), key=_LEVELS.index),
        "resources": rows,
        "state": {
            "identity": identity,
            "monotonic_ns": now,
            "subgroup_events": subgroup_events,
            **cpu_state,
        },
    }

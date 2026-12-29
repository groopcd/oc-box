"""Read-only host-side resource reporting for oc-box workspaces."""

import contextlib
from datetime import datetime, timezone
import errno
import json
import math
import os
from pathlib import Path
import random
import re
import shutil
import stat
import subprocess
import threading
import time

if __package__:
    from . import cli_table, dependencies, resource_monitor, workspace_identity
else:
    import cli_table
    import workspace_identity
    import dependencies
    import resource_monitor

LABEL = "io.oc-box.workspace"
_MAX_UINT64 = (1 << 64) - 1
_MAX_CPU_CORES = 65536
_MAX_CPU_MILLI = _MAX_CPU_CORES * 1000
_MAX_CPU_PERCENT = float(_MAX_CPU_CORES * 100)
_MIN_CPU_INTERVAL_NS = 250_000_000
_MAX_CPU_INTERVAL_NS = 60_000_000_000
# workspace ID -> (what the read belongs to, expiry, stopped limits)
_stopped_limits_cache = {}


def _exact_uint64(value):
    return type(value) is int and 0 <= value <= _MAX_UINT64


def _pressure_cpu_percent(pressure, *, container_id=None, started_at=None, now=None):
    """Extract live interval CPU% (100% = 1 core) from a fresh, bound pressure sample."""
    if not isinstance(pressure, dict):
        return None
    if type(pressure.get("version")) is not int or pressure["version"] != 1:
        return None
    if container_id is not None and pressure.get("container") != container_id:
        return None
    if started_at is not None and pressure.get("started_at") != started_at:
        return None
    observed_at = pressure.get("observed_at")
    if type(observed_at) not in (int, float) or not math.isfinite(observed_at):
        return None
    current_time = time.time() if now is None else now
    age = current_time - observed_at
    if not -1 <= age <= resource_monitor._FRESH:
        return None
    resources = pressure.get("resources")
    if not isinstance(resources, dict):
        return None
    cpu = resources.get("cpu")
    if not isinstance(cpu, dict):
        return None
    used = cpu.get("used")
    if type(used) is int and 0 <= used <= _MAX_CPU_MILLI:
        return used / 10.0
    return None


class ContainerCpuSampler:
    """Compute live interval container CPU% from Podman ContainerStats counters.

    ``podman stats --no-stream`` has no prior sample, so its ``CPU`` field reports
    lifetime average CPU since container start rather than current usage. Tracking
    ``(CPUNano, SystemNano)`` per ``(container_id, started_at)`` across polls gives
    true interval CPU% (100% = 1 core) with zero extra Podman calls or blocking.
    """

    def __init__(self, *, max_entries=256):
        self._lock = threading.Lock()
        self._previous = {}
        self._max_entries = max(1, int(max_entries))

    def observe(self, container_id, started_at, sample, *, pressure=None, now=None):
        """Return live interval CPU% (100% = 1 core), falling back cleanly."""
        if not isinstance(sample, dict):
            return _pressure_cpu_percent(
                pressure, container_id=container_id, started_at=started_at, now=now
            )
        cpu_nano = sample.get("CPUNano")
        sys_nano = sample.get("SystemNano")
        if (
            isinstance(container_id, str)
            and container_id
            and isinstance(started_at, str)
            and started_at
            and _exact_uint64(cpu_nano)
            and _exact_uint64(sys_nano)
            and sys_nano > 0
        ):
            key = (container_id, started_at)
            previous = None
            with self._lock:
                previous = self._previous.get(key)
                # Drop stale generations for a restarted container ID.
                stale = [
                    existing
                    for existing in self._previous
                    if existing[0] == container_id and existing != key
                ]
                for existing in stale:
                    self._previous.pop(existing, None)
                preserve_baseline = (
                    previous is not None
                    and 0 <= (sys_nano - previous[1]) < _MIN_CPU_INTERVAL_NS
                    and cpu_nano >= previous[0]
                )
                if not preserve_baseline:
                    self._previous.pop(key, None)
                    self._previous[key] = (cpu_nano, sys_nano)
                    while len(self._previous) > self._max_entries:
                        self._previous.pop(next(iter(self._previous)))
            if previous is not None:
                prev_cpu, prev_sys = previous
                cpu_delta = cpu_nano - prev_cpu
                sys_delta = sys_nano - prev_sys
                if (
                    _MIN_CPU_INTERVAL_NS <= sys_delta <= _MAX_CPU_INTERVAL_NS
                    and cpu_delta >= 0
                ):
                    pct = (cpu_delta / sys_delta) * 100.0
                    if math.isfinite(pct) and 0.0 <= pct <= _MAX_CPU_PERCENT:
                        return pct
        live_pressure = _pressure_cpu_percent(
            pressure, container_id=container_id, started_at=started_at, now=now
        )
        if live_pressure is not None:
            return live_pressure
        return number(sample.get("CPU"))


def byte_size(value):
    if value is None:
        return "n/a"
    size = float(value)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB", "PiB"):
        if abs(size) < 1024 or unit == "PiB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024


def duration(seconds):
    if seconds is None:
        return "-"
    minutes, seconds = divmod(int(seconds), 60)
    hours, minutes = divmod(minutes, 60)
    days, hours = divmod(hours, 24)
    if days:
        return f"{days}d {hours}h"
    if hours:
        return f"{hours}h {minutes}m"
    return f"{minutes}m {seconds}s"


def number(value):
    if (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and value >= 0
    ):
        return value
    return None


def memory_limit(value):
    match = re.fullmatch(
        r"(\d+(?:\.\d+)?)\s*([kmgtp]?)(?:i?b)?", str(value), re.IGNORECASE
    )
    if match:
        return int(float(match[1]) * 1024 ** " kmgtp".index(match[2].lower() or " "))
    return None


def observed_cpu_limit(limits):
    nano = number(limits.get("NanoCpus"))
    if nano:
        return nano / 1e9
    quota, period = limits.get("CpuQuota"), limits.get("CpuPeriod")
    if number(quota) and number(period):
        return quota / period
    if nano == 0 or quota in (0, -1):
        return 0
    return None


def configured_limits(data):
    return {
        "cpu_cores": data.get("cpus"),
        "memory_bytes": memory_limit(data.get("memory", "")),
        "pids": data.get("pids"),
        "swap_bytes": number(data.get("swap")),
    }


def uptime(started, now):
    try:
        # Podman uses RFC3339Nano; Python 3.10 accepts only fixed-width
        # fractional seconds. Normalize to microseconds before parsing.
        started = re.sub(
            r"\.(\d+)", lambda match: "." + match[1][:6].ljust(6, "0"), started, count=1
        )
        timestamp = datetime.fromisoformat(started.replace("Z", "+00:00"))
        if timestamp.year > 1:
            return max(0, int((now - timestamp).total_seconds()))
    except (AttributeError, TypeError, ValueError):
        pass
    return None


def directory_bytes(path, *, private=False, run=None):
    """du counts allocated blocks, never follows symlinks or crosses mounts.

    Enter the rootless user namespace for a private home: packages installed as
    other container UIDs can create directories inaccessible to the host UID.
    No process is executed inside a managed container.
    """
    available, _ = dependencies.probe("du")
    if not available:
        return None, dependencies.missing_message("Storage size scan", ["du"])
    command = [
        "du",
        "--summarize",
        "--one-file-system",
        "--block-size=1",
        "--",
        str(path),
    ]
    if private:
        command = ["podman", "unshare", *command]
    try:
        result = (subprocess.run if run is None else run)(
            command, capture_output=True, text=True, timeout=15
        )
        if result.returncode:
            return (
                None,
                "size scan failed (access denied, files changed, or path unavailable)",
            )
        return int(result.stdout.split()[0]), None
    except subprocess.TimeoutExpired:
        return None, "size scan exceeded 15s"
    except (OSError, ValueError, IndexError):
        return None, "size scan unavailable"


def filesystem_usage(path):
    try:
        usage = shutil.disk_usage(path)
        return {
            "total_bytes": usage.total,
            "used_bytes": usage.used,
            "free_bytes": usage.free,
        }
    except OSError:
        return None


def project_condition(data):
    """Use both the directory identity and marker, without starting Podman."""
    project = Path(data["project"])
    dir_fd = None
    try:
        try:
            dir_fd = os.open(
                project, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
            )
        except FileNotFoundError:
            return "missing directory", None
        except OSError as exc:
            if exc.errno in (errno.ENOTDIR, errno.ELOOP):
                return "replaced directory", None
            return "inaccessible", None
        marker_fd = None
        try:
            try:
                marker_fd = os.open(
                    ".oc-box-id",
                    os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                    dir_fd=dir_fd,
                )
            except FileNotFoundError:
                return "marker missing", None
            except OSError as exc:
                if exc.errno in (
                    errno.ELOOP,
                    errno.ENXIO,
                    errno.EISDIR,
                    errno.EOPNOTSUPP,
                ):
                    return "invalid marker", None
                return "inaccessible", None
            st = os.fstat(marker_fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > 128:
                return "invalid marker", None
            chunks = []
            total = 0
            while total < 129:
                chunk = os.read(marker_fd, 129 - total)
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            if total > 128:
                return "invalid marker", None
            raw = b"".join(chunks)
        finally:
            if marker_fd is not None:
                os.close(marker_fd)
        selected = raw.decode("utf-8").strip()
        if not re.fullmatch(r"[0-9a-f]{32}", selected):
            return "invalid marker", None
        if selected != data["id"]:
            return "marker mismatch", selected
        if not workspace_identity.same_project(data, project):
            return "identity changed", selected
        return "present", selected
    except UnicodeError:
        return "invalid marker", None
    except OSError:
        return "inaccessible", None
    finally:
        if dir_fd is not None:
            os.close(dir_fd)


def inspect_resource(podman, kind, name, owner, notes, *, size=False):
    command = [kind, "inspect", *(["--size"] if size else []), name]
    result = podman(*command, capture=True, check=False, timeout=20)
    if result.returncode and size:
        notes.append(
            "Container layer size unavailable; using inspection without --size."
        )
        result = podman(kind, "inspect", name, capture=True, check=False, timeout=20)
    if result.returncode:
        exists = podman(kind, "exists", name, capture=True, check=False, timeout=10)
        if exists.returncode == 1:
            return None
        raise ValueError(f"Cannot inspect {kind} {name}.")
    value = json.loads(result.stdout)[0]
    labels = (
        value.get("Config", {}).get("Labels")
        if kind == "container"
        else value.get("Labels")
    )
    if (labels or {}).get(LABEL) != owner:
        raise ValueError(
            f"{kind.capitalize()} ownership label mismatch; resource not measured."
        )
    return value


def stopped_limits(podman, ident, name, owner):
    """Read the HostConfig-style limits a stopped container will start with.

    Its inspect keeps the previous run's values after `podman update`, so use the
    persisted spec instead. Return None when that cannot be verified.
    """
    try:
        result = podman(
            "generate",
            "spec",
            "--compact",
            "--name=false",
            "--",
            ident,
            capture=True,
            check=False,
            timeout=20,
        )
        if result.returncode:
            return None
        spec = json.loads(result.stdout)
        # `name` is the caller's selector: the web views pin the full ID instead.
        if name not in (spec["name"], ident) or spec["labels"][LABEL] != owner:
            return None
        cpu, memory, pids = (
            spec["resource_limits"].get(key, {}) for key in ("cpu", "memory", "pids")
        )
        limits = {
            "CpuQuota": cpu.get("quota", 0),
            "CpuPeriod": cpu.get("period") or 100_000,
            "Memory": memory.get("limit", 0),
            "PidsLimit": pids.get("limit", 0),
        }
    except Exception:  # Includes a Podman timeout; report the limits as unknown.
        return None
    return limits if all(type(value) is int for value in limits.values()) else None


def recent_stopped_limits(podman, path, info, name, owner):
    """Reuse `stopped_limits` between the refreshes of a long-lived process.

    A new container, a start and stop, or any oc-box write in the workspace folder
    (record or reset intent) reads again. An outside `podman update` leaves no
    such trace, so each result also expires. Failures are not kept.
    """
    ident = info.get("Id", info.get("ID"))
    current = info.get("State", {})
    try:
        stamp = os.stat(Path(path).parent).st_mtime_ns
    except OSError:
        return stopped_limits(podman, ident, name, owner)
    key = (ident, name, current.get("StartedAt"), current.get("FinishedAt"), stamp)
    cached = _stopped_limits_cache.get(owner)
    if cached and cached[0] == key and time.monotonic() < cached[1]:
        return cached[2]
    limits = stopped_limits(podman, ident, name, owner)
    if limits is not None:
        # Spread expiry so one refresh does not reread every workspace.
        expiry = time.monotonic() + random.uniform(15, 25)
        _stopped_limits_cache[owner] = (key, expiry, limits)
    return limits


def collect_workspace(
    path,
    data,
    *,
    podman,
    session_state,
    now,
    scan_storage=True,
    include_storage=True,
    include_filesystems=True,
    measure_directory=None,
):
    if measure_directory is None:
        measure_directory = directory_bytes
    notes = []
    state = session_state(path)
    report = {
        "workspace_id": data["id"],
        "distro": data["distro"],
        "standalone": data.get("standalone") is True,
        "opencode_version": data.get("opencode_version"),
        "verify_runtime": data.get("standalone") is True
        and data.get("verify_runtime") is True,
        "runtime_digest": (
            data.get("runtime_digest")
            if data.get("standalone") is True
            and data.get("verify_runtime") is True
            and isinstance(data.get("runtime_digest"), str)
            and re.fullmatch(r"[0-9a-f]{64}", data["runtime_digest"]) is not None
            else None
        ),
        "project": data["project"],
        "restore_incomplete": bool(data.get("restore_incomplete")),
        "container_project": data.get("container_project", data["project"]),
        "project_status": "missing directory",
        "container_name": data["container"],
        "container_id": None,
        "state": "missing",
        "image": data["image"],
        "storage_driver": None,
        "devices": data.get("devices", []),
        "podman_args": cli_table.redacted_options(data.get("podman_args", [])),
        "created_at": None,
        "started_at": None,
        "uptime_seconds": None,
        "exit_code": None,
        "oom_killed": None,
        "health": None,
        "restarts": None,
        "limits": {
            "cpu_cores": data.get("cpus"),
            "memory_bytes": memory_limit(data.get("memory", "")),
            "pids": data.get("pids"),
        },
        "metrics": None,
        "pressure": None,
        "last_pressure": None,
        "effective_limits": None,
        "configured_limits": configured_limits(data),
        "mounts": [],
        "storage": {
            "writable_layer_bytes": None,
            "rootfs_bytes": None,
            "private_home_bytes": None,
            "private_home_state": "missing",
            "project_bytes": None,
            "project_filesystem": None,
            "home_filesystem": None,
        },
        "session_id": state.get("last"),
        "recorded_sessions": len(state.get("sessions", [])),
        "host_archive_id": state.get("host_sessions", {}).get(state.get("last")),
        "notes": notes,
    }
    if not report["standalone"] and include_storage and scan_storage:
        hist_archives = inspect_history_archives(Path(path).parent)
        if hist_archives is not None:
            report["history_archives"] = hist_archives
    project = Path(data["project"])
    if report["restore_incomplete"]:
        notes.append(
            "Restore did not finish. Do not start it; inspect this workspace and any restore_staging_project metadata, then use plain purge by workspace ID before retrying. No history sync will run during that cleanup."
        )
    condition, selected = project_condition(data)
    report["project_status"] = condition
    report["project_marker_workspace"] = selected
    report["related_workspace_ids"] = []
    if condition == "present" and include_storage:
        if include_filesystems:
            report["storage"]["project_filesystem"] = filesystem_usage(project)
        if scan_storage:
            size, error = measure_directory(project)
            report["storage"]["project_bytes"] = size
            if error:
                notes.append("Project: " + error)
    elif condition in ("identity changed", "marker missing"):
        notes.append(
            f"Project {condition}; directory not measured. Exit/stop this workspace and run: oc-box repair --workspace {data['id']}. Do not delete the marker or create a new workspace."
        )
    elif condition == "marker mismatch":
        notes.append(
            f"Project marker selects workspace {selected}; this entry may be stale. Review its sessions before plain 'oc-box purge --workspace {data['id']}' to retain project files and host history. Do not use --all or --delete-sessions for duplicate cleanup."
        )
    elif condition not in ("present", "missing directory"):
        notes.append(
            "Project identity/marker cannot be trusted; directory not measured. Check the original project and registry before repair."
        )

    try:
        info = inspect_resource(
            podman,
            "container",
            data["container"],
            data["id"],
            notes,
            size=scan_storage and include_storage,
        )
        if info:
            current = info.get("State", {})
            limits = info.get("HostConfig", {})
            if current.get("Status") in ("configured", "created", "exited", "stopped"):
                limits = recent_stopped_limits(
                    podman, path, info, data["container"], data["id"]
                )
                if limits is None:
                    limits = {}
                    notes.append(
                        "Next-start limits could not be read; any limits shown are the saved ones."
                    )
            report["effective_limits"] = {
                "cpu_cores": observed_cpu_limit(limits),
                "memory_bytes": number(limits.get("Memory")),
                "pids": 0
                if limits.get("PidsLimit") == -1
                else number(limits.get("PidsLimit")),
            }
            cpu = number(limits.get("NanoCpus"))
            if cpu:
                report["limits"]["cpu_cores"] = cpu / 1e9
            elif number(limits.get("CpuQuota")) and number(limits.get("CpuPeriod")):
                report["limits"]["cpu_cores"] = limits["CpuQuota"] / limits["CpuPeriod"]
            elif "NanoCpus" in limits or "CpuQuota" in limits:
                report["limits"]["cpu_cores"] = None
            for key, field in (("memory_bytes", "Memory"), ("pids", "PidsLimit")):
                if field in limits:
                    report["limits"][key] = number(limits[field])
            report.update(
                {
                    "container_id": info.get("Id", info.get("ID")),
                    "state": "paused"
                    if current.get("Paused")
                    else current.get(
                        "Status", "running" if current.get("Running") else "stopped"
                    ),
                    "image": info.get("ImageName") or data["image"],
                    "storage_driver": info.get("Driver"),
                    "created_at": info.get("Created"),
                    "started_at": current.get("StartedAt"),
                    "uptime_seconds": uptime(current.get("StartedAt"), now)
                    if current.get("Running")
                    else None,
                    "exit_code": current.get("ExitCode")
                    if not current.get("Running")
                    else None,
                    "oom_killed": current.get("OOMKilled"),
                    "health": (
                        current.get("Health") or current.get("Healthcheck") or {}
                    ).get("Status"),
                    "restarts": info.get("RestartCount"),
                }
            )
            report["storage"]["writable_layer_bytes"] = number(info.get("SizeRw"))
            if report["state"] == "running":
                report["pressure"] = resource_monitor.read_status(
                    path, report["container_id"], report["started_at"]
                )
            elif report["state"] in ("stopped", "exited"):
                report["last_pressure"] = resource_monitor.read_status(
                    path,
                    report["container_id"],
                    report["started_at"],
                    allow_stale=True,
                )
            report["storage"]["rootfs_bytes"] = number(info.get("SizeRootFs"))
            report["mounts"] = [
                {
                    key: mount.get(field)
                    for key, field in (
                        ("type", "Type"),
                        ("source", "Source"),
                        ("destination", "Destination"),
                        ("writable", "RW"),
                    )
                }
                for mount in info.get("Mounts", [])
                if isinstance(mount, dict)
            ]
    except (RuntimeError, ValueError, KeyError, IndexError, TypeError) as exc:
        report["state"] = "unavailable"
        notes.append(str(exc))

    if include_storage:
        try:
            volume = inspect_resource(
                podman, "volume", data["home_volume"], data["id"], notes
            )
            if volume:
                report["storage"]["private_home_state"] = "present"
                mount = volume.get("Mountpoint")
                if mount:
                    if include_filesystems:
                        report["storage"]["home_filesystem"] = filesystem_usage(mount)
                    if scan_storage:
                        size, error = measure_directory(mount, private=True)
                        report["storage"]["private_home_bytes"] = size
                        if error:
                            notes.append("Private home: " + error)
        except (RuntimeError, ValueError, KeyError, IndexError, TypeError) as exc:
            report["storage"]["private_home_state"] = "unavailable"
            notes.append(str(exc))
    return report


def collect_reports(
    workspaces,
    *,
    podman,
    session_state,
    scan_storage=True,
    include_storage=True,
    include_filesystems=True,
    measure_directory=None,
    sample_metrics=True,
    cpu_sampler=None,
):
    now = datetime.now(timezone.utc)
    reports = [
        collect_workspace(
            path,
            data,
            podman=podman,
            session_state=session_state,
            now=now,
            scan_storage=scan_storage,
            include_storage=include_storage,
            include_filesystems=include_filesystems,
            measure_directory=measure_directory,
        )
        for path, data in workspaces
    ]
    for item in reports:
        related = [
            other["workspace_id"]
            for other in reports
            if other["project"] == item["project"]
            and other["workspace_id"] != item["workspace_id"]
        ]
        item["related_workspace_ids"] = related
        if related:
            item["notes"].append(
                "Multiple workspaces reference this project: "
                + ", ".join(related)
                + ". The project marker selects "
                + (item["project_marker_workspace"] or "none")
                + "; no entries were automatically deleted."
            )
    running = [
        item
        for item in reports
        if sample_metrics and item["state"] == "running" and item["container_id"]
    ]
    if running:
        try:
            result = podman(
                "stats",
                "--no-stream",
                "--no-reset",
                "--no-trunc",
                "--format",
                "{{json .ContainerStats}}",
                *(item["container_id"] for item in running),
                capture=True,
                timeout=20,
            )
            samples = [
                json.loads(line) for line in result.stdout.splitlines() if line.strip()
            ]
            samples = {sample["ContainerID"]: sample for sample in samples}
            for item in running:
                sample = samples.get(item["container_id"])
                if sample is None:
                    item["notes"].append(
                        "Live metrics unavailable; container may have stopped during sampling."
                    )
                    continue
                if cpu_sampler is not None:
                    cpu_percent = cpu_sampler.observe(
                        item["container_id"],
                        item.get("started_at"),
                        sample,
                        pressure=item.get("pressure"),
                    )
                else:
                    live_pressure = _pressure_cpu_percent(
                        item.get("pressure"),
                        container_id=item["container_id"],
                        started_at=item.get("started_at"),
                    )
                    cpu_percent = (
                        live_pressure
                        if live_pressure is not None
                        else number(sample.get("CPU"))
                    )
                item["metrics"] = {
                    "cpu_percent": cpu_percent,
                    **{
                        key: number(sample.get(field))
                        for key, field in (
                            ("memory_bytes", "MemUsage"),
                            ("memory_limit_bytes", "MemLimit"),
                            ("memory_percent", "MemPerc"),
                            ("pids", "PIDs"),
                            ("block_read_bytes", "BlockInput"),
                            ("block_write_bytes", "BlockOutput"),
                        )
                    },
                }
        except (RuntimeError, ValueError, KeyError, TypeError) as exc:
            for item in running:
                item["notes"].append("Live metrics unavailable: " + str(exc))
    return {"sampled_at": now.isoformat(), "workspaces": reports}


_MAX_DB_BLOAT_INT = 1 << 62
_HISTORY_ARCHIVE_KEYS = (
    "archive_count",
    "total_bytes",
    "largest_bytes",
    "large_count",
)
_HISTORY_ARCHIVE_KEY_SET = frozenset(_HISTORY_ARCHIVE_KEYS)
_HISTORY_ARCHIVE_LARGE_BYTES = 64 * 1024 * 1024
_HISTORY_ARCHIVE_NOTABLE_TOTAL_BYTES = 1024 * 1024 * 1024
_HISTORY_ARCHIVE_MAX_FILES = 50000


def _validate_history_archives_report(data):
    if type(data) is not dict or set(data) != _HISTORY_ARCHIVE_KEY_SET:
        return None
    validated = {}
    for key in _HISTORY_ARCHIVE_KEYS:
        value = data[key]
        if type(value) is not int or value < 0 or value > _MAX_DB_BLOAT_INT:
            return None
        validated[key] = value
    count = validated["archive_count"]
    total = validated["total_bytes"]
    largest = validated["largest_bytes"]
    large = validated["large_count"]
    if count < 1:
        return None
    if large > count or largest > total:
        return None
    if (large > 0) != (largest >= _HISTORY_ARCHIVE_LARGE_BYTES):
        return None
    if total < large * _HISTORY_ARCHIVE_LARGE_BYTES:
        return None
    if total > largest * count:
        return None
    return validated


def _open_dir_no_follow(abs_dir):
    if (
        not isinstance(abs_dir, str)
        or not abs_dir.startswith("/")
        or abs_dir.startswith("//")
        or "\x00" in abs_dir
        or os.path.normpath(abs_dir) != abs_dir
        or abs_dir == "/"
    ):
        return None
    parts = [seg for seg in abs_dir.split("/") if seg]
    if not parts or any(seg in (".", "..") for seg in parts):
        return None
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    cur_fd = os.open("/", flags)
    try:
        for seg in parts:
            nxt = os.open(seg, flags, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = nxt
        return cur_fd
    except OSError:
        with contextlib.suppress(OSError):
            os.close(cur_fd)
        return None


def inspect_history_archives(workspace_dir):
    """Read-only, bounded size summary of private workspace history/*.json archives."""
    try:
        raw_ws = os.fspath(workspace_dir)
    except TypeError:
        return None
    if (
        not isinstance(raw_ws, str)
        or not raw_ws
        or "\x00" in raw_ws
        or raw_ws.startswith("//")
    ):
        return None
    abs_history = os.path.normpath(os.path.join(os.path.abspath(raw_ws), "history"))
    uid = os.geteuid()
    dir_fd = None
    try:
        dir_fd = _open_dir_no_follow(abs_history)
        if dir_fd is None:
            return None
        dst = os.fstat(dir_fd)
        if not stat.S_ISDIR(dst.st_mode) or dst.st_uid != uid:
            return None
        archive_count = 0
        total_bytes = 0
        largest_bytes = 0
        large_count = 0
        with os.scandir(dir_fd) as entries:
            for idx, entry in enumerate(entries, 1):
                if idx > _HISTORY_ARCHIVE_MAX_FILES:
                    # Fail closed rather than reporting silently truncated totals.
                    return None
                if not entry.name.endswith(".json"):
                    continue
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if (
                    not stat.S_ISREG(st.st_mode)
                    or st.st_uid != uid
                    or st.st_nlink != 1
                    or st.st_size < 0
                ):
                    continue
                size = int(st.st_size)
                archive_count += 1
                total_bytes += size
                if size > largest_bytes:
                    largest_bytes = size
                if size >= _HISTORY_ARCHIVE_LARGE_BYTES:
                    large_count += 1
        if archive_count == 0:
            return None
        return _validate_history_archives_report(
            {
                "archive_count": archive_count,
                "total_bytes": total_bytes,
                "largest_bytes": largest_bytes,
                "large_count": large_count,
            }
        )
    except (OSError, ValueError):
        return None
    finally:
        if dir_fd is not None:
            with contextlib.suppress(OSError):
                os.close(dir_fd)


def format_history_archive_lines(report):
    """Format privacy-safe size hygiene guidance when archives are notably large."""
    validated = _validate_history_archives_report(report)
    if validated is None:
        return []
    count = validated["archive_count"]
    total = validated["total_bytes"]
    largest = validated["largest_bytes"]
    large = validated["large_count"]
    if (
        largest < _HISTORY_ARCHIVE_LARGE_BYTES
        and total < _HISTORY_ARCHIVE_NOTABLE_TOTAL_BYTES
    ):
        return []
    file_label = "file" if count == 1 else "files"
    summary = f"History archives: {count} {file_label} ({byte_size(total)} total)"
    if large > 0:
        sess_label = "session" if large == 1 else "sessions"
        summary += (
            f"; {large} large {sess_label} >= 64 MiB (largest {byte_size(largest)} — "
            "large single sessions slow exit sync; starting fresh sessions keeps exits fast)"
        )
    return [summary]


def print_table(headers, rows):
    values = [tuple(cli_table.cell(cell) for cell in row) for row in (headers, *rows)]
    widths = [max(len(row[column]) for row in values) for column in range(len(headers))]
    for row in values:
        print(
            "  ".join(value.ljust(width) for value, width in zip(row, widths)).rstrip()
        )


def print_tabular_report(report):
    """Display the structured status snapshot without JSON punctuation."""
    print(
        cli_table.fields(
            {name: value for name, value in report.items() if name != "workspaces"}
        )
    )
    for item in report["workspaces"]:
        print("\nWorkspace " + cli_table.cell(item["workspace_id"]))
        displayed = dict(item)
        if displayed.get("standalone"):
            displayed["mode"] = (
                f"standalone (OpenCode {displayed.get('opencode_version') or 'unknown'})"
            )
            displayed["history"] = "local container volume only"
            displayed.pop("host_archive_id", None)
        if "podman_args" in displayed:
            displayed["podman_args"] = cli_table.redacted_options(
                displayed["podman_args"]
            )
        print(cli_table.fields(displayed))
    if not report["workspaces"]:
        print("\nNo oc-box workspaces registered.")


def print_report(report):
    items = report["workspaces"]
    if not items:
        print("No oc-box workspaces registered.")
        return
    print("Resource snapshot: " + cli_table.cell(report["sampled_at"]))
    rows = []
    for item in items:
        metrics = item["metrics"] or {}
        memory = metrics.get("memory_bytes")
        limit = metrics.get("memory_limit_bytes") or item["limits"]["memory_bytes"]
        cpu = metrics.get("cpu_percent")
        rows.append(
            (
                item["workspace_id"],
                item["distro"],
                item["state"],
                f"{cpu:.1f}%" if cpu is not None else "-",
                f"{byte_size(memory)} / {byte_size(limit) if limit else 'unlimited'}",
                str(metrics["pids"]) if metrics.get("pids") is not None else "-",
                duration(item["uptime_seconds"]),
            )
        )
    print_table(
        ("WORKSPACE ID", "DISTRO", "STATE", "CPU", "RAM / LIMIT", "PIDS", "UPTIME"),
        rows,
    )
    print()
    print_table(
        ("WORKSPACE ID", "WRITABLE OS", "PRIVATE HOME", "PROJECT"),
        [
            (
                item["workspace_id"],
                *(
                    byte_size(item["storage"][key])
                    for key in (
                        "writable_layer_bytes",
                        "private_home_bytes",
                        "project_bytes",
                    )
                ),
            )
            for item in items
        ],
    )
    for item in items:
        print(f"\n{cli_table.cell(item['workspace_id'])}")
        if item.get("standalone"):
            version_text = (
                cli_table.cell(item["opencode_version"])
                if item.get("opencode_version")
                else "unknown"
            )
            print(f"  Mode: standalone (OpenCode {version_text})")
            if item.get("verify_runtime"):
                digest = item.get("runtime_digest")
                status_text = (
                    f"verified ({digest[:12]})"
                    if isinstance(digest, str)
                    and re.fullmatch(r"[0-9a-f]{64}", digest) is not None
                    else "enabled (pending first launch)"
                )
                print(f"  Runtime artifact verification: {status_text}")
        print(
            f"  Project: {cli_table.cell(item['project'])} ({cli_table.cell(item['project_status'])})"
        )
        if item["container_project"] != item["project"]:
            print(
                f"  In-container project path: {cli_table.cell(item['container_project'])}"
            )
        container_id = (
            cli_table.cell(item["container_id"]) if item["container_id"] else "missing"
        )
        print(f"  Container: {cli_table.cell(item['container_name'])} ({container_id})")
        storage_driver = (
            cli_table.cell(item["storage_driver"]) if item["storage_driver"] else "n/a"
        )
        print(
            f"  Image: {cli_table.cell(item['image'])} | Storage driver: {storage_driver}"
        )
        cpu_limit = (
            cli_table.cell(item["limits"]["cpu_cores"])
            if item["limits"]["cpu_cores"]
            else "unlimited"
        )
        pids_limit = (
            cli_table.cell(item["limits"]["pids"])
            if item["limits"]["pids"]
            else "unlimited"
        )
        print(f"  Limits: {cpu_limit} CPUs | {pids_limit} processes")
        devices = (
            ", ".join(cli_table.cell(device) for device in item["devices"])
            if isinstance(item.get("devices"), (list, tuple))
            else cli_table.cell(item.get("devices"))
        )
        print("  Devices: " + (devices or "none"))
        redacted_args = cli_table.redacted_options(item.get("podman_args", []))
        print(
            "  Additional Podman options: "
            + (" ".join(cli_table.cell(arg) for arg in redacted_args) or "none")
        )
        session_id = (
            cli_table.cell(item["session_id"]) if item["session_id"] else "none"
        )
        print(
            f"  Session: {session_id} | Recorded sessions: {cli_table.cell(item['recorded_sessions'])}"
        )
        if item.get("standalone"):
            print("  History: local container volume only")
        else:
            host_archive = (
                cli_table.cell(item["host_archive_id"])
                if item["host_archive_id"]
                else "not recorded"
            )
            print(f"  Host archive: {host_archive}")
        created_at = cli_table.cell(item["created_at"]) if item["created_at"] else "n/a"
        restarts = (
            cli_table.cell(item["restarts"]) if item["restarts"] is not None else "n/a"
        )
        print(f"  Created: {created_at} | Restarts: {restarts}")
        metrics = item["metrics"] or {}
        print(
            f"  Block I/O read/write: {byte_size(metrics.get('block_read_bytes'))} / {byte_size(metrics.get('block_write_bytes'))}"
        )
        print(
            f"  Rootfs including shared image layers: {byte_size(item['storage']['rootfs_bytes'])}"
        )
        for key, label in (
            ("project_filesystem", "Project filesystem"),
            ("home_filesystem", "Podman home filesystem"),
        ):
            disk = item["storage"][key]
            if disk:
                print(
                    f"  {label}: {byte_size(disk['used_bytes'])} used / {byte_size(disk['total_bytes'])} total; {byte_size(disk['free_bytes'])} free"
                )
        if item["exit_code"] is not None:
            print(f"  Last exit: {cli_table.cell(item['exit_code'])}")
        if item["oom_killed"]:
            print("  Last exit involved an out-of-memory kill.")
        if item["health"]:
            print(f"  Health: {cli_table.cell(item['health'])}")
        for line in format_history_archive_lines(item.get("history_archives")):
            print("  " + cli_table.cell(line))
        for note in item["notes"]:
            print("  Note: " + cli_table.cell(note))
    print(
        "\nCPU is a sampled percentage (100% = one CPU); stopped containers have no live sample."
    )
    print(
        "Storage sizes exclude shared image layers from WRITABLE OS; Btrfs CoW/compression can affect physical accounting."
    )
    print(
        "Network counters are omitted because rootless pasta networking does not reliably expose them."
    )

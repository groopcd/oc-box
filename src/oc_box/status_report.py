"""Read-only host-side resource reporting for oc-box workspaces."""

from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import time
import urllib.parse

if __package__:
    from . import dependencies, resource_monitor, workspace_identity
else:
    import workspace_identity
    import dependencies
    import resource_monitor

LABEL = "io.oc-box.workspace"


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
    try:
        project.stat()
        if not project.is_dir() or project.is_symlink():
            return "replaced directory", None
        marker = project / ".oc-box-id"
        if marker.is_symlink() or (marker.exists() and not marker.is_file()):
            return "invalid marker", None
        selected = marker.read_text().strip() if marker.is_file() else None
        if selected is not None and not re.fullmatch(r"[0-9a-f]{32}", selected):
            return "invalid marker", None
        if selected is not None and selected != data["id"]:
            return "marker mismatch", selected
        if selected is None:
            return "marker missing", None
        if not workspace_identity.same_project(data, project):
            return "identity changed", selected
        return "present", selected
    except FileNotFoundError:
        return "missing directory", None
    except UnicodeError:
        return "invalid marker", None
    except OSError:
        return "inaccessible", None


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
        "podman_args": data.get("podman_args", []),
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
                item["metrics"] = {
                    key: number(sample.get(field))
                    for key, field in (
                        ("cpu_percent", "CPU"),
                        ("memory_bytes", "MemUsage"),
                        ("memory_limit_bytes", "MemLimit"),
                        ("memory_percent", "MemPerc"),
                        ("pids", "PIDs"),
                        ("block_read_bytes", "BlockInput"),
                        ("block_write_bytes", "BlockOutput"),
                    )
                }
        except (RuntimeError, ValueError, KeyError, TypeError) as exc:
            for item in running:
                item["notes"].append("Live metrics unavailable: " + str(exc))
    return {"sampled_at": now.isoformat(), "workspaces": reports}


V2_DB_BLOAT_KEYS = (
    "db_bytes",
    "wal_bytes",
    "freelist_bytes",
    "workspace_sessions",
    "workspace_part_bytes",
    "other_existing_sessions",
    "other_existing_part_bytes",
    "deleted_dir_count",
    "deleted_dir_sessions",
    "deleted_dir_part_bytes",
    "legacy_v1_rows",
    "legacy_v1_bytes",
)
_V2_DB_BLOAT_KEY_SET = frozenset(V2_DB_BLOAT_KEYS)
_MAX_DB_BLOAT_JSON_BYTES = 16384
_MAX_DB_BLOAT_INT = 1 << 62
_DB_BLOAT_NOTABLE_TOTAL_BYTES = 64 * 1024 * 1024
_DB_BLOAT_NOTABLE_WAL_BYTES = 16 * 1024 * 1024
_DB_BLOAT_NOTABLE_FREELIST_BYTES = 1024 * 1024

V2_DB_BLOAT_PROBE = (
    "import json,os,sqlite3,stat,sys,time,urllib.parse\n"
    "def main():\n"
    " if len(sys.argv)<3:return\n"
    " p,ws=sys.argv[1],sys.argv[2]\n"
    " to=5.0\n"
    " if len(sys.argv)>=4:\n"
    "  try:to=float(sys.argv[3])\n"
    "  except ValueError:return\n"
    " if not p or '\\x00' in p or not (to>0 and to<3600):return\n"
    " fd=None;conn=None\n"
    " try:\n"
    "  fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)\n"
    "  st=os.fstat(fd)\n"
    "  if not stat.S_ISREG(st.st_mode):return\n"
    "  ap=os.path.abspath(p)\n"
    "  lst=os.lstat(ap)\n"
    "  if (lst.st_dev,lst.st_ino)!=(st.st_dev,st.st_ino):return\n"
    "  sc={}\n"
    "  for suf in ('-wal','-shm','-journal'):\n"
    "   try:sst=os.lstat(ap+suf)\n"
    "   except FileNotFoundError:sc[suf]=None;continue\n"
    "   if not stat.S_ISREG(sst.st_mode):return\n"
    "   sc[suf]=sst.st_size\n"
    "  wb=sc['-wal'] or 0\n"
    "  base='file:'+urllib.parse.quote(ap,safe='/')\n"
    "  uri=base+('?mode=ro&vfs=unix&readonly_shm=1' if wb>0 and sc['-shm'] is not None and sc['-journal'] is None else '?mode=ro&immutable=1')\n"
    "  dl=time.monotonic()+to\n"
    "  conn=sqlite3.connect(uri,uri=True,timeout=min(0.2,to),isolation_level=None,cached_statements=0)\n"
    "  conn.set_progress_handler(lambda:int(time.monotonic()>=dl),1000)\n"
    "  conn.execute('PRAGMA trusted_schema=OFF')\n"
    "  conn.execute('PRAGMA query_only=ON')\n"
    "  if conn.execute('PRAGMA trusted_schema').fetchone()!=(0,) or conn.execute('PRAGMA query_only').fetchone()!=(1,):return\n"
    "  tbls={r[0] for r in conn.execute(\"SELECT name FROM main.sqlite_master WHERE type='table'\").fetchall()}\n"
    "  if 'session_v2' not in tbls:return\n"
    "  s2c={r[1] for r in conn.execute(\"PRAGMA main.table_info('session_v2')\").fetchall()}\n"
    "  if not {'id','directory'}<=s2c:return\n"
    "  ps=conn.execute('PRAGMA main.page_size').fetchone()\n"
    "  fc=conn.execute('PRAGMA main.freelist_count').fetchone()\n"
    "  if not ps or not fc or type(ps[0]) is not int or type(fc[0]) is not int or ps[0]<0 or fc[0]<0:return\n"
    "  has_sp='session_part' in tbls and {'session_id','data'}<={r[1] for r in conn.execute(\"PRAGMA main.table_info('session_part')\").fetchall()}\n"
    "  q=('SELECT s.directory,COUNT(s.id),COALESCE(SUM(COALESCE(p.b,0)),0) FROM main.session_v2 AS s LEFT JOIN (SELECT session_id,SUM(length(CAST(data AS BLOB))) AS b FROM main.session_part GROUP BY session_id) AS p ON p.session_id=s.id GROUP BY s.directory' if has_sp else 'SELECT directory,COUNT(id),0 FROM main.session_v2 GROUP BY directory')\n"
    "  wn=os.path.normpath(ws) if ws else ''\n"
    "  ws_s=ws_b=oe_s=oe_b=dd_s=dd_b=0;dds=set()\n"
    "  for d,cnt,pb in conn.execute(q).fetchall():\n"
    "   cnt=int(cnt);pb=int(pb)\n"
    "   if isinstance(d,str) and (d==ws or (d and wn and os.path.normpath(d)==wn)):\n"
    "    ws_s+=cnt;ws_b+=pb\n"
    "   else:\n"
    "    ex=False\n"
    "    if isinstance(d,str) and d:\n"
    "     try:ex=os.path.exists(d)\n"
    "     except (OSError,ValueError):ex=False\n"
    "    if ex:oe_s+=cnt;oe_b+=pb\n"
    "    else:dds.add(os.path.normpath(d) if isinstance(d,str) and d else '');dd_s+=cnt;dd_b+=pb\n"
    "  lr=lb=0\n"
    "  for t in ('message','part'):\n"
    "   if t not in tbls:continue\n"
    "   tc={r[1] for r in conn.execute(f\"PRAGMA main.table_info('{t}')\").fetchall()}\n"
    "   if 'data' in tc:\n"
    "    r=conn.execute(f'SELECT COUNT(*),COALESCE(SUM(length(CAST(data AS BLOB))),0) FROM main.\"{t}\"').fetchone()\n"
    "    lr+=int(r[0]);lb+=int(r[1])\n"
    "   else:\n"
    "    r=conn.execute(f'SELECT COUNT(*) FROM main.\"{t}\"').fetchone()\n"
    "    lr+=int(r[0])\n"
    "  out={'db_bytes':int(st.st_size),'wal_bytes':int(wb),'freelist_bytes':int(ps[0]*fc[0]),'workspace_sessions':ws_s,'workspace_part_bytes':ws_b,'other_existing_sessions':oe_s,'other_existing_part_bytes':oe_b,'deleted_dir_count':len(dds),'deleted_dir_sessions':dd_s,'deleted_dir_part_bytes':dd_b,'legacy_v1_rows':lr,'legacy_v1_bytes':lb}\n"
    "  if any(type(v) is not int or v<0 for v in out.values()):return\n"
    "  sys.stdout.write(json.dumps(out,sort_keys=True,separators=(',',':'))+'\\n')\n"
    " except Exception:return\n"
    " finally:\n"
    "  if conn is not None:\n"
    "   try:conn.close()\n"
    "   except Exception:pass\n"
    "  if fd is not None:\n"
    "   try:os.close(fd)\n"
    "   except OSError:pass\n"
    "main()\n"
)


def _validate_db_bloat_report(data):
    if type(data) is not dict or set(data) != _V2_DB_BLOAT_KEY_SET:
        return None
    validated = {}
    for key in V2_DB_BLOAT_KEYS:
        value = data[key]
        if type(value) is not int or value < 0 or value > _MAX_DB_BLOAT_INT:
            return None
        validated[key] = value
    return validated


def parse_db_bloat_report(raw_json):
    """Strictly validate one bounded JSON V2 DB bloat report, or return None."""
    if isinstance(raw_json, bytes):
        if len(raw_json) > _MAX_DB_BLOAT_JSON_BYTES:
            return None
        try:
            text = raw_json.decode("utf-8")
        except UnicodeDecodeError:
            return None
    elif isinstance(raw_json, str):
        if (
            len(raw_json.encode("utf-8", errors="surrogatepass"))
            > _MAX_DB_BLOAT_JSON_BYTES
        ):
            return None
        text = raw_json
    else:
        return None
    text = text.strip()
    if not text:
        return None
    try:
        parsed = json.loads(text)
    except ValueError:
        return None
    return _validate_db_bloat_report(parsed)


def inspect_v2_db_bloat(db_path, workspace_directory, *, timeout=5.0):
    """Read-only inspection of OpenCode V2 SQLite DB bloat; returns closed ints or None."""
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        return None
    try:
        db_str = os.fspath(db_path)
    except TypeError:
        return None
    if not isinstance(db_str, str) or not db_str or "\x00" in db_str:
        return None
    ws_raw = ""
    if workspace_directory is not None:
        try:
            ws_val = os.fspath(workspace_directory)
        except TypeError:
            return None
        if not isinstance(ws_val, str) or "\x00" in ws_val:
            return None
        ws_raw = ws_val
    try:
        import sqlite3
    except ImportError:
        return None

    fd = None
    conn = None
    try:
        fd = os.open(db_str, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        abs_path = os.path.abspath(db_str)
        lst = os.lstat(abs_path)
        if (lst.st_dev, lst.st_ino) != (st.st_dev, st.st_ino):
            return None
        sidecars = {}
        for suffix in ("-wal", "-shm", "-journal"):
            try:
                sst = os.lstat(abs_path + suffix)
            except FileNotFoundError:
                sidecars[suffix] = None
                continue
            if not stat.S_ISREG(sst.st_mode):
                return None
            sidecars[suffix] = sst.st_size
        wal_bytes = sidecars["-wal"] or 0
        base_uri = "file:" + urllib.parse.quote(abs_path, safe="/")
        if (
            wal_bytes > 0
            and sidecars["-shm"] is not None
            and sidecars["-journal"] is None
        ):
            uri = base_uri + "?mode=ro&vfs=unix&readonly_shm=1"
        else:
            uri = base_uri + "?mode=ro&immutable=1"

        deadline = time.monotonic() + float(timeout)
        conn = sqlite3.connect(
            uri,
            uri=True,
            timeout=min(0.2, float(timeout)),
            isolation_level=None,
            cached_statements=0,
        )
        conn.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
        conn.execute("PRAGMA trusted_schema=OFF")
        conn.execute("PRAGMA query_only=ON")
        if conn.execute("PRAGMA trusted_schema").fetchone() != (0,) or conn.execute(
            "PRAGMA query_only"
        ).fetchone() != (1,):
            return None

        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM main.sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        if "session_v2" not in tables:
            return None
        session_cols = {
            row[1]
            for row in conn.execute("PRAGMA main.table_info('session_v2')").fetchall()
        }
        if not {"id", "directory"} <= session_cols:
            return None

        page_size_row = conn.execute("PRAGMA main.page_size").fetchone()
        freelist_row = conn.execute("PRAGMA main.freelist_count").fetchone()
        if (
            not page_size_row
            or not freelist_row
            or type(page_size_row[0]) is not int
            or type(freelist_row[0]) is not int
            or page_size_row[0] < 0
            or freelist_row[0] < 0
        ):
            return None
        freelist_bytes = page_size_row[0] * freelist_row[0]

        has_session_part = "session_part" in tables and {"session_id", "data"} <= {
            row[1]
            for row in conn.execute("PRAGMA main.table_info('session_part')").fetchall()
        }
        if has_session_part:
            query = (
                "SELECT s.directory, COUNT(s.id), COALESCE(SUM(COALESCE(p.part_bytes, 0)), 0) "
                "FROM main.session_v2 AS s "
                "LEFT JOIN ("
                "  SELECT session_id, SUM(length(CAST(data AS BLOB))) AS part_bytes "
                "  FROM main.session_part GROUP BY session_id"
                ") AS p ON p.session_id = s.id "
                "GROUP BY s.directory"
            )
        else:
            query = (
                "SELECT directory, COUNT(id), 0 FROM main.session_v2 GROUP BY directory"
            )

        ws_norm = os.path.normpath(ws_raw) if ws_raw else ""
        workspace_sessions = 0
        workspace_part_bytes = 0
        other_existing_sessions = 0
        other_existing_part_bytes = 0
        deleted_dirs = set()
        deleted_dir_sessions = 0
        deleted_dir_part_bytes = 0

        for directory, count, part_bytes in conn.execute(query).fetchall():
            sess_count = int(count)
            sess_bytes = int(part_bytes)
            if isinstance(directory, str) and (
                directory == ws_raw
                or (directory and ws_norm and os.path.normpath(directory) == ws_norm)
            ):
                workspace_sessions += sess_count
                workspace_part_bytes += sess_bytes
            else:
                exists = False
                if isinstance(directory, str) and directory:
                    try:
                        exists = os.path.exists(directory)
                    except (OSError, ValueError):
                        exists = False
                if exists:
                    other_existing_sessions += sess_count
                    other_existing_part_bytes += sess_bytes
                else:
                    deleted_dirs.add(
                        os.path.normpath(directory)
                        if isinstance(directory, str) and directory
                        else ""
                    )
                    deleted_dir_sessions += sess_count
                    deleted_dir_part_bytes += sess_bytes

        legacy_v1_rows = 0
        legacy_v1_bytes = 0
        for table in ("message", "part"):
            if table not in tables:
                continue
            cols = {
                row[1]
                for row in conn.execute(f"PRAGMA main.table_info('{table}')").fetchall()
            }
            if "data" in cols:
                row = conn.execute(
                    f'SELECT COUNT(*), COALESCE(SUM(length(CAST(data AS BLOB))), 0) FROM main."{table}"'
                ).fetchone()
                legacy_v1_rows += int(row[0])
                legacy_v1_bytes += int(row[1])
            else:
                row = conn.execute(f'SELECT COUNT(*) FROM main."{table}"').fetchone()
                legacy_v1_rows += int(row[0])

        return _validate_db_bloat_report(
            {
                "db_bytes": int(st.st_size),
                "wal_bytes": int(wal_bytes),
                "freelist_bytes": int(freelist_bytes),
                "workspace_sessions": workspace_sessions,
                "workspace_part_bytes": workspace_part_bytes,
                "other_existing_sessions": other_existing_sessions,
                "other_existing_part_bytes": other_existing_part_bytes,
                "deleted_dir_count": len(deleted_dirs),
                "deleted_dir_sessions": deleted_dir_sessions,
                "deleted_dir_part_bytes": deleted_dir_part_bytes,
                "legacy_v1_rows": legacy_v1_rows,
                "legacy_v1_bytes": legacy_v1_bytes,
            }
        )
    except (OSError, sqlite3.Error, ValueError, TypeError):
        return None
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def format_db_bloat_lines(report):
    """Format concise human-readable DB bloat lines when DB size or bloat is notable."""
    validated = _validate_db_bloat_report(report)
    if validated is None:
        return []
    db_bytes = validated["db_bytes"]
    wal_bytes = validated["wal_bytes"]
    freelist_bytes = validated["freelist_bytes"]
    total_bytes = db_bytes + wal_bytes
    ws_sessions = validated["workspace_sessions"]
    ws_part_bytes = validated["workspace_part_bytes"]
    other_sessions = validated["other_existing_sessions"]
    other_part_bytes = validated["other_existing_part_bytes"]
    deleted_dirs = validated["deleted_dir_count"]
    deleted_sessions = validated["deleted_dir_sessions"]
    deleted_part_bytes = validated["deleted_dir_part_bytes"]
    legacy_rows = validated["legacy_v1_rows"]
    legacy_bytes = validated["legacy_v1_bytes"]

    notable_freelist = freelist_bytes >= _DB_BLOAT_NOTABLE_FREELIST_BYTES or (
        db_bytes > 0 and freelist_bytes > 0 and freelist_bytes * 5 >= db_bytes
    )
    notable = (
        total_bytes >= _DB_BLOAT_NOTABLE_TOTAL_BYTES
        or wal_bytes >= _DB_BLOAT_NOTABLE_WAL_BYTES
        or notable_freelist
        or other_sessions > 0
        or deleted_dirs > 0
        or deleted_sessions > 0
        or deleted_part_bytes > 0
        or legacy_rows > 0
        or legacy_bytes > 0
    )
    if not notable:
        return []

    size_parts = [f"{byte_size(db_bytes)} DB"]
    if wal_bytes:
        size_parts.append(f"{byte_size(wal_bytes)} WAL")
    if freelist_bytes:
        size_parts.append(f"{byte_size(freelist_bytes)} freelist")
    ws_label = "session" if ws_sessions == 1 else "sessions"
    lines = [
        f"V2 database: {byte_size(total_bytes)} ({', '.join(size_parts)}); "
        f"workspace: {ws_sessions} {ws_label} ({byte_size(ws_part_bytes)} parts)"
    ]

    foreign_parts = []
    if other_sessions > 0:
        other_label = "session" if other_sessions == 1 else "sessions"
        foreign_parts.append(
            f"other directories: {other_sessions} {other_label} ({byte_size(other_part_bytes)} parts)"
        )
    if deleted_dirs > 0 or deleted_sessions > 0 or deleted_part_bytes > 0:
        dir_label = "dir" if deleted_dirs == 1 else "dirs"
        del_label = "session" if deleted_sessions == 1 else "sessions"
        foreign_parts.append(
            f"deleted directories: {deleted_dirs} {dir_label}, {deleted_sessions} {del_label} ({byte_size(deleted_part_bytes)} parts)"
        )
    if foreign_parts:
        lines.append("V2 database foreign/stale sessions: " + "; ".join(foreign_parts))

    if legacy_rows > 0 or legacy_bytes > 0:
        row_label = "row" if legacy_rows == 1 else "rows"
        lines.append(
            f"V2 database legacy V1 tables: {legacy_rows} {row_label} ({byte_size(legacy_bytes)})"
        )

    return lines


def print_table(headers, rows):
    values = [headers, *rows]
    widths = [max(len(row[column]) for row in values) for column in range(len(headers))]
    for row in values:
        print(
            "  ".join(value.ljust(width) for value, width in zip(row, widths)).rstrip()
        )


def print_tabular_report(report):
    """Display the structured status snapshot without JSON punctuation."""
    if __package__:
        from . import cli_table
    else:
        import cli_table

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
    print("Resource snapshot: " + report["sampled_at"])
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
        print(f"\n{item['workspace_id']}")
        if item.get("standalone"):
            print(
                f"  Mode: standalone (OpenCode {item.get('opencode_version') or 'unknown'})"
            )
            if item.get("verify_runtime"):
                digest = item.get("runtime_digest")
                status_text = (
                    f"verified ({digest[:12]})"
                    if isinstance(digest, str)
                    and re.fullmatch(r"[0-9a-f]{64}", digest) is not None
                    else "enabled (pending first launch)"
                )
                print(f"  Runtime artifact verification: {status_text}")
        print(f"  Project: {item['project']} ({item['project_status']})")
        if item["container_project"] != item["project"]:
            print(f"  In-container project path: {item['container_project']}")
        print(
            f"  Container: {item['container_name']} ({item['container_id'] or 'missing'})"
        )
        print(
            f"  Image: {item['image']} | Storage driver: {item['storage_driver'] or 'n/a'}"
        )
        print(
            f"  Limits: {item['limits']['cpu_cores'] or 'unlimited'} CPUs | {item['limits']['pids'] or 'unlimited'} processes"
        )
        print("  Devices: " + (", ".join(item["devices"]) or "none"))
        print(
            "  Additional Podman options: " + (" ".join(item["podman_args"]) or "none")
        )
        print(
            f"  Session: {item['session_id'] or 'none'} | Recorded sessions: {item['recorded_sessions']}"
        )
        if item.get("standalone"):
            print("  History: local container volume only")
        else:
            print(f"  Host archive: {item['host_archive_id'] or 'not recorded'}")
        print(
            f"  Created: {item['created_at'] or 'n/a'} | Restarts: {item['restarts'] if item['restarts'] is not None else 'n/a'}"
        )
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
            print(f"  Last exit: {item['exit_code']}")
        if item["oom_killed"]:
            print("  Last exit involved an out-of-memory kill.")
        if item["health"]:
            print(f"  Health: {item['health']}")
        for line in format_db_bloat_lines(item.get("db_bloat")):
            print("  " + line)
        for note in item["notes"]:
            print("  Note: " + note)
    print(
        "\nCPU is a sampled percentage (100% = one CPU); stopped containers have no live sample."
    )
    print(
        "Storage sizes exclude shared image layers from WRITABLE OS; Btrfs CoW/compression can affect physical accounting."
    )
    print(
        "Network counters are omitted because rootless pasta networking does not reliably expose them."
    )

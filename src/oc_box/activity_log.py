"""Private, bounded activity metadata; never a transcript or error log.

Only fixed event categories, workspace IDs and bounded numeric measurements are
accepted. Diagnostic failures are deliberately silent and cannot turn a successful
lifecycle operation into a failure. ``root`` is the *state* root; the journal
lives in its private ``log/`` directory by default. No reader creates files.
"""

import errno
import fcntl
import io
import json
import os
import re
import signal
import stat
import time
from collections import deque
from contextlib import contextmanager, nullcontext
from datetime import datetime, timezone
from pathlib import Path

if __package__:
    from .log_config import load
else:
    from log_config import load

PREPARATION_TASKS = {
    "container-image": "Creating container and pulling its image if needed",
    "baseline-packages": "Installing container baseline packages",
    "baseline-tools": "Setting up container runtime tools",
    "native-cli-install": "Installing the matching OpenCode CLI",
    "plugin-dependencies": "Installing OpenCode plugin dependencies",
    "native-preflight": "Checking an isolated OpenCode runtime",
    "native-preflight-stage": "Staging the exact native CLI and SDK",
    "native-preflight-probe": "Verifying the required Build plugin offline",
    "native-preflight-cleanup": "Verifying native preflight cleanup",
}
PREPARATION_EVENTS = frozenset({"preparation.started", "preparation.finished"})
PREPARATION_COMMANDS = ("start", "reset", "sync", "web", "runtime-check")
PREPARATION_DETAIL_EVENT = "preparation.detail"
_DETAIL_STEPS = {
    "native-cli-install": {"npm-cli-install": "Installing the matching CLI with npm"},
    "plugin-dependencies": {
        "npm-lock": "Resolving the npm lock",
        "npm-install": "Installing npm dependencies",
        "sdk-lock-check": "Checking the SDK lock",
        "sdk-installed-check": "Checking the installed SDK",
    },
    "native-preflight-stage": {
        "stage-helper": "Running isolated staging",
        "cli-package-staging": "Staging the native CLI package",
        "cli-artifact-verification": "Verifying the native CLI artifact",
        "sdk-lock-generation": "Resolving the isolated SDK lock",
        "sdk-lock-verification": "Verifying the isolated SDK lock",
        "sdk-materialization": "Installing the isolated SDK",
        "sdk-installed-tree-verification": "Verifying the installed SDK",
    },
    "native-preflight-probe": {
        "probe-helper": "Running the isolated probe",
        "cli-artifact-verification": "Rechecking the native CLI artifact",
        "sdk-installed-tree-verification": "Rechecking the installed SDK",
        "offline-build": "Checking Build offline",
        "native-process-cleanup": "Checking native process cleanup",
    },
    "native-preflight-cleanup": {
        "stage-container-cleanup": "Checking staging container cleanup",
        "probe-container-cleanup": "Checking probe container cleanup",
        "scratch-directory-cleanup": "Checking isolated scratch cleanup",
    },
}
# Why a Factory sandbox launch or agent server failed: a step, and an errno,
# signal or fixed word. These rows have their own ring, because older launchers
# refuse to write beside records they do not know.
FACTORY_EVENT = "factory.failed"
FACTORY_STEPS = frozenset(
    (
        "platform kernel landlock userns mounts network seccomp layout setup "
        "descriptors paths walk fork init command exec launch forwarder "
        "server-start server-request server-exit reap engine"
    ).split()
)
FACTORY_CAUSES = frozenset(
    (
        *errno.errorcode.values(),
        *(number.name for number in signal.Signals),
        *"check timeout closed exit invalid http other".split(),
        *"OSError ValueError TypeError KeyError IndexError AttributeError".split(),
        *"RuntimeError MemoryError RecursionError UnicodeDecodeError".split(),
        *"JSONDecodeError RemoteDisconnected BadStatusLine IncompleteRead".split(),
    )
)
_DETAIL_CODES = frozenset({"started", "success", "failure", "timeout", "unavailable"})
_DETAIL_STREAM = frozenset({"stdout", "stderr"})
_DETAIL_STREAM_CODES = frozenset({"omitted", "output-limit"})

EVENTS = frozenset(
    {
        "command.started",
        "command.finished",
        "command.failed",
        "tui.started",
        "tui.finished",
        "session.archived",
        "session.unarchived",
        "session.deleted",
        "session.favorited",
        "lifecycle.stage",
        "lifecycle.notice",
        *PREPARATION_EVENTS,
        "history.cancel",
        "history.wait",
        "history.pass",
        "history.recovery",
        "history.result",
        FACTORY_EVENT,
    }
)
COMMANDS = frozenset(
    {
        "start",
        "stop",
        "sync",
        "reset",
        "repair",
        "terminal",
        "web",
        "upgrade",
        "secrets",
        "credentials",
        "backup",
        "backup-info",
        "restore",
        "purge",
        "list",
        "distros",
        "status",
        "doctor",
        "runtime-check",
        "completion",
        "tui",
        "sessions",
    }
)
OUTCOMES = frozenset({"success", "failure", "cancelled", "refused", "unavailable"})
LEVELS = ("debug", "info", "warn", "error")
STAGES = frozenset(
    {
        "backend",
        "version",
        "workspace",
        "container",
        "credentials",
        "configuration",
        "bootstrap",
        "dependencies",
        "service",
        "session",
        "client",
        "history-cancel",
        "history-wait",
        "history-sync",
        "history-recovery",
        "standalone",
        "private-endpoint",
        "post-stop-reader",
        "foreground-query",
        "background-query",
        "poll-delay",
        "shutdown",
        *PREPARATION_TASKS,
    }
)
REASONS = frozenset(
    {
        "timeout",
        "transport",
        "pending",
        "verification",
        "unsupported-version",
        "cleanup-unverified",
        "cancelled",
        "refused",
        "startup-failed",
        "holder-active",
        "schema",
        "io",
        "interrupted",
        "not-needed",
        "sync-failed",
        "scope-unavailable",
        "client-failed",
        "source-unavailable",
        "stop-requested",
        "video-state",
        "machine-state",
        "blob-state",
        "host-service-state",
        "build-plugin-failed",
        "stage-image",
        "scratch-creation",
        "write-unclean",
    }
)
METRICS = frozenset(
    {
        "sessions",
        "exported",
        "unchanged",
        "updated",
        "pending",
        "interrupted",
        "inventory_ms",
        "db_hash_ms",
        "archive_check_ms",
        "export_ms",
        "archive_ms",
        "destination_ms",
        "db_fastpath_hits",
        "foreground",
        "jobs_running",
        "jobs_completed",
        "jobs_error",
        "jobs_cancelled",
        "shell",
        "subagent",
        "image",
        "video",
        "codemode",
        "complete_pairs",
        "foreground_queries",
        "background_queries",
        "foreground_total_ms",
        "foreground_max_ms",
        "background_total_ms",
        "background_max_ms",
        "remaining_ms",
        "last_complete_age_ms",
        "opencode_major",
        "opencode_minor",
        "opencode_patch",
        "pending_assistant_tail",
        "pending_running_shell",
        "pending_running_compaction",
        "pending_active_session",
        "pending_source_changed",
        "pending_unavailable",
        "bg_synced",
        "bg_cli_fallback",
        "bg_skipped_busy",
        "bg_deferred_host",
        "bg_deferred_large",
        "bg_errors",
    }
)
MAX_METRIC_VALUE = 2**31 - 1

_FILE = "activity.jsonl"
_LOCK = "activity.lock"
_PRUNE = ".activity.prune"
_PREPARATION_DIRECTORY = "preparation"
_PREPARATION_DETAIL_DIRECTORY = "preparation-details"
_FACTORY_DIRECTORY = "factory"
_MAX_FILE_BYTES = 256 * 1024
_BACKUP_COUNT = 3
# Safety bounds are independent of the current write/retention policy.
_HARD_FILE_BYTES = 4 * 1024 * 1024
_HARD_TOTAL_BYTES = 16 * 1024 * 1024
_HARD_FILE_COUNT = 16
_MAX_RECORD_BYTES = 1024
_MAX_READ_EVENTS = 10000
_LOCK_TIMEOUT = 0.25
_DISPLAY_FIELDS = (
    "command",
    "workspace",
    "stage",
    "outcome",
    "reason",
    "exit_code",
    "duration_ms",
)
_FIELDS = frozenset({"timestamp", "event", "level", "metrics", *_DISPLAY_FIELDS})
_DETAIL_REQUIRED = frozenset(
    {"timestamp", "event", "command", "stage", "step", "source", "code"}
)
_DETAIL_FIELDS = _DETAIL_REQUIRED | {"workspace", "count", "exit_code", "duration_ms"}
_FACTORY_FIELDS = frozenset(
    {"timestamp", "event", "level", "workspace", "step", "cause"}
)
_WORKSPACE = re.compile(r"[0-9a-f]{32}\Z")
_TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z\Z")


def _root(root):
    if root is None:
        env_root = os.environ.get("OC_BOX_STATE_HOME")
        if env_root is not None:
            candidate = Path(env_root)
            if not env_root or candidate.anchor != "/" or ".." in candidate.parts:
                raise ValueError("Invalid activity directory")
            root = candidate
        else:
            raw_xdg = os.environ.get("XDG_STATE_HOME", "")
            xdg = Path(raw_xdg) if raw_xdg else None
            if xdg is None or xdg.anchor != "/" or ".." in xdg.parts:
                base = Path.home() / ".local/state"
            else:
                base = xdg
            root = base / "oc-box"
    # Do not resolve symlinks: every component is opened with O_NOFOLLOW below.
    path = Path(root).expanduser().absolute()
    if path.anchor != "/" or ".." in path.parts:
        raise ValueError("Invalid activity directory")
    return path


def _policy():
    return load(default_file_size=_MAX_FILE_BYTES, default_max_files=_BACKUP_COUNT + 1)


def log_path(root=None) -> Path:
    """Return the selected active path without opening or creating any log files."""
    return _log_path(root, _policy())


def _log_path(root, policy):
    override = policy.directory
    return (override if override is not None else _root(root) / "log") / _FILE


def _private_directory(fd, *, state_root=False):
    info = os.fstat(fd)
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
        or (
            bool(stat.S_IMODE(info.st_mode) & 0o022)
            if state_root
            else stat.S_IMODE(info.st_mode) != 0o700
        )
    ):
        raise ValueError("Unsafe activity directory")


@contextmanager
def _open_directory(path, *, create, allow_missing=False):
    leaf_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    ancestor_flags = (
        getattr(os, "O_PATH", os.O_RDONLY)
        | os.O_DIRECTORY
        | os.O_NOFOLLOW
        | os.O_CLOEXEC
    )
    parts = path.parts[1:]
    fd = os.open(path.anchor, ancestor_flags if parts else leaf_flags)
    try:
        for index, component in enumerate(parts, 1):
            flags = leaf_flags if index == len(parts) else ancestor_flags
            try:
                child = os.open(component, flags, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    if not allow_missing:
                        raise
                    yield None
                    return
                try:
                    os.mkdir(component, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                child = os.open(component, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


@contextmanager
def _log_directory(root, *, create, policy=None):
    override = (_policy() if policy is None else policy).directory
    path = override if override is not None else _root(root)
    with _open_directory(path, create=create) as fd:
        if override is None:
            # Older registrations can have an owned 0755 state root. Preserve it;
            # the journal itself remains in a strictly private child directory.
            _private_directory(fd, state_root=True)
            if create:
                try:
                    os.mkdir("log", 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
            flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
            child = os.open("log", flags, dir_fd=fd)
            try:
                _private_directory(child)
                yield child
            finally:
                os.close(child)
        else:
            _private_directory(fd)
            yield fd


@contextmanager
def _journal_directory(root, *, create, policy, ring):
    with _log_directory(root, create=create, policy=policy) as parent:
        if ring == "activity":
            yield parent
            return
        # Older launchers can append to either existing ring during an
        # upgrade. Never mix detailed, preparation or Factory rows into those.
        name = {
            "detail": _PREPARATION_DETAIL_DIRECTORY,
            "preparation": _PREPARATION_DIRECTORY,
            "factory": _FACTORY_DIRECTORY,
        }[ring]
        if create:
            try:
                os.mkdir(name, 0o700, dir_fd=parent)
            except FileExistsError:
                pass
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        child = os.open(name, flags, dir_fd=parent)
        try:
            _private_directory(child)
            yield child
        finally:
            os.close(child)


def _check_file(info):
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_nlink != 1
        or stat.S_IMODE(info.st_mode) != 0o600
    ):
        raise ValueError("Unsafe activity file")


def _open_file(directory, name, *, create=False, writable=False, exclusive=False):
    flags = (
        (os.O_RDWR if writable else os.O_RDONLY)
        | os.O_NOFOLLOW
        | os.O_CLOEXEC
        | os.O_NONBLOCK
    )
    if create:
        flags |= os.O_CREAT
    if exclusive:
        flags |= os.O_EXCL
    fd = os.open(name, flags, 0o600, dir_fd=directory)
    try:
        _check_file(os.fstat(fd))
        return fd
    except Exception:
        os.close(fd)
        raise


@contextmanager
def _locked(directory, *, write, custom=False):
    if not custom:
        fd = _open_file(directory, _LOCK, create=write, writable=write)
        admitted = None
    else:
        admitted = _custom_lock_snapshot(directory)
        if admitted is None and write and _empty_active_exists(directory):
            # A cooperating writer may have created both entries since the
            # first lookup. Wait on its lock before inspecting the active file.
            admitted = _custom_lock_snapshot(directory)
            if admitted is None:
                # Never mint a lock alongside an unrecognized empty file.
                raise ValueError("Unrecognized empty activity journal")
        if admitted is None and write:
            try:
                fd = _open_file(
                    directory, _LOCK, create=True, writable=True, exclusive=True
                )
            except FileExistsError:
                # Another cooperating writer initialized the journal.
                admitted = _custom_lock_snapshot(directory)
                if admitted is None:
                    raise ValueError("Changed activity lock") from None
                fd = _open_file(directory, _LOCK, writable=True)
        else:
            fd = _open_file(directory, _LOCK, writable=write)
    try:
        deadline = time.monotonic() + _LOCK_TIMEOUT
        operation = fcntl.LOCK_EX if write else fcntl.LOCK_SH
        while True:
            try:
                fcntl.flock(fd, operation | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise TimeoutError("Activity journal busy") from None
                time.sleep(0.005)
        if custom:
            current = os.fstat(fd)
            if current.st_size:
                raise ValueError("Unexpected activity lock")
            if admitted is not None:
                _check_snapshot(current, admitted)
            _check_snapshot(_activity_stat(directory, _LOCK), current)
        yield
    finally:
        os.close(fd)


def _choice(value, choices):
    return isinstance(value, str) and value in choices


def _integer(value, minimum, maximum):
    return type(value) is int and minimum <= value <= maximum


def _workspace_id(value):
    return isinstance(value, str) and _WORKSPACE.fullmatch(value) is not None


def _event_ring(event):
    if event == PREPARATION_DETAIL_EVENT:
        return "detail"
    if event in PREPARATION_EVENTS:
        return "preparation"
    if event == FACTORY_EVENT:
        return "factory"
    return "activity"


def _valid_detail(record):
    stage, step, source, code = (
        record[name] for name in ("stage", "step", "source", "code")
    )
    if (
        not _choice(stage, _DETAIL_STEPS)
        or not _choice(step, _DETAIL_STEPS[stage])
        or not _choice(record["command"], ("start", "reset", "sync", "web"))
    ):
        return False
    if source == "launcher":
        return "count" not in record and _choice(code, _DETAIL_CODES)
    if (
        not _choice(source, _DETAIL_STREAM)
        or not step.startswith("npm-")
        or not _integer(record.get("count"), 1, MAX_METRIC_VALUE)
        or "exit_code" in record
        or "duration_ms" in record
    ):
        return False
    if __package__:
        from .preparation_capture import NPM_CODES
    else:
        from preparation_capture import NPM_CODES
    return _choice(code, _DETAIL_STREAM_CODES) or _choice(code, NPM_CODES)


def _sanitize(record):
    if not isinstance(record, dict):
        return None
    event = record.get("event")
    if event == PREPARATION_DETAIL_EVENT:
        if not _DETAIL_REQUIRED <= record.keys() <= _DETAIL_FIELDS or not _valid_detail(
            record
        ):
            return None
    elif event == FACTORY_EVENT:
        if not record.keys() <= _FACTORY_FIELDS or any(
            name in record and not _choice(record[name], choices)
            for name, choices in (("step", FACTORY_STEPS), ("cause", FACTORY_CAUSES))
        ):
            return None
    elif set(record) - _FIELDS or not _choice(event, EVENTS):
        return None
    timestamp = record.get("timestamp")
    if not isinstance(timestamp, str) or not _TIMESTAMP.fullmatch(timestamp):
        return None
    try:
        datetime.fromisoformat(timestamp[:-1] + "+00:00")
    except ValueError:
        return None
    for name, choices in (
        ("command", COMMANDS),
        ("outcome", OUTCOMES),
        ("level", LEVELS),
        ("stage", STAGES),
        ("reason", REASONS),
    ):
        if name in record and not _choice(record[name], choices):
            return None
    if "workspace" in record and not _workspace_id(record["workspace"]):
        return None
    if "exit_code" in record and not _integer(record["exit_code"], -255, 255):
        return None
    if "duration_ms" in record and not _integer(record["duration_ms"], 0, 2**53 - 1):
        return None
    if record["event"] in PREPARATION_EVENTS and (
        record.get("stage") not in PREPARATION_TASKS
        or record.get("command") not in PREPARATION_COMMANDS
    ):
        return None
    cleaned = dict(record)
    if "metrics" in record:
        metrics = record["metrics"]
        if type(metrics) is not dict or len(metrics) > len(METRICS):
            return None
        metrics = metrics.copy()
        if any(
            type(name) is not str
            or name not in METRICS
            or not _integer(value, 0, MAX_METRIC_VALUE)
            for name, value in metrics.items()
        ):
            return None
        cleaned["metrics"] = metrics
    return cleaned


def make_record(event, **fields):
    """Build a validated activity record, without touching the journal."""
    record = {
        "timestamp": datetime.now(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z"),
        "event": event,
    }
    record.update((name, value) for name, value in fields.items() if value is not None)
    return _sanitize(record)


def event_level(record) -> str:
    """Return stored severity or the fixed default for an unlevelled record."""
    level = record.get("level")
    if _choice(level, LEVELS):
        return level
    event = record.get("event")
    if event == PREPARATION_DETAIL_EVENT:
        code = record.get("code")
        if code in ("unavailable", "output-limit"):
            return "warn"
        if code in ("started", "success", "omitted"):
            return "debug"
        return "error"
    if event in ("command.failed", FACTORY_EVENT) or record.get("outcome") in (
        "failure",
        "refused",
        "unavailable",
    ):
        return "error"
    if event in (
        "lifecycle.stage",
        "history.cancel",
        "history.wait",
        "history.pass",
        *PREPARATION_EVENTS,
    ):
        return "debug"
    if event == "lifecycle.notice":
        return "warn"
    return "info"


def format_event(record) -> str:
    """Render fixed journal metadata without the timestamp or severity prefix."""
    record = _sanitize(record)
    if record is None:
        return ""
    parts = [record["event"]]
    parts.extend(f"{name}={record[name]}" for name in _DISPLAY_FIELDS if name in record)
    if record["event"] == FACTORY_EVENT:
        names = ("step", "cause")
        parts.extend(f"{name}={record[name]}" for name in names if name in record)
    parts.extend(
        f"{name}={value}" for name, value in sorted(record.get("metrics", {}).items())
    )
    return " ".join(parts)


def format_preparation_detail(record) -> str:
    """Render safe fields, never an installer line."""
    record = _sanitize(record)
    if record is None or record["event"] != PREPARATION_DETAIL_EVENT:
        return ""
    label = _DETAIL_STEPS[record["stage"]][record["step"]]
    source, code = record["source"], record["code"]
    if code == "omitted":
        message = f"omitted {record['count']} unrecognized output line(s)"
    elif code == "output-limit":
        message = "output limit reached; remaining detail omitted"
    elif code == "unavailable":
        message = "diagnostic detail unavailable"
    else:
        message = f"npm reported {code}" if source != "launcher" else code
        if record.get("count", 1) > 1:
            message += f" ({record['count']} occurrences)"
    if source != "launcher":
        label += f" · {source}"
    if record.get("exit_code"):
        message += f" (exit {record['exit_code']})"
    if "duration_ms" in record:
        message += f" ({record['duration_ms'] / 1000:.1f}s)"
    return f"{record['command']}: {label} — {message}"


def _filename(index):
    return f"{_FILE}.{index}" if index else _FILE


def _same_file(first, second):
    return (first.st_dev, first.st_ino) == (second.st_dev, second.st_ino)


def _check_snapshot(current, info):
    _check_file(current)
    if (
        not _same_file(current, info)
        or current.st_size != info.st_size
        or current.st_mtime_ns != info.st_mtime_ns
        or current.st_ctime_ns != info.st_ctime_ns
    ):
        raise ValueError("Changed activity journal")


def _read_file(fd, info):
    """Read exactly the admitted bytes, with no extra read past the budget."""
    data = io.BytesIO()
    remaining = info.st_size
    while remaining:
        chunk = os.read(fd, min(65536, remaining))
        if not chunk:
            raise ValueError("Incomplete activity journal")
        data.write(chunk)
        remaining -= len(chunk)
    _check_snapshot(os.fstat(fd), info)
    data.seek(0)
    return data


def _unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Duplicate activity fields")
    return fields


def _parse_record(line, *, strict=False):
    if (strict and len(line) > _MAX_RECORD_BYTES + 2) or len(
        line.rstrip(b"\r\n")
    ) > _MAX_RECORD_BYTES:
        return None
    try:
        return _sanitize(
            json.loads(
                line.decode("utf-8") if strict else line,
                object_pairs_hook=_unique_fields if strict else None,
            )
        )
    except (ValueError, UnicodeError, RecursionError):
        return None


def _activity_stat(directory, name):
    return os.stat(name, dir_fd=directory, follow_symlinks=False)


def _custom_lock_snapshot(directory):
    try:
        info = _activity_stat(directory, _LOCK)
    except FileNotFoundError:
        return None
    _check_file(info)
    if info.st_size:
        raise ValueError("Unexpected activity lock")
    return info


def _empty_active_exists(directory):
    try:
        return _activity_stat(directory, _FILE).st_size == 0
    except FileNotFoundError:
        return False


def _custom_inventory(directory):
    try:
        _activity_stat(directory, _PRUNE)
    except FileNotFoundError:
        pass
    else:
        # An interrupted or unverified prune is not disposable on retry.
        raise ValueError("Unresolved activity prune")
    files = {}
    remaining = _HARD_TOTAL_BYTES
    for index in range(_HARD_FILE_COUNT):
        try:
            info = _activity_stat(directory, _filename(index))
        except FileNotFoundError:
            continue
        _check_file(info)
        if not 0 <= info.st_size <= min(_HARD_FILE_BYTES, remaining):
            raise ValueError("Oversized activity journal")
        remaining -= info.st_size
        files[index] = info
    return files


def _custom_records(directory, index, info, *, ring="activity"):
    # An empty lock has no binding to an empty active inode. In particular,
    # a failed bootstrap must never turn a late empty file into managed data.
    # Only the empty active fd exclusively created by this append is writable.
    if not info.st_size:
        raise ValueError("Unrecognized empty activity file")
    fd = _open_file(directory, _filename(index))
    try:
        _check_snapshot(os.fstat(fd), info)
        line = b""
        first = None
        for line in _read_file(fd, info):
            record = _parse_record(line, strict=True)
            if record is None or _event_ring(record["event"]) != ring:
                raise ValueError("Unrecognized activity record")
            if first is None:
                first = record
        if first is None:
            raise ValueError("Unrecognized activity record")
    finally:
        os.close(fd)
    _check_snapshot(_activity_stat(directory, _filename(index)), info)
    return first, b"" if line.endswith(b"\n") else b"\n"


def _verify_custom_candidates(directory, files, candidates, *, ring="activity"):
    """Prove every candidate has managed content before any ring changes."""
    for index in candidates:
        _custom_records(directory, index, files[index], ring=ring)
    for index in candidates:
        _check_snapshot(_activity_stat(directory, _filename(index)), files[index])


def validate_custom_directory(path):
    """Validate existing reserved entries without creating anything."""
    with _open_directory(path, create=False, allow_missing=True) as directory:
        if directory is None:
            return
        _private_directory(directory)
        lock = (
            _locked(directory, write=False, custom=True)
            if _custom_lock_snapshot(directory) is not None
            else nullcontext()
        )
        with lock:
            files = _custom_inventory(directory)
            _verify_custom_candidates(directory, files, files)


def _inspect_custom_files(directory, policy, now, *, ring="activity"):
    files = _custom_inventory(directory)
    active = files.get(0)
    if active is None:
        return files, b"", False

    record, prefix = _custom_records(directory, 0, active, ring=ring)

    aged = False
    if policy.max_file_sec:
        opened = datetime.fromisoformat(record["timestamp"][:-1] + "+00:00").timestamp()
        aged = now - opened >= policy.max_file_sec
    return files, prefix, aged


def _inspect_files(directory, policy, now):
    """Check all fixed names before changing any of them."""
    files = {}
    remaining = _HARD_TOTAL_BYTES
    prefix = b""
    aged = False
    for index in range(_HARD_FILE_COUNT):
        try:
            fd = _open_file(directory, _filename(index))
        except FileNotFoundError:
            continue
        try:
            info = os.fstat(fd)
            size = info.st_size
            if size > min(_HARD_FILE_BYTES, remaining):
                raise ValueError("Oversized activity journal")
            remaining -= size
            files[index] = info
            oversized = size > policy.max_file_size
            check_age = index == 0 and policy.max_file_sec and size
            data = _read_file(fd, info) if oversized or check_age else None
            if index == 0 and size:
                # Isolate a partial final record from the next append.
                if data is None:
                    last = os.pread(fd, 1, size - 1)
                else:
                    data.seek(-1, os.SEEK_END)
                    last = data.read(1)
                    data.seek(0)
                if not last:
                    raise ValueError("Incomplete activity journal")
                if last != b"\n":
                    prefix = b"\n"
            if data is not None:
                first = None
                for line in data:
                    record = _parse_record(line)
                    if record is None:
                        if oversized:
                            raise ValueError("Oversized activity journal")
                    elif first is None:
                        first = record["timestamp"]
                        if not oversized:
                            break
                if check_age and first is not None:
                    opened = datetime.fromisoformat(first[:-1] + "+00:00").timestamp()
                    aged = now - opened >= policy.max_file_sec
        finally:
            os.close(fd)
    return files, prefix, aged


def _check_name(directory, index, info):
    current = os.stat(_filename(index), dir_fd=directory, follow_symlinks=False)
    _check_file(current)
    if not _same_file(current, info):
        raise ValueError("Changed activity journal")


def _rename_noreplace(directory, source, target):
    """Kernel-enforced no-replace; unsupported platforms/filesystems refuse."""
    import ctypes

    rename = ctypes.CDLL(None, use_errno=True).renameat2
    rename.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    ]
    rename.restype = ctypes.c_int
    no_replace = 1  # Linux RENAME_NOREPLACE
    if rename(
        directory, os.fsencode(source), directory, os.fsencode(target), no_replace
    ):
        raise OSError(ctypes.get_errno(), "Activity rename refused")


def _rename_custom(directory, source, target, info):
    # flock serializes journal writers. A same-UID process ignoring the lock
    # can still change a source between this check and the namespace operation.
    _check_snapshot(_activity_stat(directory, source), info)
    _rename_noreplace(directory, source, target)
    moved = _activity_stat(directory, target)
    _check_file(moved)
    # Linux rename advances ctime. Check the other snapshot fields before
    # admitting the new ctime for a later move or prune in this same pass.
    if (
        not _same_file(moved, info)
        or moved.st_size != info.st_size
        or moved.st_mtime_ns != info.st_mtime_ns
    ):
        raise ValueError("Unverified activity rename")
    return moved


def _discard_archive(directory, files, index, *, custom):
    if not 1 <= index < _HARD_FILE_COUNT:
        raise ValueError("Invalid activity archive")
    name = _filename(index)
    if custom:
        # Move out of the ring before unlink. If the source was replaced in
        # the check/rename window, leave it quarantined rather than delete it.
        # The final check/unlink is still not atomic against a same-UID editor.
        moved = _rename_custom(directory, name, _PRUNE, files[index])
        _check_snapshot(_activity_stat(directory, _PRUNE), moved)
        os.unlink(_PRUNE, dir_fd=directory)
    else:
        _check_name(directory, index, files[index])
        os.unlink(name, dir_fd=directory)
    del files[index]


def _move_file(directory, files, source, target, *, custom):
    if custom:
        files[target] = _rename_custom(
            directory, _filename(source), _filename(target), files[source]
        )
        del files[source]
        return
    _check_name(directory, source, files[source])
    try:
        os.stat(_filename(target), dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        pass
    else:
        raise ValueError("Unexpected activity archive")
    os.rename(
        _filename(source), _filename(target), src_dir_fd=directory, dst_dir_fd=directory
    )
    files[target] = files.pop(source)


def _available_bytes(directory, required):
    info = os.fstatvfs(directory)
    block_size = info.f_frsize or info.f_bsize
    if block_size <= 0 or (info.f_blocks > 0 and required > info.f_blocks * block_size):
        raise ValueError("Activity free-space reservation exceeds capacity")
    return max(0, info.f_bavail) * block_size


def _prepare_append(
    directory,
    files,
    policy,
    now,
    rotate,
    final_size,
    append_size,
    *,
    ring="activity",
):
    """Make room and report whether to drop the outgoing active after a sync."""
    archives = sorted(index for index in files if index)
    keep = [0, *archives] if rotate else archives.copy()
    total = final_size + sum(files[index].st_size for index in keep)
    while keep:
        # All retention removes only the oldest part of the history. Even if
        # mtimes are out of order, an interior deletion would break the follow
        # reader's ordered snapshot overlap and could replay older events.
        expired = (
            policy.max_retention_sec
            and now - files[keep[-1]].st_mtime >= policy.max_retention_sec
        )
        if not (expired or len(keep) >= policy.max_files or total > policy.max_use):
            break
        total -= files[keep.pop()].st_size

    required = policy.keep_free + append_size
    available = _available_bytes(directory, required) if policy.keep_free else None
    kept_archives = [index for index in keep if index]
    discarded = set(archives) - set(kept_archives)
    custom = ring != "activity" or policy.directory is not None
    if custom:
        if rotate:
            affected = archives
        elif available is not None and (available < required or discarded):
            # Available blocks are measured again after pruning and may stay
            # low. Prove every archive that the fallback could then discard.
            affected = archives
        else:
            affected = sorted(
                discarded
                | {
                    source
                    for target, source in enumerate(kept_archives, 1)
                    if source != target
                }
            )
        if ring == "activity":
            _verify_custom_candidates(directory, files, affected)
        else:
            _verify_custom_candidates(directory, files, affected, ring=ring)
        if 0 in files:
            _check_snapshot(_activity_stat(directory, _FILE), files[0])
    for index in reversed(archives):
        if index in discarded:
            _discard_archive(directory, files, index, custom=custom)
    # Close any pre-existing gaps without changing the order.
    for target, source in enumerate(sorted(index for index in files if index), 1):
        if source != target:
            _move_file(directory, files, source, target, custom=custom)

    if available is not None:
        if len(archives) != len(files) - int(0 in files):
            available = _available_bytes(directory, required)
        # An unlink might not free logical file bytes (e.g. open descriptors,
        # sparse files). Measure again; only already archived files qualify.
        while available < required:
            oldest = max(files, default=0)
            if not oldest:
                raise ValueError("Insufficient activity journal space")
            _discard_archive(directory, files, oldest, custom=custom)
            available = _available_bytes(directory, required)

    if rotate:
        for index in sorted(files, reverse=True):
            _move_file(directory, files, index, index + 1, custom=custom)
    # Do not discard the outgoing active file until its replacement has
    # synced. By that point it has a checked archive name, never the active name.
    # If it must be discarded, all older archives were already pruned above.
    # Even on sync failure only one file (at most 4 MiB) plus one record remains,
    # safely below the absolute aggregate read limit.
    return rotate and 0 not in keep


def record_event(
    event,
    *,
    command=None,
    workspace=None,
    outcome=None,
    exit_code=None,
    duration_ms=None,
    level=None,
    stage=None,
    reason=None,
    metrics=None,
    step=None,
    source=None,
    code=None,
    count=None,
    cause=None,
    timestamp=None,
    root=None,
) -> bool:
    """Append allowlisted metadata; return False silently on invalid/unsafe I/O.

    Files are 0600, the log directory is 0700, and symlinks, hardlinks,
    foreign ownership and unsafe existing permissions are refused, not repaired.
    Cooperating writers serialize append/rotation with flock; default retention is
    four 256-KiB files. Custom snapshot checks are not a boundary against same-UID
    processes that can change files without holding that lock.
    No exception text or arbitrary caller field is ever written.
    """
    try:
        if timestamp is not None and event != PREPARATION_DETAIL_EVENT:
            return False
        record = make_record(
            event,
            timestamp=timestamp,
            command=command,
            workspace=workspace,
            outcome=outcome,
            exit_code=exit_code,
            duration_ms=duration_ms,
            level=level,
            stage=stage,
            reason=reason,
            metrics=metrics,
            step=step,
            source=source,
            code=code,
            count=count,
            cause=cause,
        )
        if record is None:
            return False
        payload = (
            json.dumps(record, separators=(",", ":"), ensure_ascii=True) + "\n"
        ).encode("ascii")
        policy = _policy()
        ring = _event_ring(event)
        custom = ring != "activity" or policy.directory is not None
        if len(payload) > min(_MAX_RECORD_BYTES, policy.max_file_size, policy.max_use):
            return False
        with (
            _journal_directory(
                root, create=True, policy=policy, ring=ring
            ) as directory,
            _locked(directory, write=True, custom=custom),
        ):
            now = time.time()
            if custom:
                files, prefix, aged = _inspect_custom_files(
                    directory, policy, now, ring=ring
                )
            else:
                files, prefix, aged = _inspect_files(directory, policy, now)
            size = files[0].st_size if 0 in files else 0
            final_size = size + len(prefix) + len(payload)
            rotate = bool(size) and (
                aged or final_size > min(policy.max_file_size, policy.max_use)
            )
            if rotate:
                prefix = b""
                final_size = len(payload)
            pending = prefix + payload
            discard_outgoing = _prepare_append(
                directory,
                files,
                policy,
                now,
                rotate,
                final_size,
                len(pending),
                ring=ring,
            )

            active = files.get(0)
            fd = _open_file(
                directory,
                _FILE,
                create=active is None,
                exclusive=active is None,
                writable=True,
            )
            try:
                if (
                    not custom
                    and active is not None
                    and not _same_file(os.fstat(fd), active)
                ):
                    raise ValueError("Changed activity journal")
                if custom and active is None:
                    active = os.fstat(fd)
                if os.lseek(fd, 0, os.SEEK_END) != final_size - len(pending):
                    raise ValueError("Changed activity journal")
                if custom:
                    _check_snapshot(_activity_stat(directory, _FILE), active)
                    _check_snapshot(os.fstat(fd), active)
                while pending:
                    written = os.write(fd, pending)
                    if written <= 0:
                        raise OSError("Activity write failed")
                    pending = pending[written:]
                os.fsync(fd)
                if custom:
                    written = os.fstat(fd)
                    if written.st_size != final_size:
                        raise ValueError("Changed activity journal")
                    _check_snapshot(_activity_stat(directory, _FILE), written)
            finally:
                os.close(fd)
            if discard_outgoing:
                _discard_archive(directory, files, 1, custom=custom)
        if (
            ring == "activity"
            and policy.journald
            and os.environ.get("OC_BOX_CONTAINER") != "1"
        ):
            try:
                if __package__:
                    from . import journal_output
                else:
                    import journal_output
                journal_output.emit(record)
            except Exception:  # noqa: BLE001, S110 - the optional sink is silent.
                # The optional sink cannot change the private append result.
                pass
        return True
    except Exception:  # noqa: BLE001 - optional diagnostics must never abort callers.
        # Diagnostics must not change lifecycle outcomes, including unavailable
        # filesystems/locks and unsupported platforms. Never log the exception.
        return False


def read_events(
    root=None,
    *,
    limit=1000,
    level=None,
    workspace=None,
    strict_snapshot=False,
    preparation_only=False,
    sliding=False,
) -> list[dict]:
    """Return the latest valid records oldest-first, without creating anything.

    Apply severity, workspace and optional preparation filters before ``limit``.
    Malformed/oversized records are ignored. Normally unsafe files are skipped;
    ``strict_snapshot`` instead returns an empty list on any unsafe, unreadable,
    oversized or missing file, except for an absent oldest prefix of rotations.
    This lets a follower retain its previous snapshot rather than replay after a
    partial read. The current write policy does not truncate earlier valid files:
    reads are capped at 16 files, 4 MiB/file, 16 MiB total and 10,000 records.
    Invalid filters and read failures return an empty list.

    Factory failures are trimmed as ``newest`` does, unless ``sliding``: a
    follower compares one window with the next, which may only drop its oldest.
    """
    return _read_events(
        root,
        limit=limit,
        level=level,
        workspace=workspace,
        strict_snapshot=strict_snapshot,
        ring="preparation" if preparation_only else "activity",
        sliding=sliding,
    )


def newest(records, limit):
    """The last ``limit`` of ``records``, oldest first. Factory failures take at
    most a quarter of them while there is other activity to show."""
    others = sum(record.get("event") != FACTORY_EVENT for record in records)
    room = max(limit - min(others, limit), limit // 4, 1)
    surplus = len(records) - others - room
    kept = []
    for record in records:
        if surplus > 0 and record.get("event") == FACTORY_EVENT:
            surplus -= 1
        else:
            kept.append(record)
    return kept[-limit:]


def read_preparation_details(
    root=None, *, limit=1000, level=None, workspace=None, strict_snapshot=False
) -> list[dict]:
    """Read the optional detail ring; missing or unsafe input fails closed."""
    return _read_events(
        root,
        limit=limit,
        level=level,
        workspace=workspace,
        strict_snapshot=strict_snapshot,
        ring="detail",
    )


def read_snapshot(root=None, *, limit=1000) -> tuple[Path | None, list[dict]]:
    """Read an unfiltered private snapshot and its exact effective log path."""
    try:
        policy = _policy()
        if policy.directory is None:
            root = _root(root)
        path = _log_path(root, policy)
    except Exception:  # noqa: BLE001 - malformed/unavailable diagnostics fail closed.
        return None, []
    return path, _read_events(root, limit=limit, policy=policy)


def _read_events(
    root,
    *,
    limit,
    level=None,
    workspace=None,
    strict_snapshot=False,
    ring="activity",
    policy=None,
    sliding=False,
):
    if (
        type(limit) is not int
        or limit <= 0
        or (level is not None and not _choice(level, LEVELS))
        or (workspace is not None and not _workspace_id(workspace))
    ):
        return []
    minimum = LEVELS.index(level) if level is not None else None
    records = deque(maxlen=min(limit, _MAX_READ_EVENTS))
    try:
        if policy is None:
            policy = _policy()
        with (
            _journal_directory(
                root, create=False, policy=policy, ring=ring
            ) as directory,
            _locked(directory, write=False),
        ):
            missing_newer = False
            remaining = _HARD_TOTAL_BYTES
            for index in range(_HARD_FILE_COUNT):
                try:
                    fd = _open_file(directory, _filename(index))
                except FileNotFoundError:
                    missing_newer = True
                    continue
                except (OSError, ValueError):
                    if strict_snapshot:
                        return []
                    continue
                try:
                    if strict_snapshot and missing_newer:
                        return []
                    info = os.fstat(fd)
                    if info.st_size > min(_HARD_FILE_BYTES, remaining):
                        raise ValueError("Oversized activity journal")
                    remaining -= info.st_size
                    file_records = deque(maxlen=records.maxlen - len(records))
                    oversized = info.st_size > policy.max_file_size
                    for line in _read_file(fd, info):
                        record = _parse_record(line)
                        if record is None and oversized:
                            raise ValueError("Oversized activity journal")
                        if (
                            record is not None
                            and (
                                workspace is None
                                or record.get("workspace") == workspace
                            )
                            and (
                                minimum is None
                                or LEVELS.index(event_level(record)) >= minimum
                            )
                            and _event_ring(record["event"]) == ring
                        ):
                            file_records.append(record)
                    records.extendleft(reversed(file_records))
                except (OSError, ValueError):
                    if strict_snapshot:
                        return []
                finally:
                    os.close(fd)
    except Exception:  # noqa: BLE001 - malformed/unavailable diagnostics fail closed.
        records = None
    found = [] if records is None else list(records)
    if ring == "activity":
        failures = _read_events(
            root,
            limit=limit,
            level=level,
            workspace=workspace,
            strict_snapshot=strict_snapshot,
            ring="factory",
            policy=policy,
        )
        if failures:
            merged = sorted([*found, *failures], key=lambda item: item["timestamp"])
            count = min(limit, _MAX_READ_EVENTS)
            return merged[-count:] if sliding else newest(merged, count)
    return found

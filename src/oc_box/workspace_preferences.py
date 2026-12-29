"""Host-only workspace UI preferences, independent of lifecycle metadata.

The preference is a request for future TUI clients, not native-version/terminal
compatibility or live activation. Absent preferences mean host_drop=True,
host_clipboard=False, host_clipboard_symlinks=True, live_history_sync=True,
live_history_sync_sidebar=True, host file opening follows the installation
policy, and there is no launcher image-preview override.
Reads never create directories, files or locks. Only an intentional setter
writes, using a distinct per-workspace lock and an atomic private-file replace.

No workspace.json, project marker, native configuration, service, credential or
lifecycle operation is changed here. The host-only file must not be transported
as archive authority to a fresh workspace ID. Namespace checks detect observed
substitution; they are not atomic protection against a malicious same-user
process racing host-state rename/unlink operations.
"""

import argparse
from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import stat
import time


DEFAULT_HOST_DROP = True
DEFAULT_HOST_CLIPBOARD = False
DEFAULT_HOST_CLIPBOARD_SYMLINKS = True
DEFAULT_LIVE_HISTORY_SYNC = True
DEFAULT_LIVE_HISTORY_SYNC_SIDEBAR = True
DEFAULT_FEATURES_SIDEBAR = True
DEFAULT_FACTORY = True
DEFAULT_FACTORY_ALERTS = True
DEFAULT_FACTORY_LOCAL_LIMITS = 1
DEFAULT_HOST_FILE_OPEN_PODMAN_ARGS = True
DEFAULT_HOST_FILE_OPEN_STRICT = False
DEFAULT_STARTUP_LOGO = "graphics"
WEB_THEMES = ("navy", "slate", "contrast")
WEB_DEFAULTS = {
    "auto_refresh": True,
    "refresh_interval": 2,
    "theme": "navy",
    "inline_timestamps": True,
    "session_blink": True,
}
FILE_NAME = "ui-preferences.json"
LOCK_NAME = ".ui-preferences.lock"
MAX_BYTES = 16 * 1024
MAX_REGISTRY_BYTES = 1024 * 1024
MAX_DEPTH = 16
MAX_NODES = 1024
MAX_SNAPSHOT_ATTEMPTS = 16
LOCK_TIMEOUT = 5.0
LOCK_POLL = 0.01
_ID = re.compile(r"[0-9a-f]{32}", re.ASCII)
_DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
INVALID_WORKSPACE = (
    "Workspace preferences require an existing valid workspace registration."
)
INVALID_DATA = "Workspace preferences are invalid or unsupported."
INVALID_VALUE = "Host drop preference must be a boolean."
INVALID_CLIPBOARD_VALUE = "Host clipboard preferences must be booleans."
INVALID_HOST_FILE_OPEN = "Host file open preference must be a boolean."
INVALID_IMAGE_PREVIEW = "Image preview preference must be a boolean."
INVALID_LIVE_HISTORY_SYNC = "Live history sync preference must be a boolean."
INVALID_LIVE_HISTORY_SYNC_SIDEBAR = (
    "Live history sync sidebar preference must be a boolean."
)
INVALID_FEATURES_SIDEBAR = "Features sidebar preference must be a boolean."
INVALID_FACTORY = "Factory preference must be a boolean."
INVALID_FACTORY_ALERTS = "Factory alerts preference must be a boolean."
INVALID_FACTORY_LOCAL_LIMITS = (
    "Factory local limits must be a whole number from 1 to 100, or off."
)
PODMAN_ARGS_OPEN_WARNING = (
    "Affects only workspaces created with --podman-arg. oc-box checks container "
    "mounts, but a deliberately hostile container can hide one unless the strict "
    "mount check is on, and other access such as --privileged, --pid=host, a control "
    "socket or a desktop settings folder is not checked. A program in such a "
    "workspace could then change what your desktop opens. Turn this off to refuse "
    "these workspaces."
)
STRICT_OPEN_WARNING = (
    "Off: oc-box asks each running container what it has mounted. A deliberately "
    "hostile container can give a false answer and then change what your desktop "
    "opens. On: oc-box also refuses while any container mounts a folder from inside "
    "a folder a container can write, for example database data kept inside a project."
)
INVALID_ADDON = "A known add-on and a boolean setting are required."
INVALID_STARTUP_LOGO = "Startup logo preference must be ascii or graphics."
INVALID_WEB = "Web Studio preferences are invalid or out of bounds."
UNSAFE_STORAGE = "Workspace preference storage is unsafe or unavailable."
BUSY = "Workspace preferences are busy; retry the command."
SAVE_UNVERIFIED = "Workspace preference saving could not be verified; read preferences before retrying."
STALE_REVIEW = "Workspace preferences or their target changed; review them again."
HOST_ONLY = "Run 'oc-box preferences' on the host, not inside a development container."

# The reviewed save protocol encodes these by position; PREFERENCES never extends it.
BOOLEAN_FIELDS = (
    "host_drop",
    "host_clipboard",
    "host_clipboard_symlinks",
    "host_file_open",
    "image_preview",
)


@dataclass(frozen=True)
class Preference:
    """One choice managed by ``oc-box preferences`` or ``oc-box addon``.

    The command line, Web Studio and the TUI build their controls from
    PREFERENCES, so a new entry needs no interface code.
    """

    name: str
    label: str
    default: object = False
    help: str = ""
    kind: str = "switch"  # "switch", "choice" or "number" (a whole number or "off")
    choices: tuple = ()  # (value, label) pairs
    minimum: int = 0
    maximum: int = 0
    addon: bool = False
    inherit: str = ""  # on/off only: an absent value follows this policy
    policy: object = None  # (box, data) -> what the inherited policy gives now
    note: str = ""  # printed after the command line saves the choice
    invalid: str = ""
    control_label: str = ""  # Studio and TUI wording, when more is needed
    warning: str = ""  # shown under the control in Studio and the TUI
    applies: object = None  # data -> bool; feature lists skip it when false
    short_label: str = ""
    saved_label: str = ""
    json_always: bool = False

    def __post_init__(self):
        if self.kind not in ("switch", "choice", "number"):
            raise ValueError("Unknown preference kind.")
        if self.kind != "switch" and (self.addon or self.inherit):
            raise ValueError("Add-ons and inherited preferences must be on/off.")
        if self.addon and self.inherit:
            raise ValueError("An add-on cannot inherit a policy.")

    def accepts(self, value):
        if self.kind == "switch":
            return type(value) is bool
        if self.kind == "choice":
            return type(value) is str and value in [item for item, _ in self.choices]
        return value == "off" or (
            type(value) is int and self.minimum <= value <= self.maximum
        )


PREFERENCES = (
    Preference(
        "host_drop",
        "Host drop",
        DEFAULT_HOST_DROP,
        help="save the future-client host-drop preference (default: on)",
        invalid=INVALID_VALUE,
        control_label="Host drop (drag & drop files into workspace)",
        json_always=True,
    ),
    Preference(
        "host_clipboard",
        "Host clipboard",
        DEFAULT_HOST_CLIPBOARD,
        help="save the future-client Ctrl+Y host clipboard preference (default: off)",
        invalid=INVALID_CLIPBOARD_VALUE,
        control_label="Host clipboard bridge",
        json_always=True,
    ),
    Preference(
        "host_clipboard_symlinks",
        "Host clipboard symlinks",
        DEFAULT_HOST_CLIPBOARD_SYMLINKS,
        help="save whether future clipboard file imports follow symlinks (default: on)",
        invalid=INVALID_CLIPBOARD_VALUE,
        control_label="Allow host clipboard symlinks",
        short_label="Host clipboard symlink",
        json_always=True,
    ),
    Preference(
        "host_file_open",
        "Host file open",
        None,
        help="save the future-client host file opening preference (otherwise inherit the installation default)",
        inherit="installation policy",
        policy=lambda box, data: box.effective_host_file_open(None, data),
        invalid=INVALID_HOST_FILE_OPEN,
    ),
    Preference(
        "host_file_open_podman_args",
        "Open on host with --podman-arg",
        DEFAULT_HOST_FILE_OPEN_PODMAN_ARGS,
        help="save whether Studio and the terminal offer host file opening in workspaces created with --podman-arg, whose access oc-box cannot fully check (default: on)",
        invalid="Open on host with --podman-arg preference must be a boolean.",
        control_label="Open on host with --podman-arg",
        note=PODMAN_ARGS_OPEN_WARNING,
        warning=PODMAN_ARGS_OPEN_WARNING,
        applies=lambda data: bool(data.get("podman_args")),
    ),
    Preference(
        "host_file_open_strict",
        "Strict host-open mount check",
        DEFAULT_HOST_FILE_OPEN_STRICT,
        help="save whether host file opening also refuses while any container has a mount that a container could have redirected (default: off)",
        invalid="Strict host-open mount check preference must be a boolean.",
        control_label="Strict mount check for host opening",
        note=STRICT_OPEN_WARNING,
        warning=STRICT_OPEN_WARNING,
    ),
    Preference(
        "image_preview",
        "Image preview override",
        help="save the launcher image-preview override for future owning native V2 start/reset launches (default: off)",
        note="The image preview override changes on the next owning native V2 launch.",
        invalid=INVALID_IMAGE_PREVIEW,
        control_label="Terminal image preview",
    ),
    Preference(
        "live_history_sync",
        "Live history sync",
        DEFAULT_LIVE_HISTORY_SYNC,
        help="save whether future owning V2 launches run paced background history sync (default: on)",
        note="Live background history sync changes on the next owning native V2 launch; final Quit sync remains enabled.",
        invalid=INVALID_LIVE_HISTORY_SYNC,
    ),
    Preference(
        "live_history_sync_sidebar",
        "Live history sync sidebar",
        DEFAULT_LIVE_HISTORY_SYNC_SIDEBAR,
        help="save whether future owning V2 TUI clients show live history sync status in the right sidebar when live sync is enabled (default: on)",
        note="The live history sync sidebar changes on the next owning native V2 TUI launch when live history sync is enabled.",
        invalid=INVALID_LIVE_HISTORY_SYNC_SIDEBAR,
    ),
    Preference(
        "features_sidebar",
        "Features sidebar",
        DEFAULT_FEATURES_SIDEBAR,
        help="save whether future native V2 TUI clients show active oc-box features in the right sidebar (default: on)",
        note="The features sidebar changes on the next native V2 TUI launch.",
        invalid=INVALID_FEATURES_SIDEBAR,
    ),
    Preference(
        "factory",
        "/factory command",
        DEFAULT_FACTORY,
        help="save whether future launches that start the workspace offer /factory (default: on; --factory and --no-factory override it for one launch)",
        note="Whether /factory is offered changes on the next launch that starts the workspace.",
        invalid=INVALID_FACTORY,
        control_label="Factory (/factory in the terminal)",
        saved_label="/factory command",
    ),
    Preference(
        "factory_alerts",
        "Factory alerts",
        DEFAULT_FACTORY_ALERTS,
        help="save whether a Factory run that needs you raises a desktop and terminal alert (default: on)",
        note="Factory alerts apply at once.",
        invalid=INVALID_FACTORY_ALERTS,
    ),
    Preference(
        "factory_local_limits",
        "Factory local-model limits",
        DEFAULT_FACTORY_LOCAL_LIMITS,
        kind="number",
        minimum=1,
        maximum=100,
        help="save how many times the usual request and token limits a Factory run may use when all its models are on this computer; off removes them (default: 1)",
        note="Factory uses it from the next engine it starts.",
        invalid=INVALID_FACTORY_LOCAL_LIMITS,
        control_label="Factory limit multiplier for local models",
        warning="A local address can still forward to a paid service.",
    ),
    Preference(
        "startup_logo",
        "Startup logo",
        DEFAULT_STARTUP_LOGO,
        kind="choice",
        choices=(("ascii", "ASCII"), ("graphics", "Graphics")),
        help="save the startup logo for future native TUI clients (default: graphics where supported; ascii always uses [/] instead)",
        invalid=INVALID_STARTUP_LOGO,
        control_label="TUI startup logo",
    ),
    Preference("activity-timeline", "Activity timeline add-on", addon=True),
    Preference("inline-timestamps", "Inline timestamps add-on", addon=True),
)


def _commands():
    """Entries of ``oc-box preferences``; add-ons have their own command."""
    return tuple(item for item in PREFERENCES if not item.addon)


def _addons():
    return {item.name: item.default for item in PREFERENCES if item.addon}


def _control_order(items):
    """Plain switches first, then inheriting switches, then choices and numbers."""
    return sorted(items, key=lambda item: (item.kind != "switch", bool(item.inherit)))


def _shown(item, value):
    if item.kind == "switch":
        return "enabled" if value else "disabled"
    return str(value)


class PreferenceError(ValueError):
    """Fixed explanations only; never include private state or native errors."""


class ReviewedSaveUnverified(PreferenceError):
    """Publication was attempted or temporary-file cleanup was unconfirmed."""

    def __init__(self):
        super().__init__(SAVE_UNVERIFIED)


class _SnapshotReplaced(PreferenceError):
    """Discard a safely replaced snapshot; never weaken validation of its successor."""


class _PublicationSettling(_SnapshotReplaced):
    """Only ctime advanced; verify the same inode's bytes on a fresh read."""

    def __init__(self, identity, digest):
        super().__init__(UNSAFE_STORAGE)
        self.identity = identity
        self.digest = digest


def _close(fd):
    if fd is not None:
        try:
            os.close(fd)
        except OSError:
            pass


def _workspace_path(workspace_path, workspace_id):
    if not isinstance(workspace_id, str) or not _ID.fullmatch(workspace_id):
        raise PreferenceError(INVALID_WORKSPACE)
    try:
        path = Path(workspace_path)
        if (
            path.anchor != "/"
            or path.name != "workspace.json"
            or path.parent.name != workspace_id
            or ".." in path.parts
            or "\0" in str(path)
            or len(os.fsencode(path)) > 4096
        ):
            raise PreferenceError(INVALID_WORKSPACE)
        return path
    except (TypeError, ValueError, UnicodeError):
        raise PreferenceError(INVALID_WORKSPACE) from None


def _identity(info):
    return info.st_dev, info.st_ino


def _stamp(info):
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_uid,
        info.st_gid,
        info.st_nlink,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def _directory_info(info):
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or info.st_mode & 0o022
    ):
        raise PreferenceError(UNSAFE_STORAGE)


def _file_info(info, *, private, maximum, allow_retired=False):
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.geteuid()
        or info.st_nlink not in ((0, 1) if allow_retired else (1,))
        or info.st_size > maximum
        or (
            stat.S_IMODE(info.st_mode) != 0o600
            if private
            else bool(info.st_mode & 0o022)
        )
    ):
        raise PreferenceError(UNSAFE_STORAGE)


def _open_directory(path):
    """Pin each absolute component without following a symlink."""
    ancestor = (
        getattr(os, "O_PATH", os.O_RDONLY)
        | os.O_DIRECTORY
        | os.O_NOFOLLOW
        | os.O_CLOEXEC
    )
    parts = path.parts[1:]
    fd = os.open("/", ancestor if parts else _DIRECTORY_FLAGS)
    try:
        for index, component in enumerate(parts, 1):
            flags = _DIRECTORY_FLAGS if index == len(parts) else ancestor
            child = os.open(component, flags, dir_fd=fd)
            _close(fd)
            fd = child
        _directory_info(os.fstat(fd))
        return fd
    except BaseException:
        _close(fd)
        raise


class _Directory:
    def __init__(self, path, workspace_id, fd):
        self.path = path
        self.workspace_id = workspace_id
        self.fd = fd
        self.identity = _identity(os.fstat(fd))

    def check(self):
        _directory_info(os.fstat(self.fd))
        current = _open_directory(self.path)
        try:
            if _identity(os.fstat(current)) != self.identity:
                raise PreferenceError(UNSAFE_STORAGE)
        finally:
            _close(current)

    def registration(self):
        raw, info = _read_file(
            self, "workspace.json", private=False, maximum=MAX_REGISTRY_BYTES
        )
        if raw is None:
            raise PreferenceError(INVALID_WORKSPACE)
        value = _decode(raw)
        if not isinstance(value, dict) or value.get("id") != self.workspace_id:
            raise PreferenceError(INVALID_WORKSPACE)
        return raw, info


@contextmanager
def _directory(workspace_path, workspace_id):
    path = _workspace_path(workspace_path, workspace_id)
    fd = None
    try:
        fd = _open_directory(path.parent)
        directory = _Directory(path.parent, workspace_id, fd)
        directory.check()
        directory.registration()
        yield directory
    except PreferenceError:
        raise
    except (OSError, ValueError, TypeError):
        raise PreferenceError(UNSAFE_STORAGE) from None
    finally:
        _close(fd)


def _discard_retired(directory, name, retired, *, private, maximum):
    entry = os.stat(name, dir_fd=directory.fd, follow_symlinks=False)
    # A second atomic replacement can retire this observation too. Validate
    # safety metadata, but never read either retired inode; retry the canonical
    # name within the existing snapshot budget.
    _file_info(entry, private=private, maximum=maximum, allow_retired=True)
    if entry.st_nlink == 0 or _identity(entry) != _identity(retired):
        raise _SnapshotReplaced(UNSAFE_STORAGE)
    raise PreferenceError(UNSAFE_STORAGE)


def _read_file_once(directory, name, *, private, maximum):
    """One stable snapshot, distinguishing safe replacement from unsafe state."""
    try:
        observed = os.stat(name, dir_fd=directory.fd, follow_symlinks=False)
    except FileNotFoundError:
        return None, None
    _file_info(observed, private=private, maximum=maximum, allow_retired=True)
    if observed.st_nlink == 0:
        _discard_retired(directory, name, observed, private=private, maximum=maximum)
    fd = os.open(name, _READ_FLAGS, dir_fd=directory.fd)
    try:
        before = os.fstat(fd)
        # A cooperating atomic replace can retire an already opened inode.
        # Zero-link descriptors are accepted only for disposal/retry, never read
        # or returned as a usable snapshot. The canonical successor stays strict.
        _file_info(before, private=private, maximum=maximum, allow_retired=True)
        if before.st_nlink == 0:
            _discard_retired(directory, name, before, private=private, maximum=maximum)
        # A safe replacement before open is a valid new snapshot, not an unsafe
        # inode or permission to trust the earlier stat. Pin the validated FD as
        # the baseline; still require its canonical entry to match after reading.
        chunks, size = [], 0
        while size <= maximum:
            chunk = os.read(fd, min(65536, maximum + 1 - size))
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        after = os.fstat(fd)
        entry = os.stat(name, dir_fd=directory.fd, follow_symlinks=False)
        # Pathname stat may resolve the old inode just before replacement and
        # itself return zero-link metadata. Discard these bytes into the bounded
        # retry; only a fresh, fully validated canonical successor may be used.
        _file_info(entry, private=private, maximum=maximum, allow_retired=True)
        if entry.st_nlink == 0 or _identity(entry) != _identity(before):
            _file_info(after, private=private, maximum=maximum, allow_retired=True)
            raise _SnapshotReplaced(UNSAFE_STORAGE)
        _file_info(after, private=private, maximum=maximum)
        if size > maximum or size != before.st_size:
            raise PreferenceError(UNSAFE_STORAGE)
        first, final, named = _stamp(before), _stamp(after), _stamp(entry)
        if first != final or first != named:
            if (
                first[:-1] == final[:-1] == named[:-1]
                and before.st_ctime_ns == before.st_mtime_ns
                and before.st_ctime_ns <= after.st_ctime_ns <= entry.st_ctime_ns
                and entry.st_ctime_ns > before.st_ctime_ns
            ):
                # The canonical name can become visible before rename finishes
                # updating ctime. Discard these bytes and reread a stable inode;
                # never waive a stamp check on bytes that are actually returned.
                raise _PublicationSettling(
                    _identity(before), hashlib.sha256(b"".join(chunks)).digest()
                )
            raise PreferenceError(UNSAFE_STORAGE)
        return b"".join(chunks), before
    finally:
        _close(fd)


def _read_file(directory, name, *, private, maximum):
    """Retry bounded, safe same-owner replacements, including owner registry writes."""
    replaced = False
    settling = {}
    for _ in range(MAX_SNAPSHOT_ATTEMPTS):
        try:
            raw, info = _read_file_once(
                directory, name, private=private, maximum=maximum
            )
        except _SnapshotReplaced as error:
            if isinstance(error, _PublicationSettling):
                expected = settling.setdefault(error.identity, error.digest)
                if expected != error.digest:
                    raise PreferenceError(UNSAFE_STORAGE) from None
            replaced = True
            directory.check()
            continue
        if replaced and raw is None:
            # Atomic replacement never leaves an absent canonical entry. Losing
            # observed state is not permission to fall back to default-on.
            raise PreferenceError(UNSAFE_STORAGE)
        if raw is not None:
            expected = settling.get(_identity(info))
            if expected is not None and hashlib.sha256(raw).digest() != expected:
                # An in-place rewrite that restores mtime can also look like
                # publication ctime settling. Never accept its changed bytes.
                raise PreferenceError(UNSAFE_STORAGE)
        return raw, info
    raise PreferenceError(BUSY) from None


def _object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise PreferenceError(INVALID_DATA)
        value[key] = item
    return value


def _constant(value):
    raise PreferenceError(INVALID_DATA)


def _decode(raw):
    try:
        return json.loads(
            raw.decode("utf-8"), object_pairs_hook=_object, parse_constant=_constant
        )
    except (ValueError, UnicodeError, RecursionError):
        raise PreferenceError(INVALID_DATA) from None


def _bounded_tree(value):
    pending = [(value, 0)]
    count = 0
    try:
        while pending:
            item, depth = pending.pop()
            count += 1
            if count > MAX_NODES or depth > MAX_DEPTH:
                raise PreferenceError(INVALID_DATA)
            if isinstance(item, dict):
                for key in item:
                    key.encode("utf-8")
                pending.extend((child, depth + 1) for child in item.values())
            elif isinstance(item, list):
                pending.extend((child, depth + 1) for child in item)
            elif isinstance(item, str):
                item.encode("utf-8")
            elif isinstance(item, float) and not math.isfinite(item):
                raise PreferenceError(INVALID_DATA)
    except UnicodeError:
        raise PreferenceError(INVALID_DATA) from None


def _valid_web(web):
    if not isinstance(web, dict):
        return False
    if "auto_refresh" in web and type(web["auto_refresh"]) is not bool:
        return False
    if "refresh_interval" in web and (
        type(web["refresh_interval"]) is not int
        or not 1 <= web["refresh_interval"] <= 60
    ):
        return False
    if "theme" in web and web["theme"] not in WEB_THEMES:
        return False
    if "inline_timestamps" in web and type(web["inline_timestamps"]) is not bool:
        return False
    if "session_blink" in web and type(web["session_blink"]) is not bool:
        return False
    return True


def _preferences(directory):
    raw, info = _read_file(directory, FILE_NAME, private=True, maximum=MAX_BYTES)
    if raw is None:
        return {"host_drop": DEFAULT_HOST_DROP}, None, None
    value = _decode(raw)
    addons = value.get("addons", {}) if isinstance(value, dict) else None
    web = value.get("web", {}) if isinstance(value, dict) else None
    if (
        not isinstance(value, dict)
        or type(value.get("version")) is not int
        or value["version"] != 1
        or value.get("workspace") != directory.workspace_id
        or type(value.get("host_drop")) is not bool
        or not isinstance(addons, dict)
        or not _valid_web(web)
        or any(
            item.name in saved and not item.accepts(saved[item.name])
            for item in PREFERENCES
            for saved in (addons if item.addon else value,)
        )
    ):
        raise PreferenceError(INVALID_DATA)
    _bounded_tree(value)
    return value, info, raw


def read(workspace_path, workspace_id):
    """Return saved fields, or exactly {'host_drop': True} when the file is absent.

    Saved mappings include validated version/workspace fields and bounded unknown
    future fields. No file, lock, directory or runtime operation is created.
    """
    with _directory(workspace_path, workspace_id) as directory:
        value, _, _ = _preferences(directory)
        directory.check()
        return value


def enabled(workspace_path, workspace_id):
    """Return the requested boolean, without testing compatibility or activating it."""
    return read(workspace_path, workspace_id)["host_drop"]


def _check_lock(directory, fd, name=LOCK_NAME):
    info = os.fstat(fd)
    _file_info(info, private=True, maximum=0)
    entry = os.stat(name, dir_fd=directory.fd, follow_symlinks=False)
    if _stamp(entry) != _stamp(info):
        raise PreferenceError(UNSAFE_STORAGE)


@contextmanager
def _locked(directory, name=LOCK_NAME):
    fd = None
    try:
        directory.check()
        try:
            existing = os.stat(name, dir_fd=directory.fd, follow_symlinks=False)
        except FileNotFoundError:
            existing = None
        if existing is not None:
            _file_info(existing, private=True, maximum=0)
        flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        if existing is not None:
            fd = os.open(
                name,
                flags,
                dir_fd=directory.fd,
            )
            if _identity(os.fstat(fd)) != _identity(existing):
                raise PreferenceError(UNSAFE_STORAGE)
        else:
            try:
                fd = os.open(
                    name,
                    flags | os.O_CREAT | os.O_EXCL,
                    0o600,
                    dir_fd=directory.fd,
                )
                # With a usual umask the new lock is private already. A
                # redundant chmod would race a contender's FD/name stamp check.
                if stat.S_IMODE(os.fstat(fd).st_mode) != 0o600:
                    os.fchmod(fd, 0o600)
            except FileExistsError:
                fd = os.open(name, flags, dir_fd=directory.fd)
        _check_lock(directory, fd, name)
        deadline = time.monotonic() + LOCK_TIMEOUT
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise PreferenceError(BUSY) from None
                time.sleep(LOCK_POLL)
        directory.check()
        _check_lock(directory, fd, name)
        yield fd
    finally:
        _close(fd)


def _encode(value):
    try:
        raw = (
            json.dumps(
                value, ensure_ascii=False, allow_nan=False, separators=(",", ":")
            )
            + "\n"
        ).encode("utf-8")
        if len(raw) > MAX_BYTES:
            raise PreferenceError(INVALID_DATA)
        return raw
    except (ValueError, UnicodeError, RecursionError):
        raise PreferenceError(INVALID_DATA) from None


def _unchanged(directory, expected, name=FILE_NAME):
    try:
        current = os.stat(name, dir_fd=directory.fd, follow_symlinks=False)
    except FileNotFoundError:
        current = None
    if (expected is None) != (current is None):
        raise PreferenceError(UNSAFE_STORAGE)
    if current is not None:
        _file_info(current, private=True, maximum=MAX_BYTES)
        if _stamp(current) != _stamp(expected):
            raise PreferenceError(UNSAFE_STORAGE)


class _OwnedIntent:
    """Durably publish one no-replace intent and pin its inode for exact removal."""

    def __init__(self, box, path, workspace, name):
        self.box, self.path, self.workspace, self.name = box, path, workspace, name
        self.fd = None
        self.directory = None
        self.raw = None
        self.published = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        _close(self.fd)

    def _read_owned(self, directory):
        if self.directory != directory.identity:
            raise PreferenceError(UNSAFE_STORAGE)
        raw, info = _read_file(directory, self.name, private=True, maximum=2048)
        if raw is not None and (
            self.fd is None
            or raw != self.raw
            or _stamp(info) != _stamp(os.fstat(self.fd))
            or self.published is not None
            and _stamp(info) != self.published
        ):
            raise PreferenceError(UNSAFE_STORAGE)
        return info

    def publish(self, value):
        self.raw = _encode(value)
        with _directory(self.path, self.workspace) as directory:
            self.directory = directory.identity
            with self.box._atomic_json_file(
                self.path.with_name(self.name), binary=True, durable=True, replace=False
            ) as stream:
                # Even if publication or its directory fsync fails, retain
                # ownership of this inode until the caller classifies dispatch.
                self.fd = os.dup(stream.fileno())
                stream.write(self.raw)
            directory.check()
            info = self._read_owned(directory)
            if info is None:
                raise PreferenceError(SAVE_UNVERIFIED)
            self.published = _stamp(info)

    def remove(self, registry, *, never_dispatched=False):
        with _directory(self.path, self.workspace) as directory:
            current, info = _read_file(
                directory, "workspace.json", private=False, maximum=MAX_REGISTRY_BYTES
            )
            if current is None or _decode(current) != registry:
                raise PreferenceError(UNSAFE_STORAGE)
            intent = self._read_owned(directory)
            if intent is None:
                # A failed publication before link left no canonical intent.
                if never_dispatched and self.published is None:
                    return
                raise PreferenceError(SAVE_UNVERIFIED)
            directory.check()
            if _stamp(
                os.stat("workspace.json", dir_fd=directory.fd, follow_symlinks=False)
            ) != _stamp(info):
                raise PreferenceError(UNSAFE_STORAGE)
            _unchanged(directory, intent, self.name)
            os.unlink(self.name, dir_fd=directory.fd)
            os.fsync(directory.fd)


def _write(
    directory,
    lock_fd,
    value,
    previous,
    *,
    name=FILE_NAME,
    lock_name=LOCK_NAME,
    durable=True,
    before_replace=None,
):
    raw = _encode(value)
    temporary = "." + name.removesuffix(".json") + "-" + secrets.token_hex(16) + ".tmp"
    fd = None
    identity = None
    replacing = False
    try:
        fd = os.open(
            temporary,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=directory.fd,
        )
        identity = _identity(os.fstat(fd))
        os.fchmod(fd, 0o600)
        remaining = memoryview(raw)
        while remaining:
            written = os.write(fd, remaining)
            if written <= 0:
                raise OSError
            remaining = remaining[written:]
        if durable:
            os.fsync(fd)
        info = os.fstat(fd)
        _file_info(info, private=True, maximum=MAX_BYTES)
        if info.st_size != len(raw):
            raise PreferenceError(SAVE_UNVERIFIED)
        if before_replace is None:
            directory.check()
            directory.registration()
        else:
            # The reviewed path checks the same pinned directory and exact
            # registration, after its final host authority probe.
            before_replace()
        _check_lock(directory, lock_fd, lock_name)
        _unchanged(directory, previous, name)
        entry = os.stat(temporary, dir_fd=directory.fd, follow_symlinks=False)
        if _stamp(entry) != _stamp(info):
            raise PreferenceError(UNSAFE_STORAGE)
        replacing = True
        os.replace(temporary, name, src_dir_fd=directory.fd, dst_dir_fd=directory.fd)
        if durable:
            os.fsync(directory.fd)
        directory.check()
        saved = os.stat(name, dir_fd=directory.fd, follow_symlinks=False)
        _file_info(saved, private=True, maximum=MAX_BYTES)
        if _stamp(saved) != _stamp(os.fstat(fd)):
            raise PreferenceError(SAVE_UNVERIFIED)
        return _stamp(saved)
    except OSError:
        if before_replace is not None:
            if replacing:
                raise ReviewedSaveUnverified() from None
            raise PreferenceError(UNSAFE_STORAGE) from None
        raise PreferenceError(SAVE_UNVERIFIED) from None
    except PreferenceError:
        if before_replace is not None and replacing:
            raise ReviewedSaveUnverified() from None
        raise
    finally:
        _close(fd)
        if identity is not None:
            try:
                directory.check()
                try:
                    current = os.stat(
                        temporary, dir_fd=directory.fd, follow_symlinks=False
                    )
                except FileNotFoundError:
                    current = None
                if current is not None:
                    _file_info(current, private=True, maximum=MAX_BYTES)
                    if _identity(current) == identity:
                        os.unlink(temporary, dir_fd=directory.fd)
                    elif before_replace is not None:
                        raise PreferenceError(UNSAFE_STORAGE)
            except (OSError, PreferenceError):
                if before_replace is not None:
                    raise ReviewedSaveUnverified() from None


@dataclass(frozen=True, slots=True, repr=False)
class BooleanSnapshot:
    """Host-local review material; do not serialize revisions or paths."""

    workspace_path: Path
    workspace_id: str
    directory_identity: tuple[int, int]
    registration_identity: tuple[int, ...]
    registration_fingerprint: str
    preference_revision: tuple | None
    saved: tuple[tuple[str, bool | None], ...]


def boolean_changes(changes):
    """Canonicalize only a nonempty patch of existing boolean preferences."""
    if (
        type(changes) is not dict
        or not 1 <= len(changes) <= len(BOOLEAN_FIELDS)
        or any(
            type(name) is not str
            or name not in BOOLEAN_FIELDS
            or type(value) is not bool
            for name, value in changes.items()
        )
    ):
        raise PreferenceError(INVALID_DATA)
    return tuple((name, changes[name]) for name in BOOLEAN_FIELDS if name in changes)


def _registration_revision(directory):
    raw, info = directory.registration()
    return (
        (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns),
        hashlib.sha256(raw).hexdigest(),
    )


def _preference_revision(info, raw):
    return None if info is None else (_stamp(info), hashlib.sha256(raw).digest())


def read_boolean_snapshot(workspace_path, workspace_id):
    """Read finite saved choices (None means inherited) and exact revisions."""
    with _directory(workspace_path, workspace_id) as directory:
        identity, fingerprint = _registration_revision(directory)
        value, info, raw = _preferences(directory)
        directory.check()
        return BooleanSnapshot(
            directory.path / "workspace.json",
            workspace_id,
            directory.identity,
            identity,
            fingerprint,
            _preference_revision(info, raw),
            tuple(
                (name, value.get(name) if info is not None else None)
                for name in BOOLEAN_FIELDS
            ),
        )


def save_reviewed_booleans(reviewed, changes, *, authorize):
    """Compare exact state under the ordinary preference lock, publish and reread.

    Only the finite boolean patch is admitted. ``authorize`` is a trusted,
    bounded, read-only host recheck just before publication, not a confirmation
    prompt. The lock serializes cooperating preference writers, not lifecycle
    registry updates or grant revocation. A final positive check admits this
    publication; a later revoke cannot undo it. Registry/namespace changes
    cannot be made atomic with the separate preference name; detect observed
    target changes near publication and turn post-publication drift into an
    unverified result rather than guessing or rolling back.
    """
    updates = dict(boolean_changes(changes))
    if type(reviewed) is not BooleanSnapshot or not callable(authorize):
        raise PreferenceError(INVALID_DATA)

    def require_target(directory):
        directory.check()
        if directory.identity != reviewed.directory_identity or _registration_revision(
            directory
        ) != (reviewed.registration_identity, reviewed.registration_fingerprint):
            raise PreferenceError(STALE_REVIEW)

    def read_expected(directory):
        require_target(directory)
        value, info, raw = _preferences(directory)
        if _preference_revision(info, raw) != reviewed.preference_revision:
            raise PreferenceError(STALE_REVIEW)
        return value, info

    with _directory(reviewed.workspace_path, reviewed.workspace_id) as directory:
        # Refuse known stale or invalid storage before creating even the lock.
        initial, _ = read_expected(directory)
        _encode(
            {**initial, "version": 1, "workspace": reviewed.workspace_id, **updates}
        )
        with _locked(directory) as lock_fd:
            current, previous = read_expected(directory)
            value = {
                **current,
                "version": 1,
                "workspace": reviewed.workspace_id,
                **updates,
            }
            expected = _encode(value)

            def admit():
                if authorize() is not True:
                    raise PreferenceError(STALE_REVIEW)
                require_target(directory)

            saved = _write(directory, lock_fd, value, previous, before_replace=admit)
            try:
                _, info, raw = _preferences(directory)
                require_target(directory)
                _check_lock(directory, lock_fd)
                _unchanged(directory, info)
                if info is None or _stamp(info) != saved or raw != expected:
                    raise ReviewedSaveUnverified()
            except (OSError, PreferenceError):
                raise ReviewedSaveUnverified() from None


def set_host_drop(workspace_path, workspace_id, enabled):
    if type(enabled) is not bool:
        raise PreferenceError(INVALID_VALUE)
    return set_preferences(workspace_path, workspace_id, host_drop=enabled)


def set_preferences(
    workspace_path,
    workspace_id,
    *,
    addon=None,
    web=None,
    clear=(),
    **values,
):
    """Atomically save explicit choices, preserving other fields under the lock.

    Keyword names come from PREFERENCES; None leaves a choice unchanged. ``clear``
    returns an inheriting choice to its policy.
    """
    known = {item.name: item for item in PREFERENCES}
    updates, addons = {}, {}
    for name, value in values.items():
        item = known.get(name)
        if item is None:
            raise TypeError(f"unknown preference: {name}")
        if value is None:
            continue
        if not item.accepts(value):
            raise PreferenceError(item.invalid or f"Invalid value for {name}.")
        (addons if item.addon else updates)[name] = value
    if any(
        name not in known or not known[name].inherit or name in updates
        for name in clear
    ):
        raise PreferenceError(INVALID_DATA)
    if addon is not None:
        if (
            not isinstance(addon, tuple)
            or len(addon) != 2
            or not isinstance(addon[0], str)
            or addon[0] not in _addons()
            or type(addon[1]) is not bool
        ):
            raise PreferenceError(INVALID_ADDON)
        addons[addon[0]] = addon[1]
    if web is not None and (
        not isinstance(web, dict)
        or any(key not in WEB_DEFAULTS for key in web)
        or not _valid_web(web)
    ):
        raise PreferenceError(INVALID_WEB)

    def apply(current):
        value = {**current, "version": 1, "workspace": workspace_id, **updates}
        for name in clear:
            value.pop(name, None)
        if addons:
            value["addons"] = {**current.get("addons", {}), **addons}
        if web is not None:
            value["web"] = {**current.get("web", {}), **web}
        return value

    with _directory(workspace_path, workspace_id) as directory:
        # Refuse pre-existing unsafe/corrupt state before creating even the lock.
        initial, _, _ = _preferences(directory)
        _encode(apply(initial))
        with _locked(directory) as lock_fd:
            directory.registration()
            current, previous, _ = _preferences(directory)
            value = apply(current)
            _write(directory, lock_fd, value, previous)
            return value


def _control_key(item):
    return item.name.replace("-", "_")


def controls(saved, *, box=None, data=None):
    """Describe every preference and add-on, with its current value, for a screen.

    ``box`` and the workspace ``data`` let inherited choices say what they mean.
    """
    result = []
    for item in _control_order(PREFERENCES):
        source = saved.get("addons", {}) if item.addon else saved
        field = {
            "key": _control_key(item),
            "label": item.control_label or item.label,
            "title": item.label,
            "kind": item.kind,
            "value": source.get(item.name, item.default),
        }
        if item.warning:
            field["warning"] = item.warning
        if item.applies and data is not None:
            field["applies"] = bool(item.applies(data))
        if item.kind == "choice":
            field["choices"] = [list(choice) for choice in item.choices]
        elif item.kind == "number":
            field.update(minimum=item.minimum, maximum=item.maximum)
        if item.inherit:
            field["inherit"] = item.inherit
            field["inherited"] = None
            if box is not None and item.policy:
                try:
                    field["inherited"] = item.policy(box, data) is True
                except Exception:
                    pass
        result.append(field)
    return result


def save_controls(workspace_path, workspace_id, changes):
    """Save only the values a screen changed; None restores an inherited choice."""
    known = {_control_key(item): item for item in PREFERENCES}
    values, clear = {}, []
    for key, value in changes.items():
        item = known.get(key)
        if item is None:
            continue
        if value is None:
            if item.inherit:
                clear.append(item.name)
        elif item.accepts(value):
            values[item.name] = value
        else:
            raise PreferenceError(item.invalid or f"Invalid value for {item.name}.")
    if values or clear:
        set_preferences(workspace_path, workspace_id, clear=tuple(clear), **values)
    return bool(values or clear)


def _number_argument(item):
    def parse(text):
        if text == "off":
            return text
        if text.isascii() and text.isdecimal() and item.accepts(int(text)):
            return int(text)
        raise argparse.ArgumentTypeError(
            f"expected off or a number from {item.minimum} to {item.maximum}"
        )

    return parse


def parser():
    result = argparse.ArgumentParser(
        prog="oc-box preferences",
        description="Read or save host-only preferences for future workspace TUI clients.",
        epilog="Output flags change only the display; explicit settings are still saved.",
    )
    selectors = result.add_mutually_exclusive_group()
    selectors.add_argument(
        "--project",
        type=Path,
        metavar="PATH",
        help="select the registered workspace for a project (default: current directory)",
    )
    selectors.add_argument(
        "--workspace", metavar="ID", help="select an existing workspace by its ID"
    )
    for item in _commands():
        if item.kind == "switch":
            options = {"choices": ("on", "off"), "metavar": "on|off"}
        elif item.kind == "choice":
            names = tuple(value for value, _ in item.choices)
            options = {"choices": names, "metavar": "|".join(names)}
        else:
            options = {"type": _number_argument(item), "metavar": "N|off"}
        result.add_argument(
            "--" + item.name.replace("_", "-"), help=item.help, **options
        )
    output = result.add_mutually_exclusive_group()
    output.add_argument(
        "--json", action="store_true", help="emit machine-readable preference status"
    )
    output.add_argument(
        "--table",
        action="store_true",
        help="show preference values and sources in a table",
    )
    return result


def _table(value, source, changed):
    if __package__:
        from . import cli_table
    else:
        import cli_table

    rows = []
    for item in _commands():
        current = value.get(item.name, item.default)
        saved = source == "saved" and item.name in value
        rows.append(
            (
                item.label,
                "inherit" if current is None else _shown(item, current),
                "saved" if saved else item.inherit or "default",
            )
        )
    status = cli_table.render(("PREFERENCE", "VALUE", "SOURCE"), tuple(rows))
    scope = {
        "Scope": "Future workspace TUI clients (host only)",
        "Current clients": "unchanged",
    }
    if changed:
        scope["Result"] = "Explicit preferences saved"
    return status + "\n\n" + cli_table.fields(scope)


def _registered(box, project, workspace, *, allow_missing=False):
    if workspace is not None and not _ID.fullmatch(workspace):
        raise PreferenceError(INVALID_WORKSPACE)
    try:
        path, data = box.find_workspace(project, workspace)
    except Exception:
        raise PreferenceError(INVALID_WORKSPACE) from None
    if allow_missing and path is None and data is None:
        return None, None
    ident = data.get("id") if isinstance(data, dict) else None
    if (
        path is None
        or not isinstance(ident, str)
        or not _ID.fullmatch(ident)
        or (workspace is not None and ident != workspace)
    ):
        raise PreferenceError(INVALID_WORKSPACE)
    return path, ident


def addon_cli(box, args):
    parser = argparse.ArgumentParser(
        prog="oc-box addon",
        description="List native TUI add-ons or save a workspace switch for future owning launches.",
        allow_abbrev=False,
    )
    parser.add_argument("name", nargs="?", choices=tuple(_addons()))
    parser.add_argument("setting", nargs="?", choices=("on", "off"))
    selectors = parser.add_mutually_exclusive_group()
    selectors.add_argument("--project", type=Path, metavar="PATH")
    selectors.add_argument("--workspace", metavar="ID")
    args = parser.parse_args(args)
    if os.environ.get("OC_BOX_CONTAINER") == "1":
        raise box.BoxError("Run 'oc-box addon' on the host.")
    try:
        path, ident = _registered(
            box,
            args.project,
            args.workspace,
            allow_missing=args.setting is None
            and args.project is None
            and args.workspace is None,
        )
        if args.setting is not None:
            value = set_preferences(
                path, ident, addon=(args.name, args.setting == "on")
            )
        else:
            value = read(path, ident) if path is not None else {}
    except PreferenceError as error:
        raise box.BoxError(str(error)) from None
    if __package__:
        from . import cli_table
    else:
        import cli_table

    def status(enabled):
        return "enabled" if enabled else "disabled"

    print(
        cli_table.render(
            ("ADD-ON", "SETTING", "DEFAULT"),
            (
                (
                    name,
                    status(value.get("addons", {}).get(name, default)),
                    status(default),
                )
                for name, default in _addons().items()
                if args.name is None or args.name == name
            ),
        )
    )
    if path is None:
        print("No registered workspace selected; showing defaults.")
    elif args.setting is not None:
        print("Saved for the next owning TUI launch; current clients unchanged.")
    return 0


def cli(box, args):
    args = parser().parse_args(args)
    if os.environ.get("OC_BOX_CONTAINER") == "1":
        raise box.BoxError(HOST_ONLY)
    try:
        path, ident = _registered(box, args.project, args.workspace)
        updates = {}
        for item in _commands():
            given = getattr(args, item.name)
            if given is not None:
                updates[item.name] = given == "on" if item.kind == "switch" else given
        changed = bool(updates)
        value = (
            set_preferences(path, ident, **updates) if changed else read(path, ident)
        )
    except PreferenceError as error:
        raise box.BoxError(str(error)) from None
    source = "saved" if "version" in value else "default"
    if args.json:
        projected = {
            item.name: value.get(item.name, item.default)
            for item in _commands()
            if item.json_always
        }
        projected["source"] = source
        # Absent fields inherit their default rules; don't materialize new
        # fields in the established JSON shape for existing preferences.
        projected.update(
            (item.name, value[item.name])
            for item in _commands()
            if not item.json_always and item.name in value
        )
        if changed:
            projected.update(
                applies_to_future_clients=True, current_clients_unchanged=True
            )
        print(json.dumps(projected, separators=(",", ":")))
    elif args.table:
        print(_table(value, source, changed))
    elif changed:
        saved = [item for item in _commands() if item.name in updates]
        for item in saved:
            label = item.short_label or item.label
            label = item.saved_label or label[0].lower() + label[1:]
            print(f"Saved {label} preference: {_shown(item, updates[item.name])}.")
        print("Applies to future TUI clients; current clients keep their setting.")
        for item in saved:
            if item.note:
                print(item.note)
    else:
        for item in _control_order(_commands()):
            current = value.get(item.name, item.default)
            if current is None:
                shown = f"inherit ({item.inherit})"
            else:
                origin = source if item.name in value else "default"
                shown = f"{_shown(item, current)} ({origin})"
            print(f"{item.short_label or item.label} preference: {shown}.")
    return 0

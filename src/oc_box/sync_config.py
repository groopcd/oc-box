"""Container-only config refresh; retain installed dependencies when unchanged."""

import contextlib
import io
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile


LOCKFILES = ("package-lock.json", "bun.lock", "bun.lockb")
DEPENDENCY_FILES = ("package.json", *LOCKFILES)
PLUGIN_PACKAGE = "@opencode-ai/plugin"
V2_PLUGIN_PACKAGE = "@opencode/plugin"
SYNC_STAMP_NAME = ".oc-box-config-sync.json"
SYNC_STAMP_VERSION = 1
_SYNC_STAMP_MAX_BYTES = 4 * 1024 * 1024
_SYNC_STAMP_KEYS = frozenset(
    (
        "version",
        "archive_sha256",
        "args",
        "reused",
        "has_node_modules",
        "has_ui_state",
        "has_cli_json",
        "absent_managed",
        "source_hash",
        "files",
    )
)
# The verified plugin install, kept aside while its replacement is installed.
PREVIOUS_SDK = ".oc-box-previous-sdk"
SDK_STATE_NAME = ".oc-box-dependencies.json"
# Set on every npm of an install, and inherited by the scripts it runs.
INSTALL_MARKER = "OC_BOX_PLUGIN_INSTALL=1"
REGISTRY_DOWN = 3
REGISTRY_SILENT = 4
# No name, no route or nobody listening: true for every request to that host.
_DOWN_ERRORS = frozenset(
    (
        "EAI_AGAIN",
        "ECONNREFUSED",
        "EHOSTUNREACH",
        "ENETDOWN",
        "ENETUNREACH",
        "ENOTFOUND",
    )
)
# Slow, filtered or broken off: other requests may still be answered.
_SILENT_ERRORS = frozenset(
    (
        "ECONNABORTED",
        "ECONNRESET",
        "ECONNECTIONTIMEOUT",
        "EIDLETIMEOUT",
        "ERESPONSETIMEOUT",
        "ERR_SOCKET_TIMEOUT",
        "ETIMEDOUT",
        "ETRANSFERTIMEOUT",
        "FETCH_ERROR",  # npm's request timeout
    )
)
_MANAGED_OPTIONAL_PATHS = (
    "plugins/oc-box-ui-state",
    "plugins/oc-box-build-permissions",
    "oc-box-profile.json",
    "plugins/oc-box-build-permissions.js",
)
_EXTRA_STAMP_FILES = (
    "AGENTS.md",
    "cli.json",
    "package.json",
    *LOCKFILES,
    "node_modules/.package-lock.json",
    f"node_modules/{V2_PLUGIN_PACKAGE}/package.json",
    f"node_modules/{PLUGIN_PACKAGE}/package.json",
)

# Each interval starts at an affected release and ends at its fixed release.
# The glob floor covers GHSA-3g3m-2fjr-6pw4, GHSA-qxr8-q827-836c,
# GHSA-c2rc-mfgr-7g6v, GHSA-hp5p-9wvv-f553, GHSA-ph72-6qx5-m2gq and
# GHSA-w4g8-mp59-hhc3.
# GHSA-w3gc-668g-rf8f extends GHSA-ghv9-86vm-4v8m on both cross-spawn majors.
# GHSA-3924-r96c-gp9w extends the earlier minimatch ranges
# (GHSA-g3hv-75wg-m249, GHSA-cf2h-pxjq-68xw, GHSA-c859-jr93-m5j4).
# GHSA-7c32-79xj-j3jp has no fix on tar 7.x. GHSA-2h56-6pjq-xv8m,
# GHSA-5vw7-xqq4-x9hg, GHSA-q6pp-gp3x-fc7h and later reports need tar 8.2.3.
# GHSA-p9q2-3w37-w9wr needs minimatch 11.0.25; glob 15.0.20 needs 11.0.31.
SDK_PATCH_RANGES = (
    ("glob", (9, 0, 0), (15, 0, 20)),
    ("minimatch", (7, 0, 0), (11, 0, 31)),
    ("cross-spawn", (0, 0, 0), (6, 0, 8)),
    ("cross-spawn", (7, 0, 0), (7, 1, 1)),
    ("tar", (0, 0, 0), (8, 2, 3)),
)
SDK_PATCH_PACKAGES = {name for name, _, _ in SDK_PATCH_RANGES}


def sdk_security_overrides(runtime_version):
    # Scope the advisories to the selected SDK. Include the fixed endpoint:
    # npm versions that recheck the already-overridden edge during `ci`
    # must still match that pin. Requirements strictly above it do not match.
    if isinstance(runtime_version, str) and re.fullmatch(
        r"2\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?", runtime_version
    ):
        fixes = {}
        for name, affected, fixed in SDK_PATCH_RANGES:
            floor = ".".join(map(str, affected))
            pin = ".".join(map(str, fixed))
            fixes[f"{name}@>={floor} <={pin}"] = pin
        return {f"{V2_PLUGIN_PACKAGE}@{runtime_version}": fixes}
    return {}


def superseded_sdk_pin(selector, pin):
    """An override oc-box wrote for a floor it has since raised."""
    if not isinstance(pin, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", pin):
        return False
    release = tuple(map(int, pin.split(".")))
    return any(
        selector == f"{name}@>={'.'.join(map(str, affected))} <={pin}"
        and release < fixed
        for name, affected, fixed in SDK_PATCH_RANGES
    )


def runtime_manifest(manifest, package, version, security_overrides):
    effective = json.loads(json.dumps(manifest)) if manifest is not None else {}
    effective.setdefault("dependencies", {})[package] = version
    if security_overrides:
        overrides = effective.get("overrides", {})
        # npm selects matching ancestors in insertion order. Put the exact SDK
        # selector ahead of broader rules.
        effective["overrides"] = {**security_overrides, **overrides}
        for selector, fixes in security_overrides.items():
            scoped = overrides.get(selector, {})
            if isinstance(scoped, dict):
                # npm applies the first matching rule, so an earlier release's
                # floor left in this manifest would win over the raised one.
                scoped = {
                    name: value
                    for name, value in scoped.items()
                    if not superseded_sdk_pin(name, value)
                }
            if not isinstance(scoped, dict) or any(
                name in scoped and scoped[name] != fixed
                for name, fixed in fixes.items()
            ):
                raise ValueError("Conflicting OpenCode SDK security override.")
            effective["overrides"][selector] = {**scoped, **fixes}
    return effective


def _shallow(value, levels=64):
    """False for nesting that walking or re-encoding could overflow on."""
    if isinstance(value, dict):
        value = list(value.values())
    if not isinstance(value, list):
        return True
    return levels > 0 and all(_shallow(item, levels - 1) for item in value)


def read_json(path):
    try:
        value = json.loads(path.read_text())
    except (OSError, ValueError, RecursionError):
        return None
    return value if _shallow(value) else None


def sdk_lock_packages(lockfile, version):
    """Verified lock inventory, or None for unknown/affected resolutions."""
    lock = read_json(lockfile)
    if not isinstance(lock, dict) or lock.get("lockfileVersion") not in (2, 3):
        return None
    packages = lock.get("packages")
    if not isinstance(packages, dict):
        return None
    sdk = packages.get(f"node_modules/{V2_PLUGIN_PACKAGE}")
    if not isinstance(sdk, dict) or sdk.get("version") != version:
        return None
    for location, item in packages.items():
        path = PurePosixPath(location)
        if not isinstance(item, dict) or path.is_absolute() or ".." in path.parts:
            return None
        names = sdk_lock_names(location, item)
        if not names & SDK_PATCH_PACKAGES:
            continue
        release = item.get("version")
        # Refuse unknown/prerelease identities rather than treating them as fixed.
        if not isinstance(release, str) or not re.fullmatch(
            r"[0-9]+\.[0-9]+\.[0-9]+", release
        ):
            return None
        triplet = tuple(map(int, release.split(".")))
        if any(
            name in names and affected <= triplet < fixed
            for name, affected, fixed in SDK_PATCH_RANGES
        ):
            return None
    return packages


def sdk_lock_names(location, item):
    names = {PurePosixPath(location).name}
    if isinstance(item.get("name"), str):
        names.add(item["name"])
    return names


def sdk_lock_safe(lockfile, version):
    return sdk_lock_packages(lockfile, version) is not None


def sdk_modules_match(config, version):
    """Check npm's installed inventory and the managed packages on disk."""
    manifest = sdk_lock_packages(config / "package-lock.json", version)
    installed = sdk_lock_packages(config / "node_modules/.package-lock.json", version)
    if manifest is None or installed is None:
        return False
    for location, item in manifest.items():
        if (
            location == f"node_modules/{V2_PLUGIN_PACKAGE}"
            or sdk_lock_names(location, item) & SDK_PATCH_PACKAGES
        ) and location not in installed:
            # npm can omit optional nodes for another platform, but an
            # unlisted on-disk copy is not evidence that the checked version
            # was installed. Even a dangling link is not a clean omission.
            if item.get("optional") is not True or os.path.lexists(config / location):
                return False
    for location, item in installed.items():
        expected = manifest.get(location, {})
        names = sdk_lock_names(location, item) | sdk_lock_names(location, expected)
        if (
            not names & SDK_PATCH_PACKAGES
            and location != f"node_modules/{V2_PLUGIN_PACKAGE}"
        ):
            continue
        path = config / location
        if not path.resolve().is_relative_to(config.resolve()):
            return False
        installed_file = read_json(path / "package.json")
        if (
            expected.get("version") != item.get("version")
            or not isinstance(installed_file, dict)
            or installed_file.get("version") != item.get("version")
        ):
            return False
    return True


def write_cache_state(state_file, state):
    temporary = state_file.with_suffix(".tmp")
    temporary.write_text(json.dumps(state))
    temporary.replace(state_file)


_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_SHA256_RE = re.compile(r"[0-9a-f]{64}")


def _close_fd(fd):
    if fd is not None:
        try:
            os.close(fd)
        except OSError:
            pass


def _valid_relpath(relpath):
    if not isinstance(relpath, str) or not relpath or "\x00" in relpath:
        return False
    path = PurePosixPath(relpath)
    return not (
        path.is_absolute()
        or path.as_posix() != relpath
        or any(part in ("", ".", "..") for part in path.parts)
        or path.parts[0] == SYNC_STAMP_NAME
        or path.parts[0].startswith(f".{SYNC_STAMP_NAME}.")
    )


def _normalized_args(runtime_version, standalone, security_overrides):
    return {
        "runtime_version": runtime_version,
        "standalone": bool(standalone),
        "sdk_security_overrides": security_overrides,
    }


def _stat_managed_file(config, relpath, euid):
    if not _valid_relpath(relpath):
        return None
    parts = PurePosixPath(relpath).parts
    try:
        cursor = config
        for part in (None, *parts[:-1]):
            if part is not None:
                cursor = cursor / part
            pinfo = cursor.lstat()
            if not stat.S_ISDIR(pinfo.st_mode) or pinfo.st_uid != euid:
                return None
        info = (cursor / parts[-1]).lstat()
    except OSError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_uid != euid or info.st_nlink != 1:
        return None
    target_path = cursor / parts[-1]
    fd = None
    try:
        fd = os.open(target_path, _FILE_FLAGS)
        finfo = os.fstat(fd)
        if (
            finfo.st_dev,
            finfo.st_ino,
            finfo.st_size,
            finfo.st_mtime_ns,
            finfo.st_ctime_ns,
        ) != (
            info.st_dev,
            info.st_ino,
            info.st_size,
            info.st_mtime_ns,
            info.st_ctime_ns,
        ):
            return None
        digest = hashlib.sha256()
        with os.fdopen(fd, "rb") as stream:
            fd = None
            while chunk := stream.read(65536):
                digest.update(chunk)
    except OSError:
        return None
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
    return {
        "size": info.st_size,
        "mtime_ns": info.st_mtime_ns,
        "ctime_ns": info.st_ctime_ns,
        "mode": stat.S_IMODE(info.st_mode),
        "ino": info.st_ino,
        "sha256": digest.hexdigest(),
    }


def _list_config_tree_strict(config, euid):
    """Walk ~/.config/opencode (excluding node_modules and stamp) rejecting symlinks."""
    found_files = set()
    found_dirs = set()
    stack = [(config, "")]
    while stack:
        current, rel_prefix = stack.pop()
        try:
            entries = list(os.scandir(current))
        except OSError:
            return None
        for entry in entries:
            name = entry.name
            if not rel_prefix and name in ("node_modules", SYNC_STAMP_NAME):
                continue
            rel = f"{rel_prefix}/{name}" if rel_prefix else name
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError:
                return None
            if stat.S_ISLNK(info.st_mode) or info.st_uid != euid:
                return None
            if stat.S_ISDIR(info.st_mode):
                found_dirs.add(rel)
                stack.append((Path(entry.path), rel))
            elif stat.S_ISREG(info.st_mode):
                if info.st_nlink != 1:
                    return None
                found_files.add(rel)
            else:
                return None
    return found_files, found_dirs


def _path_lexists_safe(config, relpath):
    if not _valid_relpath(relpath):
        return True
    parts = PurePosixPath(relpath).parts
    cursor = config
    for part in parts[:-1]:
        cursor = cursor / part
        try:
            pinfo = cursor.lstat()
        except FileNotFoundError:
            return False
        except OSError:
            return True
        if not stat.S_ISDIR(pinfo.st_mode):
            return True
    return os.path.lexists(cursor / parts[-1])


def _validate_sync_stamp(data):
    if (
        not isinstance(data, dict)
        or set(data) != _SYNC_STAMP_KEYS
        or type(data["version"]) is not int
        or data["version"] != SYNC_STAMP_VERSION
        or not isinstance(data["args"], dict)
        or not isinstance(data["archive_sha256"], str)
        or _SHA256_RE.fullmatch(data["archive_sha256"]) is None
        or not isinstance(data["source_hash"], str)
        or _SHA256_RE.fullmatch(data["source_hash"]) is None
        or any(
            type(data[k]) is not bool
            for k in ("reused", "has_node_modules", "has_ui_state", "has_cli_json")
        )
        or not isinstance(data["absent_managed"], list)
        or not all(_valid_relpath(p) for p in data["absent_managed"])
        or not isinstance(data["files"], dict)
    ):
        return None
    for relpath, meta in data["files"].items():
        if (
            not _valid_relpath(relpath)
            or not isinstance(meta, dict)
            or set(meta) != {"size", "mtime_ns", "ctime_ns", "mode", "ino", "sha256"}
            or any(
                type(meta[k]) is not int
                or (k not in ("mtime_ns", "ctime_ns") and meta[k] < 0)
                for k in ("size", "mtime_ns", "ctime_ns", "mode", "ino")
            )
            or not isinstance(meta["sha256"], str)
            or _SHA256_RE.fullmatch(meta["sha256"]) is None
        ):
            return None
    return data


def _read_sync_stamp(config, euid):
    if config.parent.is_symlink():
        return None
    dir_fd = fd = None
    try:
        dir_fd = os.open(config, _DIR_FLAGS)
        dinfo = os.fstat(dir_fd)
        if (
            not stat.S_ISDIR(dinfo.st_mode)
            or dinfo.st_uid != euid
            or stat.S_IMODE(dinfo.st_mode) != 0o700
        ):
            return None
        info = os.lstat(SYNC_STAMP_NAME, dir_fd=dir_fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != euid
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1
            or not (0 < info.st_size <= _SYNC_STAMP_MAX_BYTES)
        ):
            return None
        fd = os.open(
            SYNC_STAMP_NAME,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            dir_fd=dir_fd,
        )
        finfo = os.fstat(fd)
        if (
            (finfo.st_dev, finfo.st_ino) != (info.st_dev, info.st_ino)
            or not stat.S_ISREG(finfo.st_mode)
            or finfo.st_uid != euid
            or stat.S_IMODE(finfo.st_mode) != 0o600
            or finfo.st_nlink != 1
            or finfo.st_size > _SYNC_STAMP_MAX_BYTES
        ):
            return None
        chunks, total = [], 0
        while chunk := os.read(fd, 65536):
            total += len(chunk)
            if total > _SYNC_STAMP_MAX_BYTES:
                return None
            chunks.append(chunk)
        return _validate_sync_stamp(json.loads(b"".join(chunks).decode("utf-8")))
    except (OSError, UnicodeError, ValueError, RecursionError):
        return None
    finally:
        _close_fd(fd)
        _close_fd(dir_fd)


def _write_sync_stamp(config, stamp):
    if config.parent.is_symlink():
        return False
    payload = (json.dumps(stamp, sort_keys=True, separators=(",", ":")) + "\n").encode(
        "utf-8"
    )
    dir_fd = fd = tmp_name = None
    try:
        dir_fd = os.open(config, _DIR_FLAGS)
        dinfo = os.fstat(dir_fd)
        if not stat.S_ISDIR(dinfo.st_mode) or dinfo.st_uid != os.geteuid():
            return False
        try:
            if stat.S_ISDIR(os.lstat(SYNC_STAMP_NAME, dir_fd=dir_fd).st_mode):
                return False
        except FileNotFoundError:
            pass
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        for _ in range(16):
            cand = f".{SYNC_STAMP_NAME}.{os.getpid()}.{os.urandom(8).hex()}.tmp"
            try:
                fd = os.open(cand, flags, 0o600, dir_fd=dir_fd)
                tmp_name = cand
                break
            except FileExistsError:
                continue
        if fd is None:
            return False
        os.fchmod(fd, 0o600)
        view, written = memoryview(payload), 0
        while written < len(view):
            chunk = os.write(fd, view[written:])
            if chunk <= 0:
                raise OSError("short write")
            written += chunk
        os.close(fd)
        fd = None
        os.replace(tmp_name, SYNC_STAMP_NAME, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        tmp_name = None
        return True
    except OSError:
        return False
    finally:
        _close_fd(fd)
        if tmp_name is not None and dir_fd is not None:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        _close_fd(dir_fd)


def _unlink_sync_stamp(config):
    dir_fd = None
    try:
        dir_fd = os.open(config, _DIR_FLAGS)
        if not stat.S_ISDIR(os.lstat(SYNC_STAMP_NAME, dir_fd=dir_fd).st_mode):
            os.unlink(SYNC_STAMP_NAME, dir_fd=dir_fd)
    except OSError:
        pass
    finally:
        _close_fd(dir_fd)


def _build_sync_stamp(
    config,
    archive_sha256,
    runtime_version,
    standalone,
    security_overrides,
    member_names,
    written_relpaths,
    reused,
    source_hash,
):
    euid = os.geteuid()
    try:
        cinfo = config.lstat()
    except OSError:
        return None
    if (
        not stat.S_ISDIR(cinfo.st_mode)
        or cinfo.st_uid != euid
        or stat.S_IMODE(cinfo.st_mode) != 0o700
    ):
        return None
    files = {}
    for rel in sorted(written_relpaths):
        meta = _stat_managed_file(config, rel, euid)
        if meta is None:
            return None
        files[rel] = meta
    for rel in _EXTRA_STAMP_FILES:
        if rel not in files and _path_lexists_safe(config, rel):
            meta = _stat_managed_file(config, rel, euid)
            if meta is None:
                return None
            files[rel] = meta
    norm = {PurePosixPath(name).as_posix() for name in member_names}
    has_ui_state = any(
        n == "plugins/oc-box-ui-state" or n.startswith("plugins/oc-box-ui-state/")
        for n in norm
    )
    absent_candidates = (
        (*_MANAGED_OPTIONAL_PATHS, *DEPENDENCY_FILES)
        if standalone
        else _MANAGED_OPTIONAL_PATHS
    )
    absent = list(
        dict.fromkeys(
            p
            for p in absent_candidates
            if p not in files
            and not any(k.startswith(p + "/") for k in files)
            and not _path_lexists_safe(config, p)
        )
    )
    modules = config / "node_modules"
    return {
        "version": SYNC_STAMP_VERSION,
        "archive_sha256": archive_sha256,
        "args": _normalized_args(runtime_version, standalone, security_overrides),
        "reused": bool(reused),
        "has_node_modules": modules.is_dir() and not modules.is_symlink(),
        "has_ui_state": has_ui_state,
        "has_cli_json": os.path.lexists(config / "cli.json"),
        "absent_managed": absent,
        "source_hash": source_hash,
        "files": files,
    }


def _try_fast_skip(
    config, archive_sha256, runtime_version, standalone, v2, security_overrides
):
    euid = os.geteuid()
    stamp = _read_sync_stamp(config, euid)
    if (
        stamp is None
        or stamp["archive_sha256"] != archive_sha256
        or stamp["args"]
        != _normalized_args(runtime_version, standalone, security_overrides)
    ):
        return False, None
    cli_exists = os.path.lexists(config / "cli.json")
    if cli_exists != stamp["has_cli_json"]:
        return False, None
    if v2 and not standalone and cli_exists:
        try:
            if stat.S_IMODE((config / "cli.json").lstat().st_mode) != 0o600:
                return False, None
        except OSError:
            return False, None
    for relpath, expected in stamp["files"].items():
        if _stat_managed_file(config, relpath, euid) != expected:
            return False, None
    if not standalone:
        # In non-standalone mode, any extra/untracked file or directory planted in
        # ~/.config/opencode/ must trigger a full clean wipe+re-extract.
        observed = _list_config_tree_strict(config, euid)
        if observed is None:
            return False, None
        observed_files, observed_dirs = observed
        expected_files = {
            rel for rel in stamp["files"] if not rel.startswith("node_modules/")
        }
        if stamp["has_cli_json"]:
            expected_files.add("cli.json")
        expected_dirs = set()
        for rel in expected_files:
            parts = PurePosixPath(rel).parts
            for i in range(1, len(parts)):
                expected_dirs.add("/".join(parts[:i]))
        if observed_files != expected_files or observed_dirs != expected_dirs:
            return False, None
    if not stamp["has_ui_state"] and _path_lexists_safe(
        config, "plugins/oc-box-ui-state"
    ):
        return False, None
    if any(_path_lexists_safe(config, p) for p in stamp["absent_managed"]):
        return False, None
    state_file = config.parent / ".oc-box-dependencies.json"
    try:
        sinfo = state_file.lstat()
    except OSError:
        return False, None
    if not stat.S_ISREG(sinfo.st_mode) or sinfo.st_uid != euid or sinfo.st_nlink != 1:
        return False, None
    state = read_json(state_file)
    if (
        not isinstance(state, dict)
        or state.get("runtime_version") != runtime_version
        or state.get("source_hash") != stamp["source_hash"]
        or (security_overrides and state.get("sdk_installed") is not stamp["reused"])
    ):
        return False, None
    modules = config / "node_modules"
    if stamp["has_node_modules"]:
        try:
            minfo = modules.lstat()
        except OSError:
            return False, None
        if not stat.S_ISDIR(minfo.st_mode) or minfo.st_uid != euid:
            return False, None
        if security_overrides:
            req = (
                "package-lock.json",
                "node_modules/.package-lock.json",
                f"node_modules/{V2_PLUGIN_PACKAGE}/package.json",
            )
            if (
                stamp["reused"] is not True
                or not all(p in stamp["files"] for p in req)
                or not sdk_modules_match(config, runtime_version)
            ):
                return False, None
        elif v2 and runtime_version is not None:
            lock_path = config / "package-lock.json"
            if os.path.lexists(lock_path) and not sdk_lock_safe(
                lock_path, runtime_version
            ):
                return False, None
    elif stamp["reused"] is not False or os.path.lexists(modules):
        return False, None
    return True, stamp["reused"]


def _refresh_stamp_after_sdk_install(config, version, source_hash):
    euid = os.geteuid()
    stamp = _read_sync_stamp(config, euid)
    if (
        stamp is None
        or stamp["args"].get("runtime_version") != version
        or stamp["source_hash"] != source_hash
        or stamp["reused"] is not False
        or (
            "package.json" in stamp["files"]
            and _stat_managed_file(config, "package.json", euid)
            != stamp["files"]["package.json"]
        )
    ):
        return False
    updated_files = dict(stamp["files"])
    for rel in (
        "package.json",
        "package-lock.json",
        "node_modules/.package-lock.json",
        f"node_modules/{V2_PLUGIN_PACKAGE}/package.json",
    ):
        meta = _stat_managed_file(config, rel, euid)
        if meta is None:
            return False
        updated_files[rel] = meta
    updated_absent = [p for p in stamp["absent_managed"] if p not in updated_files]
    return _write_sync_stamp(
        config,
        {
            **stamp,
            "reused": True,
            "has_node_modules": True,
            "absent_managed": updated_absent,
            "files": updated_files,
        },
    )


def _remove(path):
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    else:
        path.unlink(missing_ok=True)


def set_aside_sdk(config, state, security_overrides):
    """Keep a verified install out of npm's way until its replacement is marked.

    node_modules is renamed; the small files are copied, so that npm finds them
    as before. Where it cannot be renamed, nothing is kept and the install
    behaves as it always did.
    """
    modules = config / "node_modules"
    if not (
        security_overrides
        and isinstance(state, dict)
        and state.get("sdk_installed") is True
        and not config.is_symlink()
        and modules.is_dir()
        and not modules.is_symlink()
    ):
        return
    previous = config / PREVIOUS_SDK
    copies = config / f"{PREVIOUS_SDK}.new"
    copies.mkdir(mode=0o700)
    for name in DEPENDENCY_FILES:
        if (config / name).is_file():
            shutil.copy2(config / name, copies / name)
    shutil.copy2(config.parent / SDK_STATE_NAME, copies / SDK_STATE_NAME)
    copies.rename(previous)
    try:
        modules.rename(previous / "node_modules")
    except OSError:  # a mount point, or another file system
        discard_previous_sdk(config)


def discard_previous_sdk(config):
    """Forget the set-aside install. The rename is what makes this final."""
    done = config / f"{PREVIOUS_SDK}.done"
    _remove(done)
    with contextlib.suppress(FileNotFoundError):
        (config / PREVIOUS_SDK).rename(done)
    _remove(done)


def _stop_install():
    """Kill an npm that outlived its start, so it cannot write into a restore."""
    marker = INSTALL_MARKER.encode()
    for _attempt in range(3):  # its scripts may start more while we look
        for process in Path("/proc").glob("[0-9]*"):
            with contextlib.suppress(OSError):
                if marker in (process / "environ").read_bytes().split(b"\0"):
                    os.kill(int(process.name), signal.SIGKILL)


def restore_previous_sdk(config):
    """Put the set-aside install back. Safe to run again after an interruption."""
    previous = config / PREVIOUS_SDK
    if previous.is_symlink() or not (previous / SDK_STATE_NAME).is_file():
        return
    _stop_install()
    if (previous / "node_modules").is_dir():
        _remove(config / "node_modules")
        (previous / "node_modules").rename(config / "node_modules")
    for name in DEPENDENCY_FILES:
        _remove(config / name)
        if (previous / name).is_file():
            shutil.copy2(previous / name, config / name)
    _unlink_sync_stamp(config)
    # Last: until then a new start sees an unfinished install and restores again.
    shutil.copy2(previous / SDK_STATE_NAME, config.parent / SDK_STATE_NAME)
    discard_previous_sdk(config)


def recover_previous_sdk(config):
    """After an interrupted start: a marked new install wins, else restore."""
    if config.is_symlink() or not config.is_dir():
        return
    for suffix in (".new", ".done"):
        _remove(config / (PREVIOUS_SDK + suffix))
    previous = config / PREVIOUS_SDK
    if previous.is_symlink() or not (previous / SDK_STATE_NAME).is_file():
        return
    state = read_json(config.parent / SDK_STATE_NAME)
    if (
        isinstance(state, dict)
        and state.get("sdk_installed") is True
        and sdk_modules_match(config, state.get("runtime_version"))
    ):
        discard_previous_sdk(config)
    else:
        restore_previous_sdk(config)


def _has_scoped_registry(prefix):
    """True unless npm's settings show that it asks one registry only."""
    try:
        listed = subprocess.run(
            ["npm", "config", "list", "--json", "--prefix", prefix],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=20,
            check=False,
        )
        return any(
            re.fullmatch(r"@[^:]+:registry", key) for key in json.loads(listed.stdout)
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        return True


def check_registry(prefix, timeout=60):
    """0, or why npm got no answer from its configured registry.

    This only changes how npm uses its cache and waits, and what a failure says;
    npm still decides whether the install can succeed. Its output can name URLs
    that carry credentials, so only the error code is read, in memory.
    """
    command = [
        "npm",
        "ping",
        "--prefix",
        prefix,
        "--loglevel=error",
        "--fetch-retries=1",
        "--fetch-retry-mintimeout=2000",
        "--fetch-retry-maxtimeout=2000",
        "--fetch-timeout=25000",
    ]
    try:
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
    except OSError:
        return 0
    try:
        _, errors = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.communicate()
        return REGISTRY_SILENT
    codes = {
        code.decode()
        for code in re.findall(
            rb"^npm (?:ERR!|error) code (\w+)\s*$", errors, re.MULTILINE
        )
    }
    if process.returncode and codes & _DOWN_ERRORS:
        # Another registry may still answer, so then leave npm's behaviour alone.
        return REGISTRY_SILENT if _has_scoped_registry(prefix) else REGISTRY_DOWN
    if process.returncode and codes & _SILENT_ERRORS:
        return REGISTRY_SILENT
    return 0


def mark_sdk_installed(home, version):
    config = Path(home) / ".config/opencode"
    state_file = config.parent / ".oc-box-dependencies.json"
    state = read_json(state_file)
    if (
        not isinstance(state, dict)
        or state.get("runtime_version") != version
        or not sdk_modules_match(config, version)
    ):
        return False
    write_cache_state(state_file, {**state, "sdk_installed": True})
    _refresh_stamp_after_sdk_install(config, version, state.get("source_hash"))
    discard_previous_sdk(config)
    return True


def sdk_only_manifest(manifest, plugin_package=PLUGIN_PACKAGE):
    """True only for the dependency-only manifest generated by OpenCode."""
    return (
        isinstance(manifest, dict)
        and set(manifest) == {"dependencies"}
        and isinstance(manifest["dependencies"], dict)
        and set(manifest["dependencies"]) == {plugin_package}
    )


def native_cli_preferences(config):
    """Return only an owned regular preferences file, without reading its contents."""
    if config.is_symlink():
        return None
    preferences = config / "cli.json"
    try:
        info = preferences.lstat()
    except FileNotFoundError:
        return None
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_nlink != 1
    ):
        raise ValueError("Unsafe native CLI preferences file")
    return preferences


_STANDALONE_OWNED_FILES = frozenset(
    ("oc-box-profile.json", "plugins/oc-box-build-permissions.js")
)
_STANDALONE_OWNED_DIRS = (
    "plugins/oc-box-build-permissions",
    "plugins/oc-box-ui-state",
)
_CONTAINER_NOTE_HEADER = "# oc-box environment for this launch"
# The launch note's sentences from here on point the agent to the built-in skill.
_GUIDE_NOTE_START = "`oc-box` commands run on the user's computer"


def _sync_standalone_config(
    config,
    archive,
    members,
    runtime_version,
    v2,
    plugin_package,
    archive_sha256,
):
    if config.is_symlink():
        raise ValueError("Unsafe standalone config directory")
    config.mkdir(mode=0o700, exist_ok=True)
    config.chmod(0o700)
    resolved_config = config.resolve()

    def _safe_target(rel_name):
        target = config / rel_name
        parent = target.parent
        # Reject symlinked intermediate directories inside ~/.config/opencode.
        cursor = config
        for part in PurePosixPath(rel_name).parts[:-1]:
            cursor = cursor / part
            if cursor.is_symlink():
                raise ValueError("Unsafe standalone config path")
        if target.is_symlink():
            raise ValueError("Unsafe standalone config path")
        if parent.exists() and not parent.resolve().is_relative_to(resolved_config):
            raise ValueError("Unsafe standalone config path")
        return target

    member_map = {member.name: member for member in members}
    archive_manifest = (
        json.loads(archive.extractfile(member_map["package.json"]).read())
        if "package.json" in member_map
        else None
    )
    pkg_path = _safe_target("package.json")
    if pkg_path.exists() and not stat.S_ISREG(pkg_path.lstat().st_mode):
        raise ValueError("Unsafe standalone package.json")
    container_manifest = read_json(pkg_path) if pkg_path.exists() else None
    base_manifest = (
        container_manifest if isinstance(container_manifest, dict) else archive_manifest
    )
    security_overrides = sdk_security_overrides(runtime_version)
    effective = (
        runtime_manifest(
            base_manifest, plugin_package, runtime_version, security_overrides
        )
        if runtime_version is not None
        else base_manifest
    )
    source_hash = hashlib.sha256(
        json.dumps(
            {
                "standalone": True,
                "runtime_version": runtime_version,
                **(
                    {"sdk_security_overrides": security_overrides}
                    if security_overrides
                    else {}
                ),
                "manifest": effective,
            },
            sort_keys=True,
        ).encode()
    ).hexdigest()
    state_file = config.parent / ".oc-box-dependencies.json"
    state = read_json(state_file)
    unchanged_source = (
        isinstance(state, dict) and state.get("source_hash") == source_hash
    )
    modules = config / "node_modules"
    preserve = (
        unchanged_source
        and modules.is_dir()
        and not modules.is_symlink()
        and (
            not security_overrides
            or (
                state.get("sdk_installed") is True
                and sdk_modules_match(config, runtime_version)
            )
        )
    )

    # Validate owned paths before mutating so symlink refusals leave state intact.
    owned_dirs_to_remove = []
    # The built-in skill; left out where "skills" or its folder is not a folder.
    guide = "skills/oc-box-guide"
    usable = not any(
        p.is_symlink() or (p.exists() and not p.is_dir())
        for p in (config / "skills", config / guide)
    )
    for owned_dir in _STANDALONE_OWNED_DIRS + ((guide,) if usable else ()):
        target_dir = _safe_target(owned_dir)
        if target_dir.exists():
            if not stat.S_ISDIR(target_dir.lstat().st_mode):
                raise ValueError("Unsafe standalone plugin path")
            owned_dirs_to_remove.append(target_dir)
    owned_files_to_remove = []
    for owned_file in _STANDALONE_OWNED_FILES:
        if owned_file not in member_map:
            stale = _safe_target(owned_file)
            if stale.exists():
                if not stat.S_ISREG(stale.lstat().st_mode):
                    raise ValueError("Unsafe standalone config path")
                owned_files_to_remove.append(stale)

    if not preserve:
        set_aside_sdk(config, state, security_overrides)
    _unlink_sync_stamp(config)

    # Replace only oc-box-owned runtime plugin trees and profile; preserve user files.
    for target_dir in owned_dirs_to_remove:
        shutil.rmtree(target_dir)
    for stale in owned_files_to_remove:
        stale.unlink()

    written_relpaths = set()
    for member in members:
        name = member.name
        if name in DEPENDENCY_FILES or (not usable and name.startswith(guide)):
            continue
        if name == "AGENTS.md":
            payload_text = archive.extractfile(member).read().decode("utf-8")
            agents_path = _safe_target("AGENTS.md")
            if not agents_path.exists():
                agents_path.write_text(payload_text, encoding="utf-8")
                agents_path.chmod(0o600)
            else:
                info = agents_path.lstat()
                if not stat.S_ISREG(info.st_mode):
                    raise ValueError("Unsafe standalone AGENTS.md")
                existing = agents_path.read_text(encoding="utf-8", errors="replace")
                if _CONTAINER_NOTE_HEADER not in existing:
                    idx = payload_text.find(_CONTAINER_NOTE_HEADER)
                    note_body = (
                        ("\n\n" + payload_text[idx:]) if idx >= 0 else payload_text
                    )
                    agents_path.write_text(existing + note_body, encoding="utf-8")
                else:
                    # An older note stays as written, since the user may have
                    # edited it; only add what it lacks.
                    start = payload_text.find(_GUIDE_NOTE_START)
                    added = payload_text[start:] if start >= 0 else ""
                    if usable and "`oc-box-guide`" in added:
                        if "`oc-box-guide`" not in existing:
                            existing = existing.rstrip("\n") + "\n\n" + added
                            agents_path.write_text(existing, encoding="utf-8")
            written_relpaths.add("AGENTS.md")
            continue
        is_owned = name in _STANDALONE_OWNED_FILES or any(
            name.startswith(prefix + "/") for prefix in _STANDALONE_OWNED_DIRS
        )
        target = _safe_target(name)
        service = name == "service.json"
        if not is_owned and not service and target.exists():
            # Never overwrite user-owned standalone config/plugins/cli.json.
            continue
        if target.exists() and not stat.S_ISREG(target.lstat().st_mode):
            raise ValueError("Unsafe standalone config path")
        target.parent.mkdir(parents=True, exist_ok=True)
        kept = read_json(target) if service else None
        with (
            archive.extractfile(member) as source,
            target.open("wb") as destination,
        ):
            shutil.copyfileobj(source, destination)
        if isinstance(kept, dict):
            target.write_text(json.dumps({**kept, "disabled": True}))
        is_preferences = v2 and PurePosixPath(name) == PurePosixPath("cli.json")
        target.chmod(0o600 if is_preferences else member.mode & 0o777)
        written_relpaths.add(PurePosixPath(name).as_posix())

    if not preserve and effective is not None:
        pkg_target = _safe_target("package.json")
        pkg_target.write_text(json.dumps(effective, indent=2) + "\n", encoding="utf-8")
        written_relpaths.add("package.json")
        if (
            not isinstance(container_manifest, dict)
            or container_manifest.get("dependencies", {}).get(plugin_package)
            != runtime_version
            or effective.get("overrides") != container_manifest.get("overrides")
        ):
            for lock_name in LOCKFILES:
                lock_target = config / lock_name
                if lock_target.is_symlink():
                    raise ValueError("Unsafe standalone lockfile")
                lock_target.unlink(missing_ok=True)
                written_relpaths.discard(lock_name)

    write_cache_state(
        state_file,
        {
            "source_hash": source_hash,
            "runtime_version": runtime_version,
            **({"sdk_installed": preserve} if security_overrides else {}),
        },
    )
    stamp = _build_sync_stamp(
        config,
        archive_sha256,
        runtime_version,
        True,
        security_overrides,
        [member.name for member in members],
        written_relpaths,
        preserve,
        source_hash,
    )
    if stamp is not None:
        _write_sync_stamp(config, stamp)
    return preserve


def sync_config(home, payload, runtime_version=None, *, standalone=False):
    v2 = runtime_version is not None and runtime_version.startswith("2.")
    plugin_package = V2_PLUGIN_PACKAGE if v2 else PLUGIN_PACKAGE
    config = Path(home) / ".config/opencode"
    if (v2 or standalone) and config.parent.is_symlink():
        raise ValueError("Unsafe native CLI preferences directory")
    # Before anything reads the installed dependencies.
    recover_previous_sdk(config)
    security_overrides = sdk_security_overrides(runtime_version)
    archive_sha256 = hashlib.sha256(payload).hexdigest()
    # Native V2 writes the user's terminal settings here. Seed from the host
    # only when absent; subsequent refreshes must not reset explicit choices.
    # Retain the whole file opaquely, including unknown/future native settings.
    preferences = (
        native_cli_preferences(config)
        if (v2 and not standalone and config.is_dir() and not config.is_symlink())
        else None
    )
    skipped, cached_reused = _try_fast_skip(
        config,
        archive_sha256,
        runtime_version,
        standalone,
        v2,
        security_overrides,
    )
    if skipped:
        return cached_reused
    config.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
        members = archive.getmembers()
        for member in members:
            name = PurePosixPath(member.name)
            if (
                not member.isfile()
                or name.is_absolute()
                or ".." in name.parts
                or "node_modules" in name.parts
                or (
                    name.parts
                    and (
                        name.parts[0] == SYNC_STAMP_NAME
                        or name.parts[0].startswith(f".{SYNC_STAMP_NAME}.")
                    )
                )
                or (
                    v2
                    and name.parts
                    and name.parts[0] == "cli.json"
                    and len(name.parts) != 1
                )
            ):
                raise ValueError("Unsafe config archive entry")
        if standalone:
            return _sync_standalone_config(
                config,
                archive,
                members,
                runtime_version,
                v2,
                plugin_package,
                archive_sha256,
            )
        if preferences is None and v2:
            preferences = native_cli_preferences(config)
        dependencies = {
            member.name: archive.extractfile(member).read()
            for member in members
            if member.name in DEPENDENCY_FILES
        }
        manifest = (
            json.loads(dependencies["package.json"])
            if "package.json" in dependencies
            else None
        )
        previous = read_json(config / "package.json")
        effective = (
            runtime_manifest(
                manifest, plugin_package, runtime_version, security_overrides
            )
            if runtime_version is not None
            else None
        )
        # Compare with the last HOST input, not files that OpenCode legitimately
        # rewrites to match its running SDK. Otherwise a stale host SDK version
        # forces a reinstall on every launch (e.g. host 1.15.11 / runtime 1.19.5).
        source_hash = hashlib.sha256(
            json.dumps(
                {
                    "runtime_version": runtime_version,
                    **(
                        {"sdk_security_overrides": security_overrides}
                        if security_overrides
                        else {}
                    ),
                    "files": {
                        name: hashlib.sha256(value).hexdigest()
                        for name, value in dependencies.items()
                    },
                },
                sort_keys=True,
            ).encode()
        ).hexdigest()
        state_file = config.parent / ".oc-box-dependencies.json"
        state = read_json(state_file)
        unchanged_source = (
            isinstance(state, dict) and state.get("source_hash") == source_hash
        )
        same_files = (
            not security_overrides and manifest is not None and previous == manifest
        )
        if same_files:
            for name in LOCKFILES:
                try:
                    existing = (
                        (config / name).read_bytes()
                        if (config / name).exists()
                        else None
                    )
                except OSError:
                    existing = None
                    same_files = False
                if existing != dependencies.get(name):
                    same_files = False
        # Upgrade an already bootstrapped workspace without one final reinstall.
        # This applies ONLY to OpenCode's SDK-only generated manifest; custom
        # dependency sets/locks must have recorded matching input or exact files.
        adopt_generated = (
            state is None
            and not security_overrides
            and runtime_version is not None
            and (manifest is None or sdk_only_manifest(manifest, plugin_package))
            and sdk_only_manifest(previous, plugin_package)
            and previous["dependencies"][plugin_package] == runtime_version
            and (
                read_json(config / "node_modules" / plugin_package / "package.json")
                or {}
            ).get("version")
            == runtime_version
        )
        written_relpaths = set()
        if preferences is not None:
            written_relpaths.add("cli.json")
        with tempfile.TemporaryDirectory(
            prefix=".oc-box-config-", dir=config.parent
        ) as temp:
            cached = Path(temp) / "node_modules"
            modules = config / "node_modules"
            preserve = (
                (unchanged_source or (state is None and same_files) or adopt_generated)
                and modules.is_dir()
                and not modules.is_symlink()
                and not config.is_symlink()
                and (
                    not security_overrides
                    or (
                        unchanged_source
                        and state.get("sdk_installed") is True
                        and sdk_modules_match(config, runtime_version)
                    )
                )
            )
            generated = {
                name: (config / name).read_bytes()
                for name in DEPENDENCY_FILES
                if preserve and (config / name).is_file()
            }
            if preserve:
                modules.rename(cached)
            else:
                set_aside_sdk(config, state, security_overrides)
            aside = config / PREVIOUS_SDK
            try:
                if preferences is not None or (
                    aside.is_dir() and not config.is_symlink()
                ):
                    # Leave preferences in place even if refresh fails or is
                    # interrupted. Only the rest of the copied profile expires.
                    config.chmod(0o700)
                    if preferences is not None:
                        preferences.chmod(0o600)
                    for target in config.iterdir():
                        if target in (preferences, aside):
                            continue
                        if target.is_dir() and not target.is_symlink():
                            shutil.rmtree(target)
                        else:
                            target.unlink()
                else:
                    if config.is_symlink():
                        config.unlink()
                    elif config.exists():
                        shutil.rmtree(config)
                    config.mkdir(mode=0o700)
                for member in members:
                    if preserve and member.name in DEPENDENCY_FILES:
                        continue
                    is_preferences = v2 and PurePosixPath(member.name) == PurePosixPath(
                        "cli.json"
                    )
                    if preferences is not None and is_preferences:
                        continue
                    target = config / member.name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with (
                        archive.extractfile(member) as source,
                        target.open("wb") as destination,
                    ):
                        shutil.copyfileobj(source, destination)
                    target.chmod(0o600 if is_preferences else member.mode & 0o777)
                    written_relpaths.add(PurePosixPath(member.name).as_posix())
                for name, content in generated.items():
                    (config / name).write_bytes(content)
                    written_relpaths.add(name)
                if not preserve and effective is not None:
                    # The host manifest may have been generated by an older
                    # OpenCode. Start at the current SDK immediately, retaining
                    # all user-declared dependencies. Mainline need not first
                    # reconcile a stale package-lock from the host installation.
                    (config / "package.json").write_text(
                        json.dumps(effective, indent=2) + "\n"
                    )
                    written_relpaths.add("package.json")
                    if (
                        manifest is None
                        or manifest.get("dependencies", {}).get(plugin_package)
                        != runtime_version
                        or effective.get("overrides") != manifest.get("overrides")
                    ):
                        for name in LOCKFILES:
                            (config / name).unlink(missing_ok=True)
                            written_relpaths.discard(name)
            finally:
                if cached.exists():
                    config.mkdir(parents=True, exist_ok=True)
                    cached.rename(config / "node_modules")
        # Record only a successfully applied config. The sidecar remains inside
        # the private container volume and is never trusted for host operations.
        write_cache_state(
            state_file,
            {
                "source_hash": source_hash,
                "runtime_version": runtime_version,
                **({"sdk_installed": preserve} if security_overrides else {}),
            },
        )
        stamp = _build_sync_stamp(
            config,
            archive_sha256,
            runtime_version,
            False,
            security_overrides,
            [member.name for member in members],
            written_relpaths,
            preserve,
            source_hash,
        )
        if stamp is not None:
            _write_sync_stamp(config, stamp)
        return preserve


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "check-registry":
        sys.exit(check_registry(sys.argv[2]))
    if len(sys.argv) == 2 and sys.argv[1] == "restore-sdk":
        restore_previous_sdk(Path(os.environ["HOME"]) / ".config/opencode")
        sys.exit(0)
    if len(sys.argv) == 3 and sys.argv[1] == "check-sdk-lock":
        lockfile = Path(os.environ["HOME"]) / ".config/opencode/package-lock.json"
        sys.exit(0 if sdk_lock_safe(lockfile, sys.argv[2]) else 1)
    if len(sys.argv) == 3 and sys.argv[1] == "mark-sdk-installed":
        sys.exit(0 if mark_sdk_installed(os.environ["HOME"], sys.argv[2]) else 1)
    standalone_flag = "--standalone" in sys.argv[1:]
    positional = [arg for arg in sys.argv[1:] if arg != "--standalone"]
    reused = sync_config(
        os.environ["HOME"],
        sys.stdin.buffer.read(),
        positional[0] if positional else None,
        standalone=standalone_flag,
    )
    print(
        "Reusing container plugin dependencies."
        if reused
        else "Plugin dependencies will be resolved by OpenCode if needed."
    )

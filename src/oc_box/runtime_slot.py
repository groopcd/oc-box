"""Host-side stopped-container runtime slot volume writer, readback, and checks.

Protected digest-slot workspaces keep container-executable OpenCode binaries in
a dedicated read-only named volume (``oc-box-slots-<id>``) mounted at
``SLOT_ROOT``. Only the host writes new digest slots while the container is
positively stopped; the container never runs ``npm install`` into the runtime
prefix and always verifies ``ST_RDONLY`` + ELF + SHA-256 before execution.
"""

from __future__ import annotations

from contextlib import suppress
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat

if __package__:
    from . import (
        native_runtime_guard,
        workspace_control,
    )
else:
    import native_runtime_guard
    import workspace_control


SLOT_ROOT = "/opt/oc-box/runtime/.oc-box-native-slots"
ROLE_LABEL = "io.oc-box.role"
SLOT_ROLE = "runtime-slots"

_WORKSPACE_ID = re.compile(r"[0-9a-f]{32}")
_HEX_64 = re.compile(r"[0-9a-f]{64}")
_VERSION = re.compile(r"2\.(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})")
_STAGE_PREFIX = ".oc-box-slot-stage-"
_MAX_BINARY = 512 * 1024 * 1024
_MAX_SLOTS = 256
_CHUNK_BYTES = 1024 * 1024
_SYS_OPENAT2 = 437
# RESOLVE_NO_XDEV (0x01) | RESOLVE_NO_MAGICLINKS (0x02)
# | RESOLVE_NO_SYMLINKS (0x04) | RESOLVE_BENEATH (0x08)
_RESOLVE_STRICT = 0x0F
_RENAME_NOREPLACE = 1
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC

_MESSAGES = {
    "invalid-workspace": "Runtime slot requires a valid 32-hex workspace ID.",
    "invalid-binary": "Pinned host OpenCode binary could not be verified for slot staging.",
    "invalid-guard": "Runtime slot staging requires a valid digest-slot guard transition.",
    "container-not-stopped": "Runtime slot staging requires a positively stopped container with MountCount == 0.",
    "volume-unverified": "Runtime slot volume could not be verified as local and owned.",
    "storage-unsafe": "Runtime slot storage path or mount namespace could not be verified.",
    "stray-entries": "Runtime slot directory contains unexpected or leftover entries.",
    "slot-limit": "Runtime slot directory has reached the maximum number of retained slots.",
    "stage-failed": "Runtime slot staging failed before atomic publication.",
    "publish-failed": "Runtime slot atomic publication failed.",
    "readback-failed": "Independent runtime slot readback verification failed.",
    "container-changed": "Workspace container or attestation state changed during slot staging.",
    "stop-requested": "Stop was requested during runtime slot staging.",
    "guard-publish-failed": "Could not durably publish the digest-slot runtime guard record.",
}


class SlotError(ValueError):
    """Fixed, secret-free diagnostic for runtime slot operations."""

    def __init__(self, category: str):
        self.category = (
            category
            if isinstance(category, str) and category in _MESSAGES
            else "storage-unsafe"
        )
        super().__init__(_MESSAGES[self.category])


class _OpenHow(ctypes.Structure):
    _fields_ = [
        ("flags", ctypes.c_uint64),
        ("mode", ctypes.c_uint64),
        ("resolve", ctypes.c_uint64),
    ]


def _openat2(parent_fd: int, path: bytes, flags: int, *, mode: int = 0) -> int:
    how = _OpenHow(flags | os.O_CLOEXEC, mode, _RESOLVE_STRICT)
    libc = ctypes.CDLL(None, use_errno=True)
    fd = libc.syscall(
        ctypes.c_long(_SYS_OPENAT2),
        ctypes.c_int(parent_fd),
        ctypes.c_char_p(path),
        ctypes.byref(how),
        ctypes.c_size_t(ctypes.sizeof(how)),
    )
    if fd < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return fd


def _renameat2_noreplace(dir_fd: int, old_name: str, new_name: str) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    try:
        rename = libc.renameat2
    except AttributeError as exc:
        raise SlotError("publish-failed") from exc
    rename.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    ]
    rename.restype = ctypes.c_int
    if rename(
        dir_fd,
        os.fsencode(old_name),
        dir_fd,
        os.fsencode(new_name),
        _RENAME_NOREPLACE,
    ):
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))


def _valid_elf_header(header: bytes) -> bool:
    machine = {"x86_64": 62, "aarch64": 183}.get(os.uname().machine)
    return (
        machine is not None
        and len(header) == 64
        and header[:7] == b"\x7fELF\x02\x01\x01"
        and int.from_bytes(header[16:18], "little") in (2, 3)
        and int.from_bytes(header[18:20], "little") == machine
        and int.from_bytes(header[20:24], "little") == 1
    )


def _file_stamp(info: os.stat_result) -> tuple:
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


def slot_volume_name(workspace_id: str) -> str:
    if type(workspace_id) is not str or _WORKSPACE_ID.fullmatch(workspace_id) is None:
        raise SlotError("invalid-workspace")
    return f"oc-box-slots-{workspace_id}"


def is_valid_slot_mount(mount: object, slot_name: str) -> bool:
    if not isinstance(mount, dict):
        return False
    source = mount.get("Source")
    mode = mount.get("Mode", "")
    options = mount.get("Options")
    if (
        mount.get("Type") != "volume"
        or mount.get("Name") != slot_name
        or mount.get("Destination") != SLOT_ROOT
        or mount.get("RW") is not False
        or mount.get("SubPath") not in (None, "")
        or bool(mount.get("IdMappings"))
        or not isinstance(mode, str)
        or "idmap" in mode
        or "U" in mode.split(",")
        or (
            options is not None
            and (
                not isinstance(options, list)
                or any(
                    not isinstance(opt, str) or opt.startswith("idmap") or opt == "U"
                    for opt in options
                )
            )
        )
        or not isinstance(source, str)
        or not source.startswith("/")
        or source == "/"
        or "\0" in source
        or ".." in Path(source).parts
    ):
        return False
    return True


def is_valid_slot_volume_info(
    volume: object,
    box,
    workspace_id: str,
    slot_name: str,
    *,
    mountpoint: str | None = None,
) -> bool:
    if not isinstance(volume, dict):
        return False
    labels = volume.get("Labels")
    source = volume.get("Mountpoint")
    return (
        volume.get("Name") == slot_name
        and volume.get("Driver") == "local"
        and volume.get("Scope", "local") == "local"
        and volume.get("Anonymous", False) is False
        and volume.get("Options") in (None, {})
        and isinstance(labels, dict)
        and labels.get(box.LABEL) == workspace_id
        and labels.get(ROLE_LABEL) == SLOT_ROLE
        and isinstance(source, str)
        and source.startswith("/")
        and (mountpoint is None or source == mountpoint)
    )


def create_slot_volume(box, data: dict, *, engine_env: dict | None = None) -> str:
    """Create and verify the local optionless named runtime-slot volume."""
    ident = data.get("id") if isinstance(data, dict) else None
    name = slot_volume_name(ident)
    prefix = ("--remote=false",) if engine_env is not None else ()
    env = engine_env.copy() if engine_env is not None else box.maintenance_host_env()
    try:
        exists = box.podman(
            *prefix,
            "volume",
            "exists",
            name,
            capture=True,
            private=True,
            check=False,
            timeout=15,
            env=env,
        )
        if exists.returncode == 1:
            box.podman(
                *prefix,
                "volume",
                "create",
                "--label",
                f"{box.LABEL}={ident}",
                "--label",
                f"{ROLE_LABEL}={SLOT_ROLE}",
                name,
                capture=True,
                private=True,
                timeout=15,
                env=env,
            )
        elif exists.returncode != 0:
            raise SlotError("volume-unverified")
        inspected = json.loads(
            box.podman(
                *prefix,
                "volume",
                "inspect",
                name,
                capture=True,
                private=True,
                timeout=15,
                env=env,
            ).stdout
        )
    except SlotError:
        raise
    except (OSError, ValueError, KeyError, TypeError, box.BoxError):
        raise SlotError("volume-unverified") from None
    if not isinstance(inspected, list) or len(inspected) != 1:
        raise SlotError("volume-unverified")
    if not is_valid_slot_volume_info(inspected[0], box, ident, name):
        raise SlotError("volume-unverified")
    return name


def _open_pinned_data(
    volume_root: str,
    volume_root_stamp: tuple,
    slot_name: str,
    expected_data_stamp: tuple,
) -> int:
    if __package__:
        from . import workspace_uninstall
    else:
        import workspace_uninstall
    root = Path(volume_root)
    if not root.is_absolute() or ".." in root.parts or str(root) == "/":
        raise SlotError("storage-unsafe")
    fd = os.open("/", _DIR_FLAGS)
    try:
        for part in root.parts[1:]:
            child = os.open(part, _DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        root_info = os.fstat(fd)
        if (
            root_info.st_dev,
            root_info.st_ino,
            workspace_uninstall._mount_id(fd),
        ) != volume_root_stamp:
            raise SlotError("storage-unsafe")
        vol_fd = _openat2(
            fd,
            slot_name.encode("ascii"),
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
        )
        try:
            data_fd = _openat2(
                vol_fd,
                b"_data",
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
            )
        finally:
            os.close(vol_fd)
    except SlotError:
        os.close(fd)
        raise
    except OSError:
        os.close(fd)
        raise SlotError("storage-unsafe") from None
    else:
        os.close(fd)
    try:
        info = os.fstat(data_fd)
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid()
            or bool(info.st_mode & 0o022)
            or (
                info.st_dev,
                info.st_ino,
                workspace_uninstall._mount_id(data_fd),
            )
            != expected_data_stamp
        ):
            raise SlotError("storage-unsafe")
        return data_fd
    except BaseException:
        os.close(data_fd)
        raise


def _scan_data_dir(
    data_fd: int,
    *,
    require_digest: str | None = None,
    for_digest: str | None = None,
    error_category: str = "stray-entries",
) -> None:
    data_info = os.fstat(data_fd)
    uid = os.geteuid()
    scan_fd = _openat2(data_fd, b".", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    existing: set[str] = set()
    try:
        with os.scandir(scan_fd) as entries:
            for count, entry in enumerate(entries, 1):
                if count > _MAX_SLOTS or _HEX_64.fullmatch(entry.name) is None:
                    raise SlotError(error_category)
                info = os.stat(entry.name, dir_fd=data_fd, follow_symlinks=False)
                if (
                    not stat.S_ISDIR(info.st_mode)
                    or info.st_dev != data_info.st_dev
                    or info.st_uid != uid
                    or bool(info.st_mode & 0o022)
                ):
                    raise SlotError(error_category)
                existing.add(entry.name)
    except SlotError:
        raise
    except OSError:
        raise SlotError(error_category) from None
    finally:
        os.close(scan_fd)
    if require_digest is not None and require_digest not in existing:
        raise SlotError("readback-failed")
    if (
        for_digest is not None
        and len(existing) >= _MAX_SLOTS
        and for_digest not in existing
    ):
        raise SlotError("slot-limit")


def verify_slot_host(data_fd: int, digest: str) -> str:
    """Independently reopen and verify <digest>/opencode and zero stray entries."""
    if type(digest) is not str or _HEX_64.fullmatch(digest) is None:
        raise SlotError("readback-failed")
    uid = os.geteuid()
    try:
        data_info = os.fstat(data_fd)
        if (
            not stat.S_ISDIR(data_info.st_mode)
            or data_info.st_uid != uid
            or bool(data_info.st_mode & 0o022)
        ):
            raise SlotError("readback-failed")
        slot_fd = _openat2(
            data_fd,
            digest.encode("ascii"),
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
        )
        try:
            slot_info = os.fstat(slot_fd)
            if (
                not stat.S_ISDIR(slot_info.st_mode)
                or slot_info.st_dev != data_info.st_dev
                or slot_info.st_uid != uid
                or stat.S_IMODE(slot_info.st_mode) != 0o700
            ):
                raise SlotError("readback-failed")
            listing_fd = _openat2(
                slot_fd, b".", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            )
            try:
                with os.scandir(listing_fd) as entries:
                    names = [entry.name for entry in entries]
                if names != ["opencode"]:
                    raise SlotError("readback-failed")
            finally:
                os.close(listing_fd)
            bin_fd = _openat2(
                slot_fd,
                b"opencode",
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
            )
            try:
                info = os.fstat(bin_fd)
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_dev != data_info.st_dev
                    or info.st_uid != uid
                    or info.st_nlink != 1
                    or stat.S_IMODE(info.st_mode) != 0o500
                    or not 64 <= info.st_size <= _MAX_BINARY
                ):
                    raise SlotError("readback-failed")
                before = _file_stamp(info)
                header = os.read(bin_fd, 64)
                if not _valid_elf_header(header):
                    raise SlotError("readback-failed")
                checksum = hashlib.sha256(header)
                remaining = info.st_size - len(header)
                while remaining:
                    chunk = os.read(bin_fd, min(_CHUNK_BYTES, remaining))
                    if not chunk:
                        raise SlotError("readback-failed")
                    checksum.update(chunk)
                    remaining -= len(chunk)
                if (
                    os.read(bin_fd, 1)
                    or checksum.hexdigest() != digest
                    or _file_stamp(os.fstat(bin_fd)) != before
                    or _file_stamp(
                        os.stat("opencode", dir_fd=slot_fd, follow_symlinks=False)
                    )
                    != before
                ):
                    raise SlotError("readback-failed")
            finally:
                os.close(bin_fd)
        finally:
            os.close(slot_fd)
        _scan_data_dir(data_fd, require_digest=digest, error_category="readback-failed")
    except SlotError:
        raise
    except OSError:
        raise SlotError("readback-failed") from None
    return digest


def _cleanup_stage_dir(data_fd: int, stage_name: str) -> None:
    if not stage_name.startswith(_STAGE_PREFIX):
        return
    with suppress(OSError):
        stage_fd = _openat2(
            data_fd,
            os.fsencode(stage_name),
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
        )
        try:
            with suppress(OSError):
                os.fchmod(stage_fd, 0o700)
            with suppress(FileNotFoundError):
                os.unlink("opencode", dir_fd=stage_fd)
        finally:
            os.close(stage_fd)
        os.rmdir(stage_name, dir_fd=data_fd)


def _verify_host_binary(host_binary, expected_digest: str) -> os.stat_result:
    if __package__:
        from . import runtime_safeguard
    else:
        import runtime_safeguard
    if (
        type(host_binary) is not runtime_safeguard.HostBinary
        or type(host_binary.fd) is not int
        or host_binary.fd < 0
        or host_binary.digest != expected_digest
    ):
        raise SlotError("invalid-binary")
    try:
        info = os.fstat(host_binary.fd)
        if (
            runtime_safeguard._signature(info) != host_binary.identity
            or not stat.S_ISREG(info.st_mode)
            or bool(info.st_mode & (stat.S_ISUID | stat.S_ISGID | 0o022))
            or not (info.st_mode & 0o111)
            or not 64 <= info.st_size <= _MAX_BINARY
        ):
            raise SlotError("invalid-binary")
        header = os.pread(host_binary.fd, 64, 0)
        if not _valid_elf_header(header):
            raise SlotError("invalid-binary")
        return info
    except SlotError:
        raise
    except OSError:
        raise SlotError("invalid-binary") from None


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise SlotError("stage-failed")
        view = view[written:]


def stage_stopped_slot(
    box,
    path: str | os.PathLike,
    data: dict,
    host_binary,
    version: str,
    *,
    engine,
    recheck_current,
    previous_guard: native_runtime_guard.Record | None,
    new_guard: native_runtime_guard.Record,
    stop_token: str | None = None,
    attestation_checker=None,
) -> native_runtime_guard.Record:
    """Stage one digest slot into the stopped workspace's slot volume and publish."""
    if __package__:
        from . import entrypoint_migration, guarded_discard, runtime_safeguard
    else:
        import entrypoint_migration
        import guarded_discard
        import runtime_safeguard
    ident = data.get("id") if isinstance(data, dict) else None
    slot_name = slot_volume_name(ident)
    if (
        type(version) is not str
        or _VERSION.fullmatch(version) is None
        or type(new_guard) is not native_runtime_guard.Record
        or new_guard.layout != native_runtime_guard.SLOT_LAYOUT
        or new_guard.slot_volume != slot_name
        or new_guard.version != version
        or new_guard.ready is not False
        or new_guard.volume != data.get("home_volume")
        or not callable(recheck_current)
        or (attestation_checker is not None and not callable(attestation_checker))
    ):
        raise SlotError("invalid-guard")
    try:
        native_runtime_guard._validate_record(new_guard, workspace=ident)
        if previous_guard is not None:
            native_runtime_guard._validate_record(previous_guard, workspace=ident)
        native_runtime_guard._transition(previous_guard, new_guard)
    except native_runtime_guard.GuardError:
        raise SlotError("invalid-guard") from None

    digest = new_guard.digest
    host_info = _verify_host_binary(host_binary, digest)

    def invoke_recheck() -> None:
        try:
            if recheck_current() is False:
                raise SlotError("container-changed")
            if attestation_checker is not None and attestation_checker() is False:
                raise SlotError("container-changed")
        except SlotError:
            raise
        except Exception:
            raise SlotError("container-changed") from None

    try:
        token = workspace_control.capture(path) if stop_token is None else stop_token
        if not workspace_control.unchanged(path, token):
            raise SlotError("stop-requested")
    except SlotError:
        raise
    except workspace_control.ControlError:
        raise SlotError("stop-requested") from None

    invoke_recheck()

    def verify_stopped_and_volume(*, expected_scope=None):
        try:
            scope = engine.scope()
            if expected_scope is not None and scope != expected_scope:
                raise SlotError("storage-unsafe")
            (row,) = engine.inspect("container", (new_guard.container,))
            labels = (row.get("Config") or {}).get("Labels") or {}
            state = row.get("State") or {}
            if (
                row.get("Id") != new_guard.container
                or row.get("Name") != data.get("container")
                or labels.get(box.LABEL) != ident
                or labels.get("io.oc-box.managed") != "true"
                or not entrypoint_migration._stopped(
                    row, ("created", "configured", "exited", "stopped")
                )
                or state.get("Dead", False) is not False
                or state.get("Pid") != 0
                or state.get("ConmonPid", 0) != 0
            ):
                raise SlotError("container-not-stopped")
            mounts = row.get("Mounts")
            if not isinstance(mounts, list) or len(mounts) != 3:
                raise SlotError("volume-unverified")
            slot_mounts = [m for m in mounts if is_valid_slot_mount(m, slot_name)]
            if len(slot_mounts) != 1:
                raise SlotError("volume-unverified")
            (vol,) = engine.inspect("volume", (slot_name,))
            directory, mount = guarded_discard._local_volume(vol, scope[2][0])
            if not is_valid_slot_volume_info(
                vol, box, ident, slot_name, mountpoint=str(mount)
            ) or slot_mounts[0]["Source"] != str(mount):
                raise SlotError("volume-unverified")
            if vol.get("MountCount") != 0:
                raise SlotError("container-not-stopped")
            parent_stamp = guarded_discard._identity(directory)
            data_stamp = guarded_discard._identity(mount)
            if (
                parent_stamp[0] != scope[2][1][0]
                or parent_stamp[2] != scope[2][1][2]
                or data_stamp[0] != scope[2][1][0]
                or data_stamp[2] != scope[2][1][2]
            ):
                raise SlotError("storage-unsafe")
            host_mounts = guarded_discard._mounts()
            guarded_discard._exclusive_storage(host_mounts, directory, parent_stamp)
            guarded_discard._exclusive_storage(host_mounts, mount, data_stamp)
            engine.check_namespace(
                ((str(directory), parent_stamp), (str(mount), data_stamp))
            )
            return scope, data_stamp
        except SlotError:
            raise
        except guarded_discard.Refused:
            raise SlotError("storage-unsafe") from None
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            raise SlotError("volume-unverified") from None

    scope, data_stamp = verify_stopped_and_volume()
    data_fd = _open_pinned_data(scope[2][0], scope[2][1], slot_name, data_stamp)
    stage_name = _STAGE_PREFIX + secrets.token_hex(16)
    stage_created = False
    try:
        _scan_data_dir(data_fd, for_digest=digest)
        try:
            os.mkdir(stage_name, 0o700, dir_fd=data_fd)
            stage_created = True
            stage_fd = _openat2(
                data_fd,
                os.fsencode(stage_name),
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
            )
            try:
                os.fchmod(stage_fd, 0o700)
                stage_info = os.fstat(stage_fd)
                if (
                    not stat.S_ISDIR(stage_info.st_mode)
                    or stage_info.st_uid != os.geteuid()
                    or stat.S_IMODE(stage_info.st_mode) != 0o700
                ):
                    raise SlotError("stage-failed")
                file_fd = _openat2(
                    stage_fd,
                    b"opencode",
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                    mode=0o600,
                )
                try:
                    checksum = hashlib.sha256()
                    offset = 0
                    total = host_info.st_size
                    while offset < total:
                        chunk = os.pread(
                            host_binary.fd, min(_CHUNK_BYTES, total - offset), offset
                        )
                        if not chunk:
                            raise SlotError("invalid-binary")
                        checksum.update(chunk)
                        _write_all(file_fd, chunk)
                        offset += len(chunk)
                    if (
                        os.pread(host_binary.fd, 1, offset)
                        or checksum.hexdigest() != digest
                        or runtime_safeguard._signature(os.fstat(host_binary.fd))
                        != host_binary.identity
                    ):
                        raise SlotError("invalid-binary")
                    os.fchmod(file_fd, 0o500)
                    written_info = os.fstat(file_fd)
                    if (
                        not stat.S_ISREG(written_info.st_mode)
                        or written_info.st_size != total
                        or written_info.st_uid != os.geteuid()
                        or written_info.st_nlink != 1
                        or stat.S_IMODE(written_info.st_mode) != 0o500
                    ):
                        raise SlotError("stage-failed")
                    os.fsync(file_fd)
                finally:
                    os.close(file_fd)
                # Keep the slot directory mode 0700 so rootless Podman's
                # Go os.RemoveAll never hits EACCES during `podman volume rm`,
                # while the container mount itself is kernel MS_RDONLY.
                os.fchmod(stage_fd, 0o700)
                os.fsync(stage_fd)
            finally:
                os.close(stage_fd)
            try:
                _renameat2_noreplace(data_fd, stage_name, digest)
                stage_created = False
                os.fsync(data_fd)
            except FileExistsError:
                # Idempotent crash retry: remove only our temp dir and require
                # independent readback to prove the existing target is exact.
                _cleanup_stage_dir(data_fd, stage_name)
                stage_created = False
                os.fsync(data_fd)
            except OSError:
                raise SlotError("publish-failed") from None
        except SlotError:
            if stage_created:
                _cleanup_stage_dir(data_fd, stage_name)
                stage_created = False
            raise
        except OSError:
            if stage_created:
                _cleanup_stage_dir(data_fd, stage_name)
                stage_created = False
            raise SlotError("stage-failed") from None
        except BaseException:
            if stage_created:
                _cleanup_stage_dir(data_fd, stage_name)
                stage_created = False
            raise

        verify_slot_host(data_fd, digest)
    finally:
        os.close(data_fd)

    verify_stopped_and_volume(expected_scope=scope)
    invoke_recheck()

    try:
        with workspace_control.retirement_gate(path):
            if not workspace_control.unchanged(path, token):
                raise SlotError("stop-requested")
            invoke_recheck()
            try:
                native_runtime_guard.publish(path, previous_guard, new_guard)
            except native_runtime_guard.GuardError:
                raise SlotError("guard-publish-failed") from None
    except SlotError:
        raise
    except workspace_control.ControlError:
        raise SlotError("stop-requested") from None

    return new_guard

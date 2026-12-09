"""Opt-in host runtime attestation client and verifier for crun-attest-v1."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import struct
import time

PROVIDER_NAME = "crun-attest-v1"
DOMAIN = b"oc-box-crun-attest-v1\0"
CONTRACT = "crun-attest-v1"

_CONFIG_NAME = "config.json"
_CONFIG_SECTION = "runtime_attestation"
_CONFIG_LIMIT = 64 * 1024
_MAX_BINARY_BYTES = 64 * 1024 * 1024
_MAX_RECEIPT_BYTES = 2048
_MAX_RPC_REPLY_BYTES = 65536
_RPC_TIMEOUT_SECONDS = 5.0
_DEFAULT_TIMEOUT_NS = 30_000_000_000
_SO_PEERCRED = 17  # Linux x86_64/arm64 standard

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_PATH_FLAGS = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC

_LOWER_HEX = frozenset("0123456789abcdef")
_UUID_CHARS = frozenset("0123456789abcdef-")
_CONTAINER_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z", re.ASCII)
_FIXED_DETAIL = re.compile(r"[a-z0-9:_-]{1,64}\Z")
_RFC3339 = re.compile(
    r"(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?"
    r"(Z|([+-])(\d{2}):(\d{2}))\Z"
)
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_ZERO_TIMESTAMPS = frozenset(
    {
        "0001-01-01T00:00:00Z",
        "0001-01-01T00:00:00+00:00",
        "0001-01-01T00:00:00-00:00",
    }
)
_STOPPED_INSPECT_STATUSES = frozenset({"created", "configured", "exited", "stopped"})
_CONFIG_KEYS = frozenset(
    {
        "enabled",
        "provider",
        "runtime_path",
        "runtime_sha256",
        "socket_path",
        "key_file",
        "require_readonly_rootfs",
    }
)
_CONFINEMENT_KEYS = frozenset(
    {
        "no_new_privileges",
        "core_limit_cur",
        "core_limit_max",
        "seccomp_mode",
        "readonly_rootfs",
        "mnt_ns",
        "pid_ns",
        "user_ns",
        "net_ns",
    }
)
_NS_NAMES = ("mnt", "pid", "user", "net")
_NS_KEYS = frozenset({f"{name}_ns" for name in _NS_NAMES})

ERROR_CATEGORIES = frozenset(
    {
        "config-invalid",
        "runtime-invalid",
        "socket-invalid",
        "key-invalid",
        "daemon-unavailable",
        "daemon-refused",
        "receipt-invalid",
        "mac-mismatch",
        "claim-mismatch",
        "confinement-invalid",
        "time-order",
        "status-refused",
        "never-started-refused",
        "argument-invalid",
    }
)

_MESSAGES = {
    "config-invalid": "Runtime attestation configuration is invalid or unsafe.",
    "runtime-invalid": "Pinned attested runtime binary is missing, unsafe, or mismatched.",
    "socket-invalid": "Runtime attestation socket or directory is missing or unsafe.",
    "key-invalid": "Runtime attestation key file is missing, unsafe, or malformed.",
    "daemon-unavailable": "Runtime attestation daemon is unavailable or failed framing checks.",
    "daemon-refused": "Runtime attestation daemon refused the request.",
    "receipt-invalid": "Runtime attestation receipt is malformed or non-canonical.",
    "mac-mismatch": "Runtime attestation MAC verification failed.",
    "claim-mismatch": "Runtime attestation receipt claims do not match pinned context.",
    "confinement-invalid": "Runtime attestation confinement requirements were not met.",
    "time-order": "Runtime attestation timestamps failed monotonic or freshness checks.",
    "status-refused": "Runtime attestation reported an inadmissible container status.",
    "never-started-refused": "Unstarted container admission preconditions were not met.",
    "argument-invalid": "Runtime attestation verification arguments are invalid.",
}


class AttestationError(ValueError):
    """Fail-closed attestation refusal with a closed category and safe message."""

    def __init__(self, category: str, detail: str | None = None) -> None:
        if category not in ERROR_CATEGORIES:
            category = "receipt-invalid"
        self.category = category
        self.detail = (
            detail
            if (type(detail) is str and _FIXED_DETAIL.fullmatch(detail) is not None)
            else None
        )
        msg = _MESSAGES[category]
        if self.detail is not None:
            msg = f"{msg} ({self.detail})"
        super().__init__(msg)


@dataclass(frozen=True)
class ProviderConfig:
    """Validated opt-in host runtime attestation configuration (never holds key bytes)."""

    provider: str
    runtime_path: Path
    runtime_sha256: str
    socket_path: Path
    key_file: Path
    require_readonly_rootfs: bool = False
    allow_user_owned_runtime: bool = False


@dataclass(frozen=True)
class PreparedAttempt:
    """Host-chosen subject and single-attempt nonces registered before container start."""

    state_root: str
    container_id: str
    subject: str
    init_nonce: str
    stop_nonce: str
    boot_id: str
    runtime_artifact: str


@dataclass(frozen=True)
class StoppedProof:
    """Verified stopped-container proof (prior boot run or verified never-started)."""

    generation: str | None
    init_digest: str | None
    stop_digest: str | None
    current_ns: int
    never_started: bool
    state_root: str = ""
    container_id: str = ""
    subject: str | None = None
    boot_id: str = ""
    runtime_artifact: str = ""


@dataclass(frozen=True)
class InitializedProof:
    """Verified post-start running generation proof."""

    generation: str
    init_digest: str
    init_ns: int
    current_ns: int
    state_root: str = ""
    container_id: str = ""
    subject: str = ""
    boot_id: str = ""
    runtime_artifact: str = ""


def _lower_hex(value: object, width: int) -> bool:
    return (
        type(value) is str
        and len(value) == width
        and all(ch in _LOWER_HEX for ch in value)
    )


def _boot_id_ok(value: object) -> bool:
    return (
        type(value) is str
        and len(value) == 36
        and value[8] == value[13] == value[18] == value[23] == "-"
        and all(ch in _UUID_CHARS for ch in value)
    )


def _path_str_ok(value: object, *, max_len: int = 512) -> bool:
    if (
        type(value) is not str
        or not 1 <= len(value) <= max_len
        or not value.startswith("/")
        or "\x00" in value
        or not value.isprintable()
    ):
        return False
    p = Path(value)
    return p.anchor == "/" and p != Path("/") and ".." not in p.parts


def _container_id_ok(value: object) -> bool:
    return type(value) is str and _CONTAINER_ID.fullmatch(value) is not None


def _bounded_ascii_str(value: object, max_len: int = 64) -> bool:
    return (
        type(value) is str
        and 1 <= len(value) <= max_len
        and all(0x20 <= ord(ch) <= 0x7E for ch in value)
    )


def _host_namespaces_ok(value: object) -> bool:
    return (
        type(value) is dict
        and set(value) == _NS_KEYS
        and all(type(v) is int and v > 0 for v in value.values())
    )


def _canonical(value: dict) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, val in pairs:
        if key in result:
            raise ValueError("duplicate-key")
        result[key] = val
    return result


def _reject_constant(_value: str) -> object:
    raise ValueError("invalid-constant")


def _stamp(info: os.stat_result) -> tuple:
    return (
        info.st_dev,
        info.st_ino,
        info.st_uid,
        info.st_gid,
        info.st_mode,
        info.st_nlink,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def _check_ancestor_dir(
    fd: int, *, uid: int, root_only: bool = False, leaf: bool = False
) -> None:
    info = os.fstat(fd)
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError("not-dir")
    if root_only:
        if info.st_uid != 0 or (info.st_mode & 0o022):
            raise ValueError("ancestor-unsafe")
        return
    if leaf:
        if info.st_uid != uid or (info.st_mode & 0o022):
            raise ValueError("leaf-unsafe")
        return
    if info.st_uid not in (0, uid) or (
        (info.st_mode & 0o022) and not (info.st_mode & stat.S_ISVTX)
    ):
        raise ValueError("ancestor-unsafe")


def _check_leaf_dir(fd: int, *, uid: int, leaf_check: str) -> None:
    if leaf_check == "owned":
        _check_ancestor_dir(fd, uid=uid, root_only=False, leaf=True)
    elif leaf_check == "root_only":
        _check_ancestor_dir(fd, uid=uid, root_only=True, leaf=True)
    elif leaf_check == "runtime_parent":
        info = os.fstat(fd)
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid not in (0, uid)
            or (info.st_mode & 0o022)
        ):
            raise ValueError("runtime-parent-unsafe")
    elif leaf_check == "socket_dir":
        info = os.fstat(fd)
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != uid
            or stat.S_IMODE(info.st_mode) != 0o700
        ):
            raise ValueError("socket-dir-unsafe")
    elif leaf_check == "state_root":
        info = os.fstat(fd)
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid not in (0, uid)
            or (info.st_mode & stat.S_IWOTH)
        ):
            raise ValueError("state-root-unsafe")
    else:
        raise ValueError("unknown-leaf-check")


@contextmanager
def _open_dir_nofollow(
    path: Path,
    *,
    uid: int,
    root_only: bool = False,
    leaf_check: str = "owned",
    missing_ok: bool = False,
):
    """Walk directory components from '/' with O_NOFOLLOW, verifying every level."""
    if path.anchor != "/" or ".." in path.parts:
        raise ValueError("bad-path")
    parts = path.parts[1:]
    if not parts:
        raise ValueError("root-dir-unsafe")
    parent = os.open("/", _DIR_FLAGS)
    try:
        _check_ancestor_dir(parent, uid=uid, root_only=root_only, leaf=False)
        for idx, comp in enumerate(parts):
            is_last = idx == len(parts) - 1
            try:
                child = os.open(comp, _DIR_FLAGS, dir_fd=parent)
            except FileNotFoundError:
                if missing_ok:
                    yield None
                    return
                raise
            os.close(parent)
            parent = child
            if not is_last:
                _check_ancestor_dir(parent, uid=uid, root_only=root_only, leaf=False)
        _check_leaf_dir(parent, uid=uid, leaf_check=leaf_check)
        yield parent
    finally:
        os.close(parent)


def _default_config_path() -> Path:
    base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    if base.anchor != "/" or ".." in base.parts or not str(base).isprintable():
        raise AttestationError("config-invalid", "config-dir")
    return base / "oc-box" / _CONFIG_NAME


def _read_bounded_regular(
    parent_fd: int, name: str, limit: int
) -> tuple[bytes, os.stat_result]:
    entry = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    if (
        not stat.S_ISREG(entry.st_mode)
        or entry.st_nlink != 1
        or not 0 <= entry.st_size <= limit
    ):
        raise ValueError("regular-check")
    fd = os.open(name, _FILE_FLAGS, dir_fd=parent_fd)
    try:
        stamp = _stamp(entry)
        if _stamp(os.fstat(fd)) != stamp:
            raise ValueError("changed-before-read")
        raw = bytearray()
        while len(raw) <= limit:
            chunk = os.read(fd, limit + 1 - len(raw))
            if not chunk:
                break
            raw.extend(chunk)
        if (
            len(raw) > limit
            or len(raw) != entry.st_size
            or _stamp(os.fstat(fd)) != stamp
            or _stamp(os.stat(name, dir_fd=parent_fd, follow_symlinks=False)) != stamp
        ):
            raise ValueError("changed-during-read")
        return bytes(raw), entry
    finally:
        os.close(fd)


def read_boot_id() -> str:
    """Read current kernel boot_id directly from procfs without following symlinks."""
    try:
        fd = os.open("/proc/sys/kernel/random/boot_id", _FILE_FLAGS)
        try:
            raw = os.read(fd, 64).decode("ascii", errors="strict").strip()
        finally:
            os.close(fd)
    except (OSError, UnicodeError):
        raise AttestationError("argument-invalid", "boot-id-unreadable") from None
    if not _boot_id_ok(raw):
        raise AttestationError("argument-invalid", "boot-id-invalid")
    return raw


def read_host_namespaces() -> dict[str, int]:
    """Read current host process namespace inode numbers out-of-band."""
    result: dict[str, int] = {}
    try:
        for name in _NS_NAMES:
            st = os.stat(f"/proc/self/ns/{name}")
            if type(st.st_ino) is not int or st.st_ino <= 0:
                raise ValueError("ns-ino")
            result[f"{name}_ns"] = st.st_ino
    except (OSError, ValueError):
        raise AttestationError("argument-invalid", "host-ns-unreadable") from None
    return result


def read_boot_btime() -> int:
    """Read kernel boot wall-clock epoch seconds (btime) from /proc/stat."""
    try:
        fd = os.open("/proc/stat", _FILE_FLAGS)
        try:
            chunks = bytearray()
            while len(chunks) < 128 * 1024:
                chunk = os.read(fd, 8192)
                if not chunk:
                    break
                chunks.extend(chunk)
        finally:
            os.close(fd)
        text = chunks.decode("ascii", errors="replace")
        for line in text.splitlines():
            if line.startswith("btime "):
                val = int(line.split()[1])
                if val > 0:
                    return val
    except (OSError, ValueError, IndexError):
        pass
    raise AttestationError("argument-invalid", "boot-btime-unreadable") from None


def verify_runtime_binary(config: ProviderConfig) -> None:
    """Verify the pinned runtime binary path, ownership, permissions, and SHA-256."""
    uid = os.geteuid()
    root_only = not config.allow_user_owned_runtime
    try:
        with _open_dir_nofollow(
            config.runtime_path.parent,
            uid=uid,
            root_only=root_only,
            leaf_check="root_only" if root_only else "runtime_parent",
        ) as parent_fd:
            assert parent_fd is not None
            entry = os.stat(
                config.runtime_path.name, dir_fd=parent_fd, follow_symlinks=False
            )
            if (
                not stat.S_ISREG(entry.st_mode)
                or entry.st_nlink != 1
                or (entry.st_mode & 0o022)
                or not 0 < entry.st_size <= _MAX_BINARY_BYTES
            ):
                raise ValueError("binary-stat")
            mode = stat.S_IMODE(entry.st_mode)
            if root_only:
                if entry.st_uid != 0 or mode != 0o555:
                    raise ValueError("binary-mode")
            else:
                if entry.st_uid not in (0, uid) or mode not in (0o555, 0o500):
                    raise ValueError("binary-mode")
            fd = os.open(config.runtime_path.name, _FILE_FLAGS, dir_fd=parent_fd)
            try:
                before = os.fstat(fd)
                if _stamp(before) != _stamp(entry):
                    raise ValueError("binary-changed")
                digest = hashlib.sha256()
                offset = 0
                while offset < before.st_size:
                    chunk = os.pread(
                        fd, min(1024 * 1024, before.st_size - offset), offset
                    )
                    if not chunk:
                        raise ValueError("short-read")
                    offset += len(chunk)
                    digest.update(chunk)
                actual = digest.hexdigest()
                after = os.fstat(fd)
                if _stamp(after) != _stamp(before) or _stamp(
                    os.stat(
                        config.runtime_path.name,
                        dir_fd=parent_fd,
                        follow_symlinks=False,
                    )
                ) != _stamp(before):
                    raise ValueError("binary-mutated")
            finally:
                os.close(fd)
    except AttestationError:
        raise
    except (OSError, ValueError):
        raise AttestationError("runtime-invalid", "binary-unsafe") from None

    if not hmac.compare_digest(actual, config.runtime_sha256):
        raise AttestationError("runtime-invalid", "sha256-mismatch")


def _verify_socket_path(socket_path: Path) -> None:
    if socket_path.name != "attest.sock":
        raise AttestationError("socket-invalid", "socket-name")
    uid = os.geteuid()
    try:
        with _open_dir_nofollow(
            socket_path.parent, uid=uid, root_only=False, leaf_check="socket_dir"
        ) as dir_fd:
            assert dir_fd is not None
            sock_fd = os.open(socket_path.name, _PATH_FLAGS, dir_fd=dir_fd)
            try:
                st = os.fstat(sock_fd)
                if (
                    not stat.S_ISSOCK(st.st_mode)
                    or st.st_uid != uid
                    or (st.st_mode & 0o077) != 0
                ):
                    raise ValueError("socket-unsafe")
            finally:
                os.close(sock_fd)
    except AttestationError:
        raise
    except (OSError, ValueError):
        raise AttestationError("socket-invalid", "socket-unsafe") from None


def _load_key(key_file: Path) -> bytes:
    """Load the 32-byte HMAC key strictly on demand after O_NOFOLLOW & 0400 checks."""
    uid = os.geteuid()
    try:
        with _open_dir_nofollow(
            key_file.parent, uid=uid, root_only=False, leaf_check="owned"
        ) as parent_fd:
            assert parent_fd is not None
            raw, entry = _read_bounded_regular(parent_fd, key_file.name, 66)
            if (
                entry.st_uid != uid
                or stat.S_IMODE(entry.st_mode) != 0o400
                or not 64 <= entry.st_size <= 66
            ):
                raise ValueError("key-perm")
    except AttestationError:
        raise
    except (OSError, ValueError):
        raise AttestationError("key-invalid", "key-file-unsafe") from None

    try:
        text = raw.decode("ascii")
    except UnicodeError:
        raise AttestationError("key-invalid", "key-encoding") from None
    if text.endswith("\r\n"):
        text = text[:-2]
    elif text.endswith("\n"):
        text = text[:-1]
    if not _lower_hex(text, 64):
        raise AttestationError("key-invalid", "key-format")
    key = bytes.fromhex(text)
    if len(key) != 32:
        raise AttestationError("key-invalid", "key-length")
    return key


def validate_provider(config: ProviderConfig) -> None:
    """Validate pinned runtime binary, socket directory/node, and key file on disk."""
    if (
        not isinstance(config, ProviderConfig)
        or config.provider != PROVIDER_NAME
        or not _path_str_ok(str(config.runtime_path))
        or not _lower_hex(config.runtime_sha256, 64)
        or not _path_str_ok(str(config.socket_path))
        or not _path_str_ok(str(config.key_file))
        or type(config.require_readonly_rootfs) is not bool
        or type(config.allow_user_owned_runtime) is not bool
    ):
        raise AttestationError("config-invalid", "provider-fields")
    verify_runtime_binary(config)
    _verify_socket_path(config.socket_path)
    # Validate key readability/permissions/format and immediately discard bytes.
    _ = _load_key(config.key_file)


def _parse_config_bytes(raw: bytes, *, is_toml: bool) -> dict:
    if is_toml:
        try:
            import tomllib
        except ImportError:
            raise AttestationError("config-invalid", "toml-unsupported") from None
        try:
            parsed = tomllib.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeError):
            raise AttestationError("config-invalid", "toml-parse") from None
    else:
        try:
            parsed = json.loads(
                raw.decode("utf-8"),
                object_pairs_hook=_no_duplicate_keys,
                parse_constant=_reject_constant,
            )
        except (ValueError, UnicodeError, RecursionError):
            raise AttestationError("config-invalid", "json-parse") from None
    if type(parsed) is not dict:
        raise AttestationError("config-invalid", "top-level-type")
    return parsed


def load_provider(
    config_path: Path | str | None = None,
    *,
    allow_user_owned_runtime: bool = False,
) -> ProviderConfig | None:
    """Load opt-in runtime attestation config. Returns None when disabled by default."""
    if type(allow_user_owned_runtime) is not bool:
        raise AttestationError("argument-invalid", "allow-user-owned-type")
    if config_path is None:
        path = _default_config_path()
    else:
        raw_path = str(config_path) if isinstance(config_path, Path) else config_path
        if not _path_str_ok(raw_path, max_len=1024):
            raise AttestationError("config-invalid", "config-path")
        path = Path(raw_path)

    uid = os.geteuid()
    try:
        with _open_dir_nofollow(
            path.parent, uid=uid, root_only=False, leaf_check="owned", missing_ok=True
        ) as parent_fd:
            if parent_fd is None:
                return None
            try:
                raw, entry = _read_bounded_regular(parent_fd, path.name, _CONFIG_LIMIT)
            except FileNotFoundError:
                return None
            if entry.st_uid != uid or (entry.st_mode & 0o022):
                raise ValueError("config-owner-mode")
    except AttestationError:
        raise
    except (OSError, ValueError):
        raise AttestationError("config-invalid", "config-unsafe") from None

    config = _parse_config_bytes(raw, is_toml=(path.suffix.lower() == ".toml"))
    if _CONFIG_SECTION not in config:
        return None
    section = config[_CONFIG_SECTION]
    if type(section) is not dict:
        raise AttestationError("config-invalid", "section-type")
    if section.keys() - _CONFIG_KEYS:
        raise AttestationError("config-invalid", "unknown-keys")
    if not section:
        return None
    if "enabled" not in section:
        raise AttestationError("config-invalid", "enabled-missing")
    enabled = section["enabled"]
    if type(enabled) is not bool:
        raise AttestationError("config-invalid", "enabled-type")
    if not enabled:
        return None

    provider = section.get("provider")
    runtime_path = section.get("runtime_path")
    runtime_sha256 = section.get("runtime_sha256")
    socket_path = section.get("socket_path")
    key_file = section.get("key_file")
    require_ro = section.get("require_readonly_rootfs", False)

    if provider != PROVIDER_NAME:
        raise AttestationError("config-invalid", "provider-name")
    if not _path_str_ok(runtime_path):
        raise AttestationError("config-invalid", "runtime-path")
    if not _lower_hex(runtime_sha256, 64):
        raise AttestationError("config-invalid", "runtime-sha256")
    if not _path_str_ok(socket_path) or Path(socket_path).name != "attest.sock":
        raise AttestationError("config-invalid", "socket-path")
    if not _path_str_ok(key_file):
        raise AttestationError("config-invalid", "key-file")
    if type(require_ro) is not bool:
        raise AttestationError("config-invalid", "readonly-flag")

    cfg = ProviderConfig(
        provider=provider,
        runtime_path=Path(runtime_path),
        runtime_sha256=runtime_sha256,
        socket_path=Path(socket_path),
        key_file=Path(key_file),
        require_readonly_rootfs=require_ro,
        allow_user_owned_runtime=allow_user_owned_runtime,
    )
    validate_provider(cfg)
    return cfg


def _rpc_call(provider: ProviderConfig, payload: dict) -> dict:
    """TOCTOU-free AF_UNIX RPC to attestd via openat + O_PATH + /proc/self/fd + SO_PEERCRED."""
    if provider.socket_path.name != "attest.sock":
        raise AttestationError("socket-invalid", "socket-name")
    uid = os.geteuid()
    sock_path_fd = -1
    try:
        with _open_dir_nofollow(
            provider.socket_path.parent,
            uid=uid,
            root_only=False,
            leaf_check="socket_dir",
        ) as dir_fd:
            assert dir_fd is not None
            sock_path_fd = os.open(
                provider.socket_path.name, _PATH_FLAGS, dir_fd=dir_fd
            )
            st = os.fstat(sock_path_fd)
            if (
                not stat.S_ISSOCK(st.st_mode)
                or st.st_uid != uid
                or (st.st_mode & 0o077) != 0
            ):
                raise ValueError("socket-unsafe")
    except AttestationError:
        if sock_path_fd >= 0:
            os.close(sock_path_fd)
        raise
    except (OSError, ValueError):
        if sock_path_fd >= 0:
            os.close(sock_path_fd)
        raise AttestationError("socket-invalid", "socket-unsafe") from None

    wire = _canonical(payload) + b"\n"
    try:
        with socket.socket(
            socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC
        ) as conn:
            deadline = time.monotonic() + _RPC_TIMEOUT_SECONDS
            conn.settimeout(_RPC_TIMEOUT_SECONDS)
            conn.connect(f"/proc/self/fd/{sock_path_fd}")
            cred = conn.getsockopt(
                socket.SOL_SOCKET, _SO_PEERCRED, struct.calcsize("iII")
            )
            _pid, peer_uid, _gid = struct.unpack("iII", cred)
            if peer_uid != uid:
                raise AttestationError("daemon-unavailable", "peercred")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("rpc-deadline")
            conn.settimeout(remaining)
            conn.sendall(wire)
            buf = bytearray()
            while len(buf) <= _MAX_RPC_REPLY_BYTES:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("rpc-deadline")
                conn.settimeout(remaining)
                chunk = conn.recv(min(4096, _MAX_RPC_REPLY_BYTES + 1 - len(buf)))
                if not chunk:
                    break
                buf.extend(chunk)
                if b"\n" in chunk:
                    break
    except AttestationError:
        raise
    except OSError:
        raise AttestationError("daemon-unavailable", "ipc-io") from None
    finally:
        os.close(sock_path_fd)

    if (
        not buf
        or len(buf) > _MAX_RPC_REPLY_BYTES
        or not buf.endswith(b"\n")
        or b"\n" in buf[:-1]
    ):
        raise AttestationError("daemon-unavailable", "reply-frame")

    try:
        reply = json.loads(
            buf[:-1].decode("ascii"),
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except (ValueError, UnicodeError, RecursionError):
        raise AttestationError("daemon-unavailable", "reply-json") from None
    if type(reply) is not dict or type(reply.get("ok")) is not bool:
        raise AttestationError("daemon-unavailable", "reply-schema")
    if not reply["ok"]:
        err = reply.get("error")
        detail = (
            err
            if (type(err) is str and _FIXED_DETAIL.fullmatch(err) is not None)
            else "refused"
        )
        raise AttestationError("daemon-refused", detail)
    return reply


def _decode_hex_bytes(value: object, *, max_bytes: int = _MAX_RECEIPT_BYTES) -> bytes:
    if (
        type(value) is not str
        or not 2 <= len(value) <= max_bytes * 2
        or len(value) % 2 != 0
        or any(ch not in _LOWER_HEX for ch in value)
    ):
        raise AttestationError("receipt-invalid", "receipt-hex")
    return bytes.fromhex(value)


def _verify_envelope(
    raw: object,
    *,
    key: bytes,
    expected_fixed: dict,
    extra_keys: set[str],
) -> dict:
    if type(raw) is not bytes or not 0 < len(raw) <= _MAX_RECEIPT_BYTES:
        raise AttestationError("receipt-invalid", "envelope-size")
    try:
        envelope = json.loads(
            raw.decode("ascii"),
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except (ValueError, UnicodeError, RecursionError):
        raise AttestationError("receipt-invalid", "envelope-json") from None
    if type(envelope) is not dict or envelope.keys() != {"body", "mac"}:
        raise AttestationError("receipt-invalid", "envelope-shape")
    body, mac = envelope["body"], envelope["mac"]
    if (
        type(body) is not dict
        or body.keys() != expected_fixed.keys() | extra_keys
        or not _lower_hex(mac, 64)
    ):
        raise AttestationError("receipt-invalid", "body-keys")
    if raw != _canonical(envelope):
        raise AttestationError("receipt-invalid", "non-canonical")
    expected_mac = hmac.digest(key, DOMAIN + _canonical(body), "sha256").hex()
    if not hmac.compare_digest(mac, expected_mac):
        raise AttestationError("mac-mismatch")
    observed_ns = body.get("observed_ns")
    if type(observed_ns) is not int or observed_ns <= 0:
        raise AttestationError("time-order", "observed-ns")
    for name, value in expected_fixed.items():
        if type(body[name]) is not type(value) or body[name] != value:
            raise AttestationError("claim-mismatch", name)
    return body


def _verify_confinement(
    confinement: object,
    *,
    host_namespaces: dict[str, int],
    require_readonly_rootfs: bool = False,
) -> None:
    if type(confinement) is not dict:
        raise AttestationError("confinement-invalid", "shape")
    if confinement.keys() != _CONFINEMENT_KEYS:
        raise AttestationError("confinement-invalid", "keys")
    if confinement["no_new_privileges"] is not True:
        raise AttestationError("confinement-invalid", "no-new-privileges")
    if (
        type(confinement["core_limit_cur"]) is not int
        or type(confinement["core_limit_max"]) is not int
        or confinement["core_limit_cur"] != 0
        or confinement["core_limit_max"] != 0
    ):
        raise AttestationError("confinement-invalid", "core-limit")
    if type(confinement["seccomp_mode"]) is not int or confinement["seccomp_mode"] != 2:
        raise AttestationError("confinement-invalid", "seccomp-mode")
    if type(confinement["readonly_rootfs"]) is not bool:
        raise AttestationError("confinement-invalid", "readonly-rootfs-type")
    if require_readonly_rootfs and not confinement["readonly_rootfs"]:
        raise AttestationError("confinement-invalid", "readonly-rootfs")
    for ns in ("mnt_ns", "pid_ns", "user_ns", "net_ns"):
        val = confinement[ns]
        if type(val) is not int or val <= 0:
            raise AttestationError("confinement-invalid", "namespace-invalid")
    for ns in ("mnt_ns", "pid_ns", "user_ns"):
        if confinement[ns] == host_namespaces[ns]:
            raise AttestationError("confinement-invalid", "namespace-not-isolated")


def _parse_started_at_prior_boot(started_at: object, *, boot_btime: int) -> None:
    if type(started_at) is not str:
        raise AttestationError("never-started-refused", "started-at-type")
    if not started_at:
        raise AttestationError("never-started-refused", "started-at-empty")
    if started_at in _ZERO_TIMESTAMPS:
        return
    match = _RFC3339.fullmatch(started_at)
    if match is None:
        raise AttestationError("never-started-refused", "started-at-format")
    year, month, day, hour, minute, second = (int(match.group(i)) for i in range(1, 7))
    frac = match.group(7) or ""
    tz_raw = match.group(8)
    if tz_raw == "Z":
        tz = timezone.utc
    else:
        sign = 1 if match.group(9) == "+" else -1
        off_h, off_m = int(match.group(10)), int(match.group(11))
        if off_h > 23 or off_m > 59:
            raise AttestationError("never-started-refused", "started-at-tz")
        tz = timezone(timedelta(hours=sign * off_h, minutes=sign * off_m))
    try:
        dt = datetime(year, month, day, hour, minute, second, tzinfo=tz)
    except ValueError:
        raise AttestationError("never-started-refused", "started-at-date") from None
    if year <= 1:
        return
    epoch_sec = (dt - _EPOCH) // timedelta(seconds=1)
    if frac and int(frac) > 0:
        epoch_sec += 1
    # Require strictly prior to current boot with conservative 2-second margin.
    if epoch_sec >= boot_btime - 1:
        raise AttestationError("never-started-refused", "started-this-boot")


def _verify_never_started_inspect(
    inspect: object, *, container_id: str, boot_btime: int
) -> None:
    if type(inspect) is not dict:
        raise AttestationError("never-started-refused", "inspect-missing")
    if type(inspect.get("Id")) is not str or inspect["Id"] != container_id:
        raise AttestationError("never-started-refused", "inspect-id")
    state = inspect.get("State")
    if type(state) is not dict:
        raise AttestationError("never-started-refused", "inspect-state")
    status = state.get("Status")
    if type(status) is not str or status not in _STOPPED_INSPECT_STATUSES:
        raise AttestationError("never-started-refused", "inspect-status")
    if state.get("Running") is not False:
        raise AttestationError("never-started-refused", "inspect-running")
    pid = state.get("Pid")
    if type(pid) is not int or pid != 0:
        raise AttestationError("never-started-refused", "inspect-pid")
    if "ConmonPid" in state:
        conmon_pid = state["ConmonPid"]
        if type(conmon_pid) is not int or conmon_pid != 0:
            raise AttestationError("never-started-refused", "inspect-conmon-pid")
    _parse_started_at_prior_boot(state.get("StartedAt"), boot_btime=boot_btime)


def _verify_oci_state_dir_absent(state_root: str, container_id: str) -> None:
    uid = os.geteuid()
    sr_path = Path(state_root)
    try:
        with _open_dir_nofollow(
            sr_path,
            uid=uid,
            root_only=False,
            leaf_check="state_root",
            missing_ok=True,
        ) as sr_fd:
            if sr_fd is None:
                return
            try:
                os.stat(container_id, dir_fd=sr_fd, follow_symlinks=False)
            except FileNotFoundError:
                return
            raise AttestationError("never-started-refused", "oci-state-exists")
    except AttestationError:
        raise
    except (OSError, ValueError):
        raise AttestationError(
            "never-started-refused", "oci-state-check-failed"
        ) from None


def _validate_common_inputs(
    *,
    key: bytes,
    boot_id: str,
    runtime_artifact: str,
    state_root: str,
    container_id: str,
    host_namespaces: dict[str, int] | None = None,
) -> None:
    if (
        type(key) is not bytes
        or len(key) != 32
        or not _boot_id_ok(boot_id)
        or not _lower_hex(runtime_artifact, 64)
        or not _path_str_ok(state_root)
        or not _container_id_ok(container_id)
    ):
        raise AttestationError("argument-invalid", "binding-context")
    if host_namespaces is not None and not _host_namespaces_ok(host_namespaces):
        raise AttestationError("argument-invalid", "host-namespaces")


def prepare_attempt(
    provider: ProviderConfig,
    *,
    state_root: str,
    container_id: str,
    subject: str | None = None,
    init_nonce: str | None = None,
    stop_nonce: str | None = None,
    boot_id: str | None = None,
) -> PreparedAttempt:
    """Register fresh subject + init/stop nonces with attestd prior to podman start."""
    if not isinstance(provider, ProviderConfig):
        raise AttestationError("argument-invalid", "provider")
    if not _path_str_ok(state_root) or not _container_id_ok(container_id):
        raise AttestationError("argument-invalid", "container-target")
    verify_runtime_binary(provider)
    live_boot = read_boot_id() if boot_id is None else boot_id
    if not _boot_id_ok(live_boot):
        raise AttestationError("argument-invalid", "boot-id")

    subj = secrets.token_hex(32) if subject is None else subject
    in_nonce = secrets.token_hex(16) if init_nonce is None else init_nonce
    st_nonce = secrets.token_hex(16) if stop_nonce is None else stop_nonce
    if stop_nonce is None:
        while st_nonce == in_nonce:
            st_nonce = secrets.token_hex(16)
    if (
        not _lower_hex(subj, 64)
        or not _lower_hex(in_nonce, 32)
        or not _lower_hex(st_nonce, 32)
        or in_nonce == st_nonce
    ):
        raise AttestationError("argument-invalid", "prepare-nonces")

    _rpc_call(
        provider,
        {
            "op": "prepare_attempt",
            "state_root": state_root,
            "container_id": container_id,
            "subject": subj,
            "init_nonce": in_nonce,
            "stop_nonce": st_nonce,
        },
    )
    return PreparedAttempt(
        state_root=state_root,
        container_id=container_id,
        subject=subj,
        init_nonce=in_nonce,
        stop_nonce=st_nonce,
        boot_id=live_boot,
        runtime_artifact=provider.runtime_sha256,
    )


def verify_initialized_generation(
    *,
    key: bytes,
    boot_id: str,
    runtime_artifact: str,
    state_root: str,
    container_id: str,
    host_namespaces: dict[str, int],
    initialized: bytes,
    currentness: bytes,
    expected_init_nonce: str,
    expected_current_nonce: str,
    expected_subject: str | None = None,
    expected_generation: str | None = None,
    now_ns: int | None = None,
    expires_ns: int | None = None,
    require_readonly_rootfs: bool = False,
) -> InitializedProof:
    """Verify post-start initialized + running currentness envelopes cryptographically."""
    _validate_common_inputs(
        key=key,
        boot_id=boot_id,
        runtime_artifact=runtime_artifact,
        state_root=state_root,
        container_id=container_id,
        host_namespaces=host_namespaces,
    )
    if (
        not _lower_hex(expected_init_nonce, 32)
        or not _lower_hex(expected_current_nonce, 32)
        or expected_init_nonce == expected_current_nonce
        or (expected_subject is not None and not _lower_hex(expected_subject, 64))
        or (expected_generation is not None and not _lower_hex(expected_generation, 32))
        or type(require_readonly_rootfs) is not bool
    ):
        raise AttestationError("argument-invalid", "init-verify-args")

    now = time.monotonic_ns() if now_ns is None else now_ns
    exp = (now + _DEFAULT_TIMEOUT_NS) if expires_ns is None else expires_ns
    if type(now) is not int or type(exp) is not int or now <= 0 or exp <= 0:
        raise AttestationError("argument-invalid", "clock")

    init_fixed = {
        "contract": CONTRACT,
        "kind": "initialized",
        "boot_id": boot_id,
        "runtime_artifact": runtime_artifact,
        "state_root": state_root,
        "container_id": container_id,
        "nonce": expected_init_nonce,
    }
    init_extra = {
        "subject",
        "generation",
        "crun_version",
        "crun_commit",
        "observed_ns",
        "confinement",
    }
    if expected_subject is not None:
        init_fixed["subject"] = expected_subject
        init_extra.remove("subject")
    if expected_generation is not None:
        init_fixed["generation"] = expected_generation
        init_extra.remove("generation")

    init_body = _verify_envelope(
        initialized, key=key, expected_fixed=init_fixed, extra_keys=init_extra
    )
    subject = init_body["subject"]
    generation = init_body["generation"]
    if not _lower_hex(subject, 64):
        raise AttestationError("claim-mismatch", "subject")
    if not _lower_hex(generation, 32):
        raise AttestationError("claim-mismatch", "generation")
    if not _bounded_ascii_str(init_body["crun_version"]):
        raise AttestationError("claim-mismatch", "crun_version")
    if not _bounded_ascii_str(init_body["crun_commit"]):
        raise AttestationError("claim-mismatch", "crun_commit")
    _verify_confinement(
        init_body["confinement"],
        host_namespaces=host_namespaces,
        require_readonly_rootfs=require_readonly_rootfs,
    )
    init_ns = init_body["observed_ns"]
    init_digest = hashlib.sha256(initialized).hexdigest()

    current_body = _verify_envelope(
        currentness,
        key=key,
        expected_fixed={
            "contract": CONTRACT,
            "kind": "currentness",
            "boot_id": boot_id,
            "runtime_artifact": runtime_artifact,
            "state_root": state_root,
            "container_id": container_id,
            "subject": subject,
            "generation": generation,
            "nonce": expected_current_nonce,
            "status": "running",
            "init_receipt": init_digest,
            "stop_receipt": "0" * 64,
        },
        extra_keys={"observed_ns"},
    )
    current_ns = current_body["observed_ns"]
    if not 0 < init_ns <= current_ns <= now <= exp:
        raise AttestationError("time-order", "init-running-order")

    return InitializedProof(
        generation=generation,
        init_digest=init_digest,
        init_ns=init_ns,
        current_ns=current_ns,
        state_root=state_root,
        container_id=container_id,
        subject=subject,
        boot_id=boot_id,
        runtime_artifact=runtime_artifact,
    )


def verify_stopped_generation(
    *,
    key: bytes,
    boot_id: str,
    runtime_artifact: str,
    state_root: str,
    container_id: str,
    host_namespaces: dict[str, int],
    initialized: bytes,
    stopped: bytes,
    currentness: bytes,
    expected_current_nonce: str,
    expected_init_nonce: str | None = None,
    expected_stop_nonce: str | None = None,
    expected_subject: str | None = None,
    expected_generation: str | None = None,
    now_ns: int | None = None,
    expires_ns: int | None = None,
    require_readonly_rootfs: bool = False,
) -> StoppedProof:
    """Verify full linked initialized -> stopped -> currentness chain."""
    _validate_common_inputs(
        key=key,
        boot_id=boot_id,
        runtime_artifact=runtime_artifact,
        state_root=state_root,
        container_id=container_id,
        host_namespaces=host_namespaces,
    )
    if (
        not _lower_hex(expected_current_nonce, 32)
        or (
            expected_init_nonce is not None
            and (
                not _lower_hex(expected_init_nonce, 32)
                or expected_init_nonce == expected_current_nonce
            )
        )
        or (
            expected_stop_nonce is not None
            and (
                not _lower_hex(expected_stop_nonce, 32)
                or expected_stop_nonce == expected_current_nonce
            )
        )
        or (
            expected_init_nonce is not None
            and expected_stop_nonce is not None
            and expected_init_nonce == expected_stop_nonce
        )
        or (expected_subject is not None and not _lower_hex(expected_subject, 64))
        or (expected_generation is not None and not _lower_hex(expected_generation, 32))
        or type(require_readonly_rootfs) is not bool
    ):
        raise AttestationError("argument-invalid", "stop-verify-args")

    now = time.monotonic_ns() if now_ns is None else now_ns
    exp = (now + _DEFAULT_TIMEOUT_NS) if expires_ns is None else expires_ns
    if type(now) is not int or type(exp) is not int or now <= 0 or exp <= 0:
        raise AttestationError("argument-invalid", "clock")

    init_fixed: dict[str, object] = {
        "contract": CONTRACT,
        "kind": "initialized",
        "boot_id": boot_id,
        "runtime_artifact": runtime_artifact,
        "state_root": state_root,
        "container_id": container_id,
    }
    init_extra = {
        "subject",
        "generation",
        "nonce",
        "crun_version",
        "crun_commit",
        "observed_ns",
        "confinement",
    }
    if expected_init_nonce is not None:
        init_fixed["nonce"] = expected_init_nonce
        init_extra.remove("nonce")
    if expected_subject is not None:
        init_fixed["subject"] = expected_subject
        init_extra.remove("subject")
    if expected_generation is not None:
        init_fixed["generation"] = expected_generation
        init_extra.remove("generation")

    init_body = _verify_envelope(
        initialized, key=key, expected_fixed=init_fixed, extra_keys=init_extra
    )
    subject = init_body["subject"]
    generation = init_body["generation"]
    init_nonce = init_body["nonce"]
    if not _lower_hex(subject, 64):
        raise AttestationError("claim-mismatch", "subject")
    if not _lower_hex(generation, 32):
        raise AttestationError("claim-mismatch", "generation")
    if not _lower_hex(init_nonce, 32) or init_nonce == expected_current_nonce:
        raise AttestationError("claim-mismatch", "init_nonce")
    if not _bounded_ascii_str(init_body["crun_version"]):
        raise AttestationError("claim-mismatch", "crun_version")
    if not _bounded_ascii_str(init_body["crun_commit"]):
        raise AttestationError("claim-mismatch", "crun_commit")
    _verify_confinement(
        init_body["confinement"],
        host_namespaces=host_namespaces,
        require_readonly_rootfs=require_readonly_rootfs,
    )
    init_ns = init_body["observed_ns"]
    init_digest = hashlib.sha256(initialized).hexdigest()

    common = {
        "contract": CONTRACT,
        "boot_id": boot_id,
        "runtime_artifact": runtime_artifact,
        "state_root": state_root,
        "container_id": container_id,
        "subject": subject,
        "generation": generation,
    }
    stop_fixed: dict[str, object] = {
        **common,
        "kind": "stopped",
        "init_receipt": init_digest,
        "exit_observed": True,
        "cgroup_empty": True,
        "oci_deleted": True,
        "forced_kill": False,
    }
    stop_extra = {"nonce", "observed_ns"}
    if expected_stop_nonce is not None:
        stop_fixed["nonce"] = expected_stop_nonce
        stop_extra.remove("nonce")

    stop_body = _verify_envelope(
        stopped, key=key, expected_fixed=stop_fixed, extra_keys=stop_extra
    )
    stop_nonce = stop_body["nonce"]
    if (
        not _lower_hex(stop_nonce, 32)
        or stop_nonce == init_nonce
        or stop_nonce == expected_current_nonce
    ):
        raise AttestationError("claim-mismatch", "stop_nonce")
    stop_ns = stop_body["observed_ns"]
    stop_digest = hashlib.sha256(stopped).hexdigest()

    current_body = _verify_envelope(
        currentness,
        key=key,
        expected_fixed={
            **common,
            "kind": "currentness",
            "nonce": expected_current_nonce,
            "status": "current",
            "init_receipt": init_digest,
            "stop_receipt": stop_digest,
        },
        extra_keys={"observed_ns"},
    )
    current_ns = current_body["observed_ns"]
    if not 0 < init_ns < stop_ns <= current_ns <= now <= exp:
        raise AttestationError("time-order", "stop-current-order")

    return StoppedProof(
        generation=generation,
        init_digest=init_digest,
        stop_digest=stop_digest,
        current_ns=current_ns,
        never_started=False,
        state_root=state_root,
        container_id=container_id,
        subject=subject,
        boot_id=boot_id,
        runtime_artifact=runtime_artifact,
    )


def verify_never_started_currentness(
    *,
    key: bytes,
    boot_id: str,
    runtime_artifact: str,
    state_root: str,
    container_id: str,
    currentness: bytes,
    expected_current_nonce: str,
    inspect: dict,
    now_ns: int | None = None,
    expires_ns: int | None = None,
    boot_btime: int | None = None,
) -> StoppedProof:
    """Verify never-started-this-boot preconditions plus signed never_started receipt."""
    _validate_common_inputs(
        key=key,
        boot_id=boot_id,
        runtime_artifact=runtime_artifact,
        state_root=state_root,
        container_id=container_id,
    )
    if not _lower_hex(expected_current_nonce, 32):
        raise AttestationError("argument-invalid", "current-nonce")
    now = time.monotonic_ns() if now_ns is None else now_ns
    exp = (now + _DEFAULT_TIMEOUT_NS) if expires_ns is None else expires_ns
    if type(now) is not int or type(exp) is not int or now <= 0 or exp <= 0:
        raise AttestationError("argument-invalid", "clock")
    btime = read_boot_btime() if boot_btime is None else boot_btime
    if type(btime) is not int or btime <= 0:
        raise AttestationError("argument-invalid", "boot-btime")

    _verify_never_started_inspect(inspect, container_id=container_id, boot_btime=btime)
    _verify_oci_state_dir_absent(state_root, container_id)

    body = _verify_envelope(
        currentness,
        key=key,
        expected_fixed={
            "contract": CONTRACT,
            "kind": "currentness",
            "boot_id": boot_id,
            "runtime_artifact": runtime_artifact,
            "state_root": state_root,
            "container_id": container_id,
            "nonce": expected_current_nonce,
            "status": "never_started",
        },
        extra_keys={"daemon_started_before_boot_runs", "observed_ns"},
    )
    if body["daemon_started_before_boot_runs"] is not True:
        raise AttestationError("never-started-refused", "daemon-late")
    current_ns = body["observed_ns"]
    if not 0 < current_ns <= now <= exp:
        raise AttestationError("time-order", "never-started-order")

    return StoppedProof(
        generation=None,
        init_digest=None,
        stop_digest=None,
        current_ns=current_ns,
        never_started=True,
        state_root=state_root,
        container_id=container_id,
        subject=None,
        boot_id=boot_id,
        runtime_artifact=runtime_artifact,
    )


def verify_stopped_container(
    provider: ProviderConfig,
    *,
    state_root: str,
    container_id: str,
    allow_never_started: bool = False,
    inspect: dict | None = None,
    expected_init_nonce: str | None = None,
    expected_stop_nonce: str | None = None,
    expected_subject: str | None = None,
    expected_generation: str | None = None,
    timeout_ns: int = _DEFAULT_TIMEOUT_NS,
    boot_id: str | None = None,
    host_namespaces: dict[str, int] | None = None,
    boot_btime: int | None = None,
) -> StoppedProof:
    """Cross-invocation stopped-container appraisal against attestd."""
    if (
        not isinstance(provider, ProviderConfig)
        or not _path_str_ok(state_root)
        or not _container_id_ok(container_id)
        or type(allow_never_started) is not bool
        or type(timeout_ns) is not int
        or timeout_ns <= 0
    ):
        raise AttestationError("argument-invalid", "verify-stopped-args")
    if expected_generation is not None and not _lower_hex(expected_generation, 32):
        raise AttestationError("argument-invalid", "expected-generation")

    current_nonce = secrets.token_hex(16)
    while current_nonce in (expected_init_nonce, expected_stop_nonce):
        current_nonce = secrets.token_hex(16)

    req: dict[str, object] = {
        "op": "appraise_current",
        "state_root": state_root,
        "container_id": container_id,
        "current_nonce": current_nonce,
    }
    if expected_generation is not None:
        req["generation"] = expected_generation

    start_ns = time.monotonic_ns()
    expires_ns = start_ns + timeout_ns
    reply = _rpc_call(provider, req)
    now_ns = time.monotonic_ns()

    status = reply.get("status")
    if type(status) is not str:
        raise AttestationError("daemon-unavailable", "missing-status")

    live_boot = read_boot_id() if boot_id is None else boot_id
    key = _load_key(provider.key_file)

    if status == "current":
        live_ns = read_host_namespaces() if host_namespaces is None else host_namespaces
        init_b = _decode_hex_bytes(reply.get("initialized_hex"))
        stop_b = _decode_hex_bytes(reply.get("stopped_hex"))
        curr_b = _decode_hex_bytes(reply.get("currentness_hex"))
        return verify_stopped_generation(
            key=key,
            boot_id=live_boot,
            runtime_artifact=provider.runtime_sha256,
            state_root=state_root,
            container_id=container_id,
            host_namespaces=live_ns,
            initialized=init_b,
            stopped=stop_b,
            currentness=curr_b,
            expected_current_nonce=current_nonce,
            expected_init_nonce=expected_init_nonce,
            expected_stop_nonce=expected_stop_nonce,
            expected_subject=expected_subject,
            expected_generation=expected_generation,
            now_ns=now_ns,
            expires_ns=expires_ns,
            require_readonly_rootfs=provider.require_readonly_rootfs,
        )

    if status == "never_started":
        if not allow_never_started:
            raise AttestationError("never-started-refused", "not-allowed")
        if any(
            v is not None
            for v in (
                expected_init_nonce,
                expected_stop_nonce,
                expected_subject,
                expected_generation,
            )
        ):
            raise AttestationError("never-started-refused", "expected-prior-run")
        if inspect is None:
            raise AttestationError("never-started-refused", "inspect-missing")
        curr_b = _decode_hex_bytes(reply.get("currentness_hex"))
        return verify_never_started_currentness(
            key=key,
            boot_id=live_boot,
            runtime_artifact=provider.runtime_sha256,
            state_root=state_root,
            container_id=container_id,
            currentness=curr_b,
            expected_current_nonce=current_nonce,
            inspect=inspect,
            now_ns=now_ns,
            expires_ns=expires_ns,
            boot_btime=boot_btime,
        )

    detail = status if _FIXED_DETAIL.fullmatch(status) is not None else "unknown"
    raise AttestationError("status-refused", detail)


def verify_running_generation(
    provider: ProviderConfig,
    *,
    state_root: str | None = None,
    container_id: str | None = None,
    expected_init_nonce: str | None = None,
    expected_subject: str | None = None,
    expected_generation: str | None = None,
    prepared: PreparedAttempt | None = None,
    timeout_ns: int = _DEFAULT_TIMEOUT_NS,
    boot_id: str | None = None,
    host_namespaces: dict[str, int] | None = None,
) -> InitializedProof:
    """Post-start live verification against attestd before publishing ready=True."""
    if (
        not isinstance(provider, ProviderConfig)
        or type(timeout_ns) is not int
        or timeout_ns <= 0
    ):
        raise AttestationError("argument-invalid", "verify-running-args")

    if prepared is not None:
        if not isinstance(prepared, PreparedAttempt):
            raise AttestationError("argument-invalid", "prepared-type")
        if state_root is not None and state_root != prepared.state_root:
            raise AttestationError("claim-mismatch", "state_root")
        if container_id is not None and container_id != prepared.container_id:
            raise AttestationError("claim-mismatch", "container_id")
        if (
            expected_init_nonce is not None
            and expected_init_nonce != prepared.init_nonce
        ):
            raise AttestationError("claim-mismatch", "init_nonce")
        if expected_subject is not None and expected_subject != prepared.subject:
            raise AttestationError("claim-mismatch", "subject")
        if prepared.runtime_artifact != provider.runtime_sha256:
            raise AttestationError("claim-mismatch", "runtime_artifact")
        state_root = prepared.state_root
        container_id = prepared.container_id
        expected_init_nonce = prepared.init_nonce
        expected_subject = prepared.subject

    if (
        not _path_str_ok(state_root)
        or not _container_id_ok(container_id)
        or not _lower_hex(expected_init_nonce, 32)
        or (expected_subject is not None and not _lower_hex(expected_subject, 64))
        or (expected_generation is not None and not _lower_hex(expected_generation, 32))
    ):
        raise AttestationError("argument-invalid", "verify-running-target")
    assert (
        state_root is not None
        and container_id is not None
        and expected_init_nonce is not None
    )

    current_nonce = secrets.token_hex(16)
    while current_nonce == expected_init_nonce:
        current_nonce = secrets.token_hex(16)

    req: dict[str, object] = {
        "op": "appraise_current",
        "state_root": state_root,
        "container_id": container_id,
        "current_nonce": current_nonce,
    }
    if expected_generation is not None:
        req["generation"] = expected_generation

    start_ns = time.monotonic_ns()
    expires_ns = start_ns + timeout_ns
    reply = _rpc_call(provider, req)
    now_ns = time.monotonic_ns()

    status = reply.get("status")
    if status != "running":
        detail = (
            status
            if (type(status) is str and _FIXED_DETAIL.fullmatch(status) is not None)
            else "unknown"
        )
        raise AttestationError("status-refused", detail)

    live_boot = read_boot_id() if boot_id is None else boot_id
    if prepared is not None and live_boot != prepared.boot_id:
        raise AttestationError("claim-mismatch", "boot_id")
    live_ns = read_host_namespaces() if host_namespaces is None else host_namespaces
    key = _load_key(provider.key_file)
    init_b = _decode_hex_bytes(reply.get("initialized_hex"))
    curr_b = _decode_hex_bytes(reply.get("currentness_hex"))

    return verify_initialized_generation(
        key=key,
        boot_id=live_boot,
        runtime_artifact=provider.runtime_sha256,
        state_root=state_root,
        container_id=container_id,
        host_namespaces=live_ns,
        initialized=init_b,
        currentness=curr_b,
        expected_init_nonce=expected_init_nonce,
        expected_current_nonce=current_nonce,
        expected_subject=expected_subject,
        expected_generation=expected_generation,
        now_ns=now_ns,
        expires_ns=expires_ns,
        require_readonly_rootfs=provider.require_readonly_rootfs,
    )


def recheck_current(
    provider: ProviderConfig,
    proof: StoppedProof,
    *,
    inspect: dict | None = None,
    timeout_ns: int = _DEFAULT_TIMEOUT_NS,
    boot_id: str | None = None,
    boot_btime: int | None = None,
) -> StoppedProof:
    """Lightweight fresh-nonce currentness recheck before retirement_gate floor publication."""
    if (
        not isinstance(provider, ProviderConfig)
        or not isinstance(proof, StoppedProof)
        or not _path_str_ok(proof.state_root)
        or not _container_id_ok(proof.container_id)
        or not _boot_id_ok(proof.boot_id)
        or not _lower_hex(proof.runtime_artifact, 64)
        or type(proof.current_ns) is not int
        or proof.current_ns <= 0
        or type(proof.never_started) is not bool
        or type(timeout_ns) is not int
        or timeout_ns <= 0
    ):
        raise AttestationError("argument-invalid", "recheck-args")

    if proof.runtime_artifact != provider.runtime_sha256:
        raise AttestationError("claim-mismatch", "runtime_artifact")
    live_boot = read_boot_id() if boot_id is None else boot_id
    if not _boot_id_ok(live_boot) or live_boot != proof.boot_id:
        raise AttestationError("claim-mismatch", "boot_id")
    if boot_btime is not None and (type(boot_btime) is not int or boot_btime <= 0):
        raise AttestationError("argument-invalid", "boot-btime")
    if proof.never_started and inspect is None:
        raise AttestationError("never-started-refused", "inspect-missing")

    current_nonce = secrets.token_hex(16)
    req: dict[str, object] = {
        "op": "appraise_current",
        "state_root": proof.state_root,
        "container_id": proof.container_id,
        "current_nonce": current_nonce,
    }
    if not proof.never_started:
        if (
            not _lower_hex(proof.generation, 32)
            or not _lower_hex(proof.init_digest, 64)
            or not _lower_hex(proof.stop_digest, 64)
            or not _lower_hex(proof.subject, 64)
        ):
            raise AttestationError("argument-invalid", "proof-unbound")
        req["generation"] = proof.generation

    start_ns = time.monotonic_ns()
    expires_ns = start_ns + timeout_ns
    reply = _rpc_call(provider, req)
    now_ns = time.monotonic_ns()

    status = reply.get("status")
    key = _load_key(provider.key_file)

    if proof.never_started:
        if status != "never_started":
            detail = (
                status
                if (type(status) is str and _FIXED_DETAIL.fullmatch(status) is not None)
                else "unknown"
            )
            raise AttestationError("status-refused", detail)
        if inspect is None:
            raise AttestationError("never-started-refused", "inspect-missing")
        btime = read_boot_btime() if boot_btime is None else boot_btime
        if type(btime) is not int or btime <= 0:
            raise AttestationError("argument-invalid", "boot-btime")
        _verify_never_started_inspect(
            inspect, container_id=proof.container_id, boot_btime=btime
        )
        _verify_oci_state_dir_absent(proof.state_root, proof.container_id)
        curr_b = _decode_hex_bytes(reply.get("currentness_hex"))
        body = _verify_envelope(
            curr_b,
            key=key,
            expected_fixed={
                "contract": CONTRACT,
                "kind": "currentness",
                "boot_id": live_boot,
                "runtime_artifact": provider.runtime_sha256,
                "state_root": proof.state_root,
                "container_id": proof.container_id,
                "nonce": current_nonce,
                "status": "never_started",
            },
            extra_keys={"daemon_started_before_boot_runs", "observed_ns"},
        )
        if body["daemon_started_before_boot_runs"] is not True:
            raise AttestationError("never-started-refused", "daemon-late")
        new_ns = body["observed_ns"]
        if not proof.current_ns <= new_ns <= now_ns <= expires_ns:
            raise AttestationError("time-order", "recheck-order")
        return StoppedProof(
            generation=None,
            init_digest=None,
            stop_digest=None,
            current_ns=new_ns,
            never_started=True,
            state_root=proof.state_root,
            container_id=proof.container_id,
            subject=None,
            boot_id=live_boot,
            runtime_artifact=provider.runtime_sha256,
        )

    if status != "current":
        detail = (
            status
            if (type(status) is str and _FIXED_DETAIL.fullmatch(status) is not None)
            else "unknown"
        )
        raise AttestationError("status-refused", detail)

    curr_b = _decode_hex_bytes(reply.get("currentness_hex"))
    body = _verify_envelope(
        curr_b,
        key=key,
        expected_fixed={
            "contract": CONTRACT,
            "kind": "currentness",
            "boot_id": live_boot,
            "runtime_artifact": provider.runtime_sha256,
            "state_root": proof.state_root,
            "container_id": proof.container_id,
            "subject": proof.subject,
            "generation": proof.generation,
            "nonce": current_nonce,
            "status": "current",
            "init_receipt": proof.init_digest,
            "stop_receipt": proof.stop_digest,
        },
        extra_keys={"observed_ns"},
    )
    new_ns = body["observed_ns"]
    if not proof.current_ns <= new_ns <= now_ns <= expires_ns:
        raise AttestationError("time-order", "recheck-order")

    return StoppedProof(
        generation=proof.generation,
        init_digest=proof.init_digest,
        stop_digest=proof.stop_digest,
        current_ns=new_ns,
        never_started=False,
        state_root=proof.state_root,
        container_id=proof.container_id,
        subject=proof.subject,
        boot_id=live_boot,
        runtime_artifact=provider.runtime_sha256,
    )

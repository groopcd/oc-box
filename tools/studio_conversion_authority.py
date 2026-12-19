#!/usr/bin/env python3
"""External root guest authority for Studio conversion-approval deployment.

Provisions (or verifies pre-provisioned) isolated Linux network namespaces
owned by PID 1's initial user namespace, seals the reviewed warm SDK tar and
`studio-conversion-deployment-v2` JSON record into root-owned memfds, and
launches `tools/run_studio_external_acceptance.py --ordered-disposable-guest`
with exact `-I -S -B` argv plus a single inherited, kernel-authenticated
(`SOCK_SEQPACKET` + `SCM_RIGHTS` + `SO_PASSCRED` + `SO_PASSPIDFD`) descriptor
handoff.

Stdlib-only so the authority itself can run under `python3 -I -S -B`.
"""

import argparse
import ast
from contextlib import ExitStack, contextmanager, suppress
import ctypes
from dataclasses import dataclass
import errno
import fcntl
import gzip
from hashlib import sha256
from ipaddress import IPv4Interface, IPv4Network
import json
import os
from pathlib import Path
import pwd
import re
import select
import signal
import socket
import stat
import struct
import subprocess
import sys
import tarfile
from threading import active_count, current_thread, main_thread
from time import monotonic


FORMAT = "studio-conversion-deployment-v2"
CASE = "conversion-approve"
ACCOUNT_NAME = "studio-firefox"
STOCK_HOMES = Path("/var/lib/oc-box-studio-fixture")
STOCK_HOME = STOCK_HOMES / ACCOUNT_NAME

APPROVAL_VETH = "ocbstage0"
GUARDIAN_VETH = "ocbguard0"
APPROVAL_IP = "198.18.11.2"
GUARDIAN_IP = "198.18.11.1"
PRIVATE_PREFIXLEN = 30
PRIVATE_NETWORK = "198.18.11.0/30"
UPLINK_NETWORK = "10.0.2.0/24"
UPLINK_GATEWAY = "10.0.2.2"
RESOLVER = "10.0.2.3"

DEFAULT_PYTHON = Path("/usr/bin/python3.13")
IP_PATH = Path("/usr/bin/ip")
NFT_PATH = Path("/usr/sbin/nft")
_CATATONIT_LIBEXEC = "/usr/libexec/catatonit"
_SYSTEM_CATATONIT = (
    "/usr/bin/catatonit",
    "/usr/libexec/podman/catatonit",
    "/usr/lib/podman/catatonit",
    _CATATONIT_LIBEXEC,
)

HANDOFF_FLAG = "--studio-conversion-approval-fd"
HANDOFF_MAGIC = b"SCA2"
HANDOFF_FRAME = struct.Struct("!4s32s16s20s20s32s")
# Linux fcntl UAPI; some Python builds do not export the seal names.
_F_ADD_SEALS = 1033
_F_GET_SEALS = 1034
SEALS = 0x0001 | 0x0002 | 0x0004 | 0x0008  # SEAL, SHRINK, GROW, WRITE
SO_PASSPIDFD = getattr(socket, "SO_PASSPIDFD", 76)
SO_PEERPIDFD = getattr(socket, "SO_PEERPIDFD", 77)
SCM_PIDFD = getattr(socket, "SCM_PIDFD", 4)

NS_GET_USERNS = 0xB701
NS_GET_NSTYPE = 0xB703
CLONE_NEWUSER = 0x10000000
CLONE_NEWNET = 0x40000000
INITIAL_USERNS_INO = 0xEFFFFFFD

RECORD_MAX = 4096
SDK_MAX = 256 * 1024**2
ELF_MAX = 64 * 1024**2
NATIVE_MAX = 512 * 1024**2
IMAGE_MAX = 4096 * 1024**2

_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_UUID_BYTES = re.compile(rb"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\n")
_COMMIT = re.compile(r"[a-f0-9]{40}")
_SHA = re.compile(r"[a-f0-9]{64}")
_MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")
_IFNAME = re.compile(r"[a-zA-Z0-9_-]{1,15}")
_MOUNT_RE = re.compile(rb"^mnt_id:\s*([1-9][0-9]{0,19})$", re.MULTILINE)

_FD = struct.Struct("=i")
_FD_7 = struct.Struct("=7i")
_NL_HEADER = struct.Struct("=IHHII")
_NL_ATTR = struct.Struct("=HH")
_NL_ERR = struct.Struct("=i")

_ENV = {
    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
    "LC_ALL": "C.UTF-8",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_NO_REPLACE_OBJECTS": "1",
    "GIT_OPTIONAL_LOCKS": "0",
}

_LIBC = ctypes.CDLL(None, use_errno=True)


class AuthorityRefused(ValueError):
    """Fixed-category refusal; never expose raw paths, secrets or stderr."""

    def __init__(self, reason="studio-conversion-authority-unverified"):
        super().__init__(reason)


def _require(ok, reason="studio-conversion-authority-unverified"):
    if not ok:
        raise AuthorityRefused(reason)


def _require_root():
    _require(
        sys.platform == "linux"
        and os.uname().machine == "x86_64"
        and os.getuid() == os.geteuid() == 0
        and os.getgid() == os.getegid() == 0,
        "authority-root-required",
    )


def _hex(value, pattern):
    return type(value) is str and pattern.fullmatch(value) is not None


def _file_stamp(info):
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def _identity_stamp(info):
    return info.st_dev, info.st_ino


def _mount_id(fd):
    with open(f"/proc/self/fdinfo/{fd}", "rb") as stream:
        raw = stream.read(4097)
    matches = _MOUNT_RE.findall(raw)
    _require(len(raw) <= 4096 and len(matches) == 1, "authority-mount-unverified")
    return matches[0]


def _strict_json(raw):
    def pairs(items):
        data = {}
        for key, value in items:
            _require(key not in data, "authority-json-duplicate-key")
            data[key] = value
        return data

    def reject_constant(_value):
        raise AuthorityRefused("authority-json-constant")

    text = raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw
    return json.loads(text, object_pairs_hook=pairs, parse_constant=reject_constant)


@dataclass(frozen=True, slots=True, repr=False)
class AccountIdentity:
    name: str
    uid: int
    gid: int

    def __post_init__(self):
        _require(
            self.name == ACCOUNT_NAME
            and type(self.uid) is int
            and type(self.gid) is int
            and 0 < self.uid < 2**32 - 1
            and 0 < self.gid < 2**32 - 1,
            "authority-account-unverified",
        )

    def as_dict(self):
        return {"name": self.name, "uid": self.uid, "gid": self.gid}


@dataclass(frozen=True, slots=True, repr=False)
class LinkTopology:
    approval_index: int
    guardian_index: int
    approval_mac: str
    guardian_mac: str
    uplink: str
    uplink_index: int
    resolver: str = RESOLVER

    def __post_init__(self):
        _require(
            type(self.approval_index) is int
            and self.approval_index > 1
            and type(self.guardian_index) is int
            and self.guardian_index > 1
            and type(self.uplink_index) is int
            and self.uplink_index > 1
            and type(self.approval_mac) is str
            and _MAC.fullmatch(self.approval_mac)
            and type(self.guardian_mac) is str
            and _MAC.fullmatch(self.guardian_mac)
            and self.approval_mac != self.guardian_mac
            and type(self.uplink) is str
            and _IFNAME.fullmatch(self.uplink)
            and self.uplink not in ("lo", GUARDIAN_VETH, APPROVAL_VETH)
            and self.resolver == RESOLVER,
            "authority-link-unverified",
        )

    def as_dict(self):
        return {
            "approval_index": self.approval_index,
            "guardian_index": self.guardian_index,
            "approval_mac": self.approval_mac,
            "guardian_mac": self.guardian_mac,
            "uplink": self.uplink,
            "uplink_index": self.uplink_index,
            "resolver": self.resolver,
        }


@dataclass(frozen=True, slots=True, repr=False)
class ToolDigests:
    interpreter: str
    ip: str
    nft: str
    catatonit: str
    preflight_python: str
    warm_sdk: str

    def __post_init__(self):
        _require(
            all(
                _hex(value, _SHA)
                for value in (
                    self.interpreter,
                    self.ip,
                    self.nft,
                    self.catatonit,
                    self.preflight_python,
                    self.warm_sdk,
                )
            ),
            "authority-tool-digest-unverified",
        )

    def as_dict(self):
        return {
            "interpreter": self.interpreter,
            "ip": self.ip,
            "nft": self.nft,
            "catatonit": self.catatonit,
            "preflight_python": self.preflight_python,
            "warm_sdk": self.warm_sdk,
        }


@dataclass(frozen=True, slots=True, repr=False)
class ArtifactPins:
    stage_reference: str
    base_image: str
    preflight_image: str
    native: str

    def __post_init__(self):
        digests = (self.base_image, self.preflight_image, self.native)
        _require(
            type(self.stage_reference) is str
            and self.stage_reference.startswith("docker.io/library/node@sha256:")
            and _hex(self.stage_reference.split("@sha256:", 1)[1], _SHA)
            and all(_hex(d, _SHA) for d in digests)
            and len(set(digests)) == 3,
            "authority-artifacts-unverified",
        )

    def as_dict(self):
        return {
            "stage_reference": self.stage_reference,
            "base_image": self.base_image,
            "preflight_image": self.preflight_image,
            "native": self.native,
        }


@dataclass(frozen=True, slots=True, repr=False)
class ConversionApprovalInput:
    """Descriptor-only bundle matching run_studio_external_acceptance."""

    record_fd: int
    expected_sha256: str
    namespace_fds: tuple
    sdk_fd: int


@dataclass(frozen=True, slots=True, repr=False)
class AuthorityDeployment:
    approval_input: object
    record: dict
    boot: bytes
    boot_uuid: str
    topology: LinkTopology
    tools: ToolDigests
    artifacts: ArtifactPins


def read_boot_id():
    """Read live /proc/sys/kernel/random/boot_id pinned to procfs."""
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    with ExitStack() as files:
        proc = os.open("/proc", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
        files.callback(os.close, proc)
        fd = os.open("sys/kernel/random/boot_id", flags, dir_fd=proc)
        stream = files.enter_context(os.fdopen(fd, "rb"))
        info = os.fstat(fd)
        raw = stream.read(65)
        _require(
            stat.S_ISREG(info.st_mode)
            and info.st_uid == 0
            and not info.st_mode & 0o022
            and info.st_dev == os.fstat(proc).st_dev
            and _mount_id(fd) == _mount_id(proc)
            and _UUID_BYTES.fullmatch(raw) is not None,
            "authority-boot-id-unverified",
        )
    uuid_str = raw[:-1].decode("ascii")
    return bytes.fromhex(uuid_str.replace("-", "")), uuid_str


def system_catatonit():
    """Select the single root-managed catatonit helper, matching oc_box."""
    seen = {}
    for candidate in _SYSTEM_CATATONIT:
        path = Path(candidate)
        try:
            candidate_info = path.lstat()
        except FileNotFoundError:
            continue
        if candidate == _CATATONIT_LIBEXEC and stat.S_ISDIR(candidate_info.st_mode):
            _require(
                candidate_info.st_uid == 0 and not candidate_info.st_mode & 0o022,
                "authority-catatonit-unverified",
            )
            path /= "catatonit"
        path = path.resolve(strict=True)
        _require(path.is_relative_to("/usr"), "authority-catatonit-unverified")
        for parent in path.parents:
            row = parent.lstat()
            _require(
                stat.S_ISDIR(row.st_mode)
                and row.st_uid == 0
                and not row.st_mode & 0o022,
                "authority-catatonit-unverified",
            )
        row = path.lstat()
        _require(
            stat.S_ISREG(row.st_mode) and row.st_uid == 0,
            "authority-catatonit-unverified",
        )
        seen.setdefault(_file_stamp(row), path)
    _require(len(seen) == 1, "authority-catatonit-unverified")
    return next(iter(seen.values()))


def _require_root_ancestry(path, *, directory=False):
    path = Path(path)
    _require(
        path.is_absolute() and path.resolve(strict=True) == path,
        "authority-path-unverified",
    )
    for part in (path, *path.parents):
        info = part.lstat()
        _require(
            info.st_uid == 0
            and not info.st_mode & 0o7022
            and (
                stat.S_ISDIR(info.st_mode)
                if part != path or directory
                else stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            ),
            "authority-path-unverified",
        )
    return path


def digest_executable(path, *, limit=ELF_MAX):
    """Measure a root-owned ELF binary without executing it."""
    path = _require_root_ancestry(Path(path).resolve(strict=True))
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        stamp = _file_stamp(info)
        _require(
            stat.S_ISREG(info.st_mode)
            and info.st_uid == 0
            and not info.st_mode & 0o7022
            and bool(info.st_mode & 0o111)
            and 4 <= info.st_size <= limit
            and os.pread(fd, 4, 0) == b"\x7fELF",
            "authority-elf-unverified",
        )
        checksum = sha256()
        offset = 0
        while offset < info.st_size:
            chunk = os.pread(fd, min(info.st_size - offset, 1024**2), offset)
            _require(chunk, "authority-elf-unverified")
            checksum.update(chunk)
            offset += len(chunk)
        _require(
            not os.pread(fd, 1, offset)
            and _file_stamp(os.fstat(fd)) == stamp
            and _file_stamp(path.lstat()) == stamp,
            "authority-elf-unverified",
        )
        return checksum.hexdigest()
    finally:
        os.close(fd)


def digest_artifact(path, *, limit, native_elf=False):
    """Measure a root-owned regular artifact file."""
    path = _require_root_ancestry(Path(path))
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        stamp = _file_stamp(info)
        _require(
            stat.S_ISREG(info.st_mode)
            and info.st_uid == 0
            and not info.st_mode & 0o7022
            and 0 < info.st_size <= limit,
            "authority-artifact-unverified",
        )
        if native_elf:
            header = os.pread(fd, 64, 0)
            _require(
                len(header) == 64
                and header[:7] == b"\x7fELF\x02\x01\x01"
                and struct.unpack_from("<HHI", header, 16) in ((2, 62, 1), (3, 62, 1)),
                "authority-native-elf-unverified",
            )
        checksum = sha256()
        offset = 0
        while offset < info.st_size:
            chunk = os.pread(fd, min(info.st_size - offset, 1024**2), offset)
            _require(chunk, "authority-artifact-unverified")
            checksum.update(chunk)
            offset += len(chunk)
        _require(
            not os.pread(fd, 1, offset)
            and _file_stamp(os.fstat(fd)) == stamp
            and _file_stamp(path.lstat()) == stamp,
            "authority-artifact-unverified",
        )
        return checksum.hexdigest()
    finally:
        os.close(fd)


def measure_account(name=ACCOUNT_NAME):
    """Measure the fixed guest account and confirm its real local runtime."""
    _require(name == ACCOUNT_NAME, "authority-account-unverified")
    account = pwd.getpwnam(name)
    _require(
        0 < account.pw_uid < 2**32 - 1
        and 0 < account.pw_gid < 2**32 - 1
        and pwd.getpwuid(account.pw_uid) == account
        and account.pw_dir == str(STOCK_HOME),
        "authority-account-unverified",
    )
    runtime = Path("/run/user") / str(account.pw_uid)
    for directory in (STOCK_HOME, runtime):
        info = directory.lstat()
        _require(
            directory.resolve(strict=True) == directory
            and stat.S_ISDIR(info.st_mode)
            and info.st_uid == account.pw_uid
            and stat.S_IMODE(info.st_mode) == 0o700,
            "authority-account-unverified",
        )
    bus = (runtime / "bus").lstat()
    _require(
        stat.S_ISSOCK(bus.st_mode) and bus.st_uid == account.pw_uid,
        "authority-account-unverified",
    )
    return AccountIdentity(name, account.pw_uid, account.pw_gid)


def _read_source_bytes(source, relative, *, git_commit=None):
    source = Path(source)
    path = source / relative
    data = path.read_bytes()
    if git_commit is not None:
        _require(_hex(git_commit, _COMMIT), "authority-source-commit-unverified")
        head = (
            subprocess.run(
                [
                    "/usr/bin/git",
                    "-C",
                    str(source),
                    "rev-parse",
                    "--verify",
                    "HEAD^{commit}",
                ],
                env=_ENV,
                cwd="/",
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=15,
                check=True,
            )
            .stdout.decode("ascii")
            .strip()
        )
        _require(head == git_commit, "authority-source-commit-unverified")
        blob = subprocess.run(
            ["/usr/bin/git", "-C", str(source), "show", f"HEAD:{relative}"],
            env=_ENV,
            cwd="/",
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=15,
            check=True,
        ).stdout
        _require(data == blob, "authority-source-file-unverified")
    return data


def _extract_assignments(code, names):
    values = {}
    for node in ast.parse(code).body:
        if type(node) is ast.Assign:
            for target in node.targets:
                if type(target) is ast.Name and target.id in names:
                    _require(target.id not in values, "authority-ast-duplicate")
                    values[target.id] = node.value
    _require(values.keys() == set(names), "authority-ast-missing")
    return values


def stage_reference_from_source(source, *, git_commit=None):
    """Extract STAGE_IMAGES['x86_64'] from candidate source without executing it."""
    code = _read_source_bytes(
        source, "src/oc_box/native_preflight.py", git_commit=git_commit
    )
    values = _extract_assignments(code, ("_IMAGE_REPOSITORY", "STAGE_IMAGES"))
    repository = ast.literal_eval(values["_IMAGE_REPOSITORY"])
    images = values["STAGE_IMAGES"]
    _require(type(images) is ast.Dict, "authority-stage-ref-unverified")
    matches = [
        value
        for key, value in zip(images.keys, images.values, strict=True)
        if type(key) is ast.Constant and key.value == "x86_64"
    ]
    _require(len(matches) == 1, "authority-stage-ref-unverified")
    entry = matches[0]
    _require(
        type(entry) is ast.BinOp
        and type(entry.op) is ast.Add
        and type(entry.left) is ast.Name
        and entry.left.id == "_IMAGE_REPOSITORY",
        "authority-stage-ref-unverified",
    )
    reference = repository + ast.literal_eval(entry.right)
    _require(
        type(reference) is str
        and reference.startswith("docker.io/library/node@sha256:")
        and _hex(reference.split("@sha256:", 1)[1], _SHA),
        "authority-stage-ref-unverified",
    )
    return reference


def sdk_policy_sha256_from_source(source, *, git_commit=None):
    """Compute canonical conversion_case_provision.sdk_policy_sha256() via AST."""
    sync_code = _read_source_bytes(
        source, "src/oc_box/sync_config.py", git_commit=git_commit
    )
    setup_code = _read_source_bytes(
        source,
        "tools/studio_installed_fixture/workspace_setup.py",
        git_commit=git_commit,
    )
    sync_vals = _extract_assignments(
        sync_code, ("V2_PLUGIN_PACKAGE", "SDK_PATCH_RANGES")
    )
    setup_vals = _extract_assignments(setup_code, ("_VERSION",))
    package = ast.literal_eval(sync_vals["V2_PLUGIN_PACKAGE"])
    ranges = ast.literal_eval(sync_vals["SDK_PATCH_RANGES"])
    version = ast.literal_eval(setup_vals["_VERSION"])
    _require(
        type(package) is str
        and bool(package)
        and type(version) is str
        and re.fullmatch(r"2\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?", version) is not None
        and type(ranges) is tuple
        and len(ranges) > 0,
        "authority-sdk-policy-unverified",
    )
    fixes = {}
    for name, affected, fixed in ranges:
        _require(
            type(name) is str
            and type(affected) is tuple
            and type(fixed) is tuple
            and all(type(n) is int and n >= 0 for n in (*affected, *fixed)),
            "authority-sdk-policy-unverified",
        )
        floor = ".".join(map(str, affected))
        pin = ".".join(map(str, fixed))
        fixes[f"{name}@>={floor} <={pin}"] = pin
    overrides = {f"{package}@{version}": fixes}
    return sha256(
        json.dumps(overrides, sort_keys=True, separators=(",", ":")).encode("ascii")
    ).hexdigest()


def _normalize_oci_member(name):
    cleaned = name.lstrip("/")
    parts = [part for part in cleaned.split("/") if part and part != "."]
    _require(".." not in parts, "authority-oci-path-unverified")
    return "/".join(parts)


def _resolve_oci_symlink(current, target):
    if target.startswith("/"):
        base = []
    else:
        base = current.split("/")[:-1]
    for part in target.split("/"):
        if not part or part == ".":
            continue
        if part == "..":
            if base:
                base.pop()
        else:
            base.append(part)
    return "/".join(base)


def measure_preflight_python_from_oci(archive_path, *, target="usr/bin/python3"):
    """Measure the stage image's /usr/bin/python3 ELF SHA-256 without extracting."""
    path = Path(archive_path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(fd)
        _require(
            stat.S_ISREG(info.st_mode) and 0 < info.st_size <= IMAGE_MAX,
            "authority-oci-unverified",
        )
        with tarfile.open(fileobj=source, mode="r:") as archive:
            members = {}
            for member in archive:
                _require(
                    len(members) < 64
                    and member.name not in members
                    and not member.pax_headers
                    and not member.issparse(),
                    "authority-oci-unverified",
                )
                members[member.name] = member

            def load_meta(name, expected_digest=None):
                member = members.get(name)
                _require(
                    member is not None
                    and member.isfile()
                    and 0 < member.size <= 64 * 1024,
                    "authority-oci-unverified",
                )
                with archive.extractfile(member) as handle:
                    raw = handle.read(member.size + 1)
                _require(
                    len(raw) == member.size
                    and (
                        expected_digest is None
                        or sha256(raw).hexdigest() == expected_digest
                    ),
                    "authority-oci-unverified",
                )
                return _strict_json(raw)

            _require(
                load_meta("oci-layout") == {"imageLayoutVersion": "1.0.0"},
                "authority-oci-unverified",
            )
            index = load_meta("index.json")
            _require(
                index.get("schemaVersion") == 2
                and len(index.get("manifests", ())) == 1,
                "authority-oci-unverified",
            )
            manifest_desc = index["manifests"][0]
            manifest_digest = manifest_desc["digest"]
            _require(
                re.fullmatch(r"sha256:[a-f0-9]{64}", manifest_digest) is not None,
                "authority-oci-unverified",
            )
            manifest = load_meta(
                "blobs/sha256/" + manifest_digest[7:], manifest_digest[7:]
            )
            config_digest = manifest["config"]["digest"]
            _require(
                re.fullmatch(r"sha256:[a-f0-9]{64}", config_digest) is not None,
                "authority-oci-unverified",
            )
            config = load_meta("blobs/sha256/" + config_digest[7:], config_digest[7:])
            _require(
                config.get("architecture") == "amd64" and config.get("os") == "linux",
                "authority-oci-unverified",
            )
            layers = manifest.get("layers", [])
            _require(
                type(layers) is list and 0 < len(layers) <= 32,
                "authority-oci-unverified",
            )

            tree = {}
            layer_blobs = []
            for layer_index, desc in enumerate(layers):
                digest_field = desc["digest"]
                _require(
                    re.fullmatch(r"sha256:[a-f0-9]{64}", digest_field) is not None,
                    "authority-oci-unverified",
                )
                blob_hex = digest_field[7:]
                blob_member = members["blobs/sha256/" + blob_hex]
                _require(
                    blob_member.isfile() and blob_member.size == desc["size"],
                    "authority-oci-unverified",
                )
                media = desc["mediaType"]
                compressed = media in (
                    "application/vnd.oci.image.layer.v1.tar+gzip",
                    "application/vnd.docker.image.rootfs.diff.tar.gzip",
                )
                _require(
                    compressed or media == "application/vnd.oci.image.layer.v1.tar",
                    "authority-oci-unverified",
                )
                # Verify blob SHA-256 before scanning layer tar
                with archive.extractfile(blob_member) as blob_stream:
                    hasher = sha256()
                    remaining = blob_member.size
                    while remaining:
                        chunk = blob_stream.read(min(remaining, 1024**2))
                        _require(chunk, "authority-oci-unverified")
                        hasher.update(chunk)
                        remaining -= len(chunk)
                    _require(
                        not blob_stream.read(1) and hasher.hexdigest() == blob_hex,
                        "authority-oci-unverified",
                    )
                layer_blobs.append((blob_member, compressed))
                with archive.extractfile(blob_member) as blob_stream:
                    stream = (
                        gzip.GzipFile(fileobj=blob_stream)
                        if compressed
                        else blob_stream
                    )
                    with tarfile.open(fileobj=stream, mode="r|") as layer_tar:
                        for entry in layer_tar:
                            rel = _normalize_oci_member(entry.name)
                            if not rel:
                                continue
                            parent, _, leaf = rel.rpartition("/")
                            if leaf == ".wh..wh..opq":
                                prefix = parent + "/" if parent else ""
                                for existing in list(tree):
                                    if not prefix or existing.startswith(prefix):
                                        del tree[existing]
                                continue
                            if leaf.startswith(".wh."):
                                victim = f"{parent}/{leaf[4:]}" if parent else leaf[4:]
                                victim_prefix = victim + "/"
                                for existing in list(tree):
                                    if existing == victim or existing.startswith(
                                        victim_prefix
                                    ):
                                        del tree[existing]
                                continue
                            if entry.isdir():
                                tree[rel] = ("dir", None, None)
                            elif entry.issym():
                                tree[rel] = ("symlink", entry.linkname, None)
                            elif entry.islnk():
                                link_target = _normalize_oci_member(entry.linkname)
                                if link_target in tree:
                                    tree[rel] = tree[link_target]
                            elif entry.isfile():
                                tree[rel] = ("reg", layer_index, entry.name)
                            else:
                                tree[rel] = ("other", None, None)

            current = _normalize_oci_member(target)
            for _ in range(16):
                node = tree.get(current)
                _require(node is not None, "authority-oci-python-missing")
                if node[0] == "symlink":
                    current = _resolve_oci_symlink(current, node[1])
                    continue
                if node[0] == "reg":
                    _, win_layer, win_name = node
                    blob_member, compressed = layer_blobs[win_layer]
                    with archive.extractfile(blob_member) as blob_stream:
                        stream = (
                            gzip.GzipFile(fileobj=blob_stream)
                            if compressed
                            else blob_stream
                        )
                        with tarfile.open(fileobj=stream, mode="r|") as layer_tar:
                            for entry in layer_tar:
                                if entry.name == win_name and entry.isfile():
                                    _require(
                                        4 <= entry.size <= ELF_MAX,
                                        "authority-oci-python-unverified",
                                    )
                                    extracted = layer_tar.extractfile(entry)
                                    _require(
                                        extracted is not None,
                                        "authority-oci-python-unverified",
                                    )
                                    magic = extracted.read(4)
                                    _require(
                                        magic == b"\x7fELF",
                                        "authority-oci-python-unverified",
                                    )
                                    hasher = sha256(magic)
                                    total = 4
                                    while chunk := extracted.read(1024**2):
                                        hasher.update(chunk)
                                        total += len(chunk)
                                        _require(
                                            total <= ELF_MAX,
                                            "authority-oci-python-unverified",
                                        )
                                    _require(
                                        total == entry.size,
                                        "authority-oci-python-unverified",
                                    )
                                    return hasher.hexdigest()
                raise AuthorityRefused("authority-oci-python-unverified")
            raise AuthorityRefused("authority-oci-python-symlink-loop")


def seal_memfd_bytes(files, name, data, *, readonly=True, max_size=RECORD_MAX):
    """Create a root-owned, mode 0400, fully sealed (and optionally O_RDONLY) memfd."""
    _require_root()
    _require(
        type(data) is bytes and 0 < len(data) <= max_size,
        "authority-memfd-size-unverified",
    )
    raw_fd = os.memfd_create(name, os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        os.fchmod(raw_fd, 0o400)
        view = memoryview(data)
        written = 0
        while written < len(data):
            count = os.write(raw_fd, view[written:])
            _require(count > 0, "authority-memfd-write-failed")
            written += count
        _require(os.fstat(raw_fd).st_size == len(data), "authority-memfd-write-failed")
        fcntl.fcntl(raw_fd, _F_ADD_SEALS, SEALS)
        _require(
            fcntl.fcntl(raw_fd, _F_GET_SEALS) == SEALS,
            "authority-memfd-seal-failed",
        )
        digest = sha256(data).hexdigest()
        if not readonly:
            _require(not os.get_inheritable(raw_fd), "authority-memfd-cloexec-failed")
            files.callback(os.close, raw_fd)
            return raw_fd, digest
        ro_fd = os.open(f"/proc/self/fd/{raw_fd}", os.O_RDONLY | os.O_CLOEXEC)
    except BaseException:
        os.close(raw_fd)
        raise
    os.close(raw_fd)
    try:
        info = os.fstat(ro_fd)
        _require(
            stat.S_ISREG(info.st_mode)
            and info.st_uid == 0
            and not info.st_mode & 0o7022
            and info.st_size == len(data)
            and fcntl.fcntl(ro_fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY
            and fcntl.fcntl(ro_fd, _F_GET_SEALS) == SEALS
            and not os.get_inheritable(ro_fd),
            "authority-memfd-readonly-unverified",
        )
        files.callback(os.close, ro_fd)
        return ro_fd, digest
    except BaseException:
        os.close(ro_fd)
        raise


def seal_warm_sdk(files, archive_path):
    """Stream a reviewed root-owned warm SDK tar into an O_RDONLY fully sealed memfd."""
    _require_root()
    path = _require_root_ancestry(Path(archive_path))
    src_fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    raw_fd = None
    ro_fd = None
    try:
        info = os.fstat(src_fd)
        stamp = _file_stamp(info)
        _require(
            stat.S_ISREG(info.st_mode)
            and info.st_uid == 0
            and not info.st_mode & 0o7022
            and 0 < info.st_size <= SDK_MAX,
            "authority-sdk-source-unverified",
        )
        raw_fd = os.memfd_create(
            "studio-conversion-warm-sdk", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
        )
        os.fchmod(raw_fd, 0o400)
        checksum = sha256()
        offset = 0
        while offset < info.st_size:
            chunk = os.pread(src_fd, min(info.st_size - offset, 1024**2), offset)
            _require(chunk, "authority-sdk-read-failed")
            checksum.update(chunk)
            view = memoryview(chunk)
            sent = 0
            while sent < len(chunk):
                count = os.write(raw_fd, view[sent:])
                _require(count > 0, "authority-sdk-write-failed")
                sent += count
            offset += len(chunk)
        _require(
            not os.pread(src_fd, 1, offset)
            and _file_stamp(os.fstat(src_fd)) == stamp
            and _file_stamp(path.lstat()) == stamp
            and os.fstat(raw_fd).st_size == info.st_size,
            "authority-sdk-source-changed",
        )
        fcntl.fcntl(raw_fd, _F_ADD_SEALS, SEALS)
        _require(
            fcntl.fcntl(raw_fd, _F_GET_SEALS) == SEALS,
            "authority-sdk-seal-failed",
        )
        ro_fd = os.open(f"/proc/self/fd/{raw_fd}", os.O_RDONLY | os.O_CLOEXEC)
        ro_info = os.fstat(ro_fd)
        _require(
            stat.S_ISREG(ro_info.st_mode)
            and ro_info.st_uid == 0
            and not ro_info.st_mode & 0o7022
            and ro_info.st_size == info.st_size
            and fcntl.fcntl(ro_fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY
            and fcntl.fcntl(ro_fd, _F_GET_SEALS) == SEALS
            and not os.get_inheritable(ro_fd),
            "authority-sdk-readonly-unverified",
        )
        os.close(raw_fd)
        raw_fd = None
        os.close(src_fd)
        src_fd = None
        files.callback(os.close, ro_fd)
        return ro_fd, checksum.hexdigest()
    except BaseException:
        if ro_fd is not None:
            with suppress(OSError):
                os.close(ro_fd)
        if raw_fd is not None:
            with suppress(OSError):
                os.close(raw_fd)
        if src_fd is not None:
            with suppress(OSError):
                os.close(src_fd)
        raise


def build_deployment_record(
    *,
    boot,
    source_commit,
    runner_commit,
    account,
    namespace_fds,
    link,
    tools,
    sdk_policy_sha256,
    artifacts,
):
    """Build the exact studio-conversion-deployment-v2 JSON record."""
    _require(
        type(boot) is bytes
        and len(boot) == 16
        and _hex(source_commit, _COMMIT)
        and _hex(runner_commit, _COMMIT)
        and type(account) is AccountIdentity
        and type(namespace_fds) is tuple
        and len(namespace_fds) == 5
        and all(
            type(fd) is int and fd >= 3 and not os.get_inheritable(fd)
            for fd in namespace_fds
        )
        and len(set(namespace_fds)) == 5
        and type(link) is LinkTopology
        and type(tools) is ToolDigests
        and _hex(sdk_policy_sha256, _SHA)
        and type(artifacts) is ArtifactPins,
        "authority-record-inputs-unverified",
    )
    ns_pairs = []
    seen = set()
    for fd in namespace_fds:
        info = os.fstat(fd)
        pair = (info.st_dev, info.st_ino)
        _require(pair not in seen, "authority-namespace-alias")
        seen.add(pair)
        ns_pairs.append([info.st_dev, info.st_ino])
    return {
        "format": FORMAT,
        "case": CASE,
        "account": account.as_dict(),
        "boot": boot.hex(),
        "source": source_commit,
        "runner": runner_commit,
        "namespaces": ns_pairs,
        "link": link.as_dict(),
        "sha256": tools.as_dict(),
        "sdk_policy_sha256": sdk_policy_sha256,
        "artifacts": artifacts.as_dict(),
    }


def seal_deployment_record(files, record):
    """Serialize and seal studio-conversion-deployment-v2 JSON into a root memfd."""
    raw = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("ascii")
    _require(0 < len(raw) <= RECORD_MAX, "authority-record-size-unverified")
    return seal_memfd_bytes(
        files,
        "studio-conversion-deployment-v2",
        raw,
        readonly=True,
        max_size=RECORD_MAX,
    )


def build_approval_deployment(
    files,
    *,
    boot,
    boot_uuid,
    source_commit,
    runner_commit,
    account,
    namespace_fds,
    link,
    tools,
    sdk_policy_sha256,
    artifacts,
    sdk_fd,
    input_type=ConversionApprovalInput,
):
    """Seal record_fd, verify distinctness across all 7 FDs, and build bundle."""
    _require(
        type(sdk_fd) is int
        and sdk_fd >= 3
        and not os.get_inheritable(sdk_fd)
        and sdk_fd not in namespace_fds,
        "authority-sdk-fd-unverified",
    )
    sdk_info = os.fstat(sdk_fd)
    _require(
        stat.S_ISREG(sdk_info.st_mode)
        and sdk_info.st_uid == 0
        and not sdk_info.st_mode & 0o7022
        and fcntl.fcntl(sdk_fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY
        and fcntl.fcntl(sdk_fd, _F_GET_SEALS) == SEALS,
        "authority-sdk-fd-unverified",
    )
    record = build_deployment_record(
        boot=boot,
        source_commit=source_commit,
        runner_commit=runner_commit,
        account=account,
        namespace_fds=namespace_fds,
        link=link,
        tools=tools,
        sdk_policy_sha256=sdk_policy_sha256,
        artifacts=artifacts,
    )
    record_fd, expected_sha256 = seal_deployment_record(files, record)
    all_fds = (record_fd, sdk_fd, *namespace_fds)
    _require(
        len(set(all_fds)) == 7
        and len({_identity_stamp(os.fstat(fd)) for fd in all_fds}) == 7,
        "authority-descriptor-alias",
    )
    approval_input = input_type(record_fd, expected_sha256, namespace_fds, sdk_fd)
    return AuthorityDeployment(
        approval_input=approval_input,
        record=record,
        boot=boot,
        boot_uuid=boot_uuid,
        topology=link,
        tools=tools,
        artifacts=artifacts,
    )


# ---------------------------------------------------------------------------
# Network namespace provisioning and readback verification
# ---------------------------------------------------------------------------


def _run_tool(executable, args, *, limit=128 * 1024, timeout=15.0):
    completed = subprocess.run(
        [str(executable), *args],
        env=_ENV,
        cwd="/",
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=timeout,
        check=False,
    )
    _require(
        completed.returncode == 0 and len(completed.stdout) <= limit,
        "authority-tool-command-failed",
    )
    return completed.stdout


def _ip_json(ip_path, *args):
    raw = _run_tool(ip_path, ("-j", "-d", *args))
    rows = _strict_json(raw)
    _require(
        type(rows) is list
        and len(rows) <= 64
        and all(type(row) is dict for row in rows),
        "authority-ip-json-unverified",
    )
    return rows


def _write_sysctl(field, value):
    with open("/proc/sys/net/" + field, "wb") as target:
        encoded = value.encode("ascii")
        _require(target.write(encoded) == len(encoded), "authority-sysctl-failed")


def _read_sysctl(field, expected=b"0\n"):
    with open("/proc/sys/net/" + field, "rb") as source:
        _require(source.read(16) == expected, "authority-sysctl-unverified")


def _check_no_forward():
    _read_sysctl("ipv4/ip_forward", b"0\n")
    _read_sysctl("ipv6/conf/all/forwarding", b"0\n")


def _setns_net(fd):
    if _LIBC.setns(fd, CLONE_NEWNET):
        raise OSError(ctypes.get_errno(), "setns(CLONE_NEWNET) failed")


def _reap_child(pid, timeout=15.0):
    deadline = monotonic() + timeout
    while monotonic() < deadline:
        found, status = os.waitpid(pid, os.WNOHANG)
        if found == pid:
            return status
        select.select([], [], [], min(0.01, max(0.0, deadline - monotonic())))
    with suppress(OSError):
        os.kill(pid, signal.SIGKILL)
    with suppress(OSError):
        os.waitpid(pid, 0)
    raise AuthorityRefused("authority-helper-timeout")


def _run_in_netns(net_fd, action, *, timeout=15.0, max_output=256 * 1024):
    """Execute action() in a direct child joined to net_fd and return JSON result."""
    _require(
        active_count() == 1 and current_thread() is main_thread(),
        "authority-single-thread-required",
    )
    r_fd, w_fd = os.pipe2(os.O_CLOEXEC)
    pid = os.fork()
    if pid == 0:
        try:
            os.close(r_fd)
            _setns_net(net_fd)
            result = action()
            payload = json.dumps(result, separators=(",", ":")).encode("utf-8")
            view = memoryview(payload)
            written = 0
            while written < len(payload):
                written += os.write(w_fd, view[written:])
            os.close(w_fd)
            os._exit(0)
        except BaseException:
            os._exit(1)
    os.close(w_fd)
    chunks = bytearray()
    try:
        os.set_blocking(r_fd, False)
        poller = select.poll()
        poller.register(r_fd, select.POLLIN)
        deadline = monotonic() + timeout
        while True:
            remaining = deadline - monotonic()
            _require(remaining > 0, "authority-netns-timeout")
            events = poller.poll(int(remaining * 1000) + 1)
            if not events:
                continue
            try:
                part = os.read(r_fd, min(65536, max_output + 1 - len(chunks)))
            except BlockingIOError:
                continue
            if not part:
                break
            chunks.extend(part)
            _require(len(chunks) <= max_output, "authority-netns-output-too-large")
    finally:
        os.close(r_fd)
        status = _reap_child(pid, timeout=timeout)
    _require(
        os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0,
        "authority-netns-action-failed",
    )
    return _strict_json(bytes(chunks)) if chunks else None


def _create_isolated_netns(files, userns_fd):
    """Create a fresh anonymous CLONE_NEWNET namespace owned by PID 1's userns."""
    _require(
        active_count() == 1 and current_thread() is main_thread(),
        "authority-single-thread-required",
    )
    parent_sock, child_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with parent_sock, child_sock:
        pid = os.fork()
        if pid == 0:
            try:
                parent_sock.close()
                if _LIBC.unshare(CLONE_NEWNET):
                    os._exit(1)
                ns_fd = os.open("/proc/thread-self/ns/net", os.O_RDONLY | os.O_CLOEXEC)
                try:
                    child_sock.sendmsg(
                        [b"N"],
                        [(socket.SOL_SOCKET, socket.SCM_RIGHTS, _FD.pack(ns_fd))],
                    )
                finally:
                    os.close(ns_fd)
                os._exit(0)
            except BaseException:
                os._exit(1)
        child_sock.close()
        parent_sock.settimeout(10.0)
        data, anc, flags, _ = parent_sock.recvmsg(
            16, socket.CMSG_SPACE(_FD.size) + 64, socket.MSG_CMSG_CLOEXEC
        )
        received = []
        for level, kind, value in anc:
            if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
                for (fd,) in _FD.iter_unpack(value):
                    os.set_inheritable(fd, False)
                    received.append(fd)
        status = _reap_child(pid, timeout=10.0)
        try:
            _require(
                os.WIFEXITED(status)
                and os.WEXITSTATUS(status) == 0
                and data == b"N"
                and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
                and len(received) == 1,
                "authority-netns-create-failed",
            )
            ns_fd = received[0]
            _require(
                fcntl.ioctl(ns_fd, NS_GET_NSTYPE) == CLONE_NEWNET,
                "authority-netns-type-unverified",
            )
            owner_fd = fcntl.ioctl(ns_fd, NS_GET_USERNS)
            try:
                _require(
                    os.path.samestat(os.fstat(owner_fd), os.fstat(userns_fd)),
                    "authority-netns-owner-unverified",
                )
            finally:
                os.close(owner_fd)
            files.callback(os.close, ns_fd)
            return ns_fd
        except BaseException:
            for fd in received:
                with suppress(OSError):
                    os.close(fd)
            raise


@contextmanager
def _held_netns_pid(net_fd, *, timeout=10.0):
    """Hold an idle child inside net_fd so `ip link ... netns <pid>` can target it."""
    _require(
        active_count() == 1 and current_thread() is main_thread(),
        "authority-single-thread-required",
    )
    ready_r, ready_w = os.pipe2(os.O_CLOEXEC)
    stop_r, stop_w = os.pipe2(os.O_CLOEXEC)
    pid = os.fork()
    if pid == 0:
        try:
            os.close(ready_r)
            os.close(stop_w)
            _setns_net(net_fd)
            os.write(ready_w, b"R")
            os.close(ready_w)
            os.read(stop_r, 1)
            os.close(stop_r)
            os._exit(0)
        except BaseException:
            os._exit(1)
    os.close(ready_w)
    os.close(stop_r)
    try:
        _require(
            select.select([ready_r], [], [], timeout)[0] == [ready_r]
            and os.read(ready_r, 1) == b"R",
            "authority-netns-holder-failed",
        )
        os.close(ready_r)
        ready_r = None
        yield pid
    finally:
        if ready_r is not None:
            with suppress(OSError):
                os.close(ready_r)
        with suppress(OSError):
            os.close(stop_w)
        status = _reap_child(pid, timeout=timeout)
        _require(
            os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0,
            "authority-netns-holder-exit-failed",
        )


def _netlink_get_nsid(peer_fd):
    """Read-only RTM_GETNSID against peer_fd; returns non-negative int or -1."""
    with socket.socket(
        socket.AF_NETLINK, socket.SOCK_RAW | socket.SOCK_NONBLOCK, socket.NETLINK_ROUTE
    ) as wire:
        wire.bind((0, 0))
        pid, groups = wire.getsockname()
        _require(pid > 0 and groups == 0, "authority-netlink-bind-failed")
        seq = int.from_bytes(os.urandom(4), "little") or 1
        # RTM_GETNSID (90), NLM_F_REQUEST (1), rtgenmsg (4 bytes), NETNSA_FD (3)
        packet = (
            _NL_HEADER.pack(28, 90, 1, seq, pid)
            + bytes(4)
            + _NL_ATTR.pack(8, 3)
            + _FD.pack(peer_fd)
        )
        _require(wire.sendto(packet, (0, 0)) == len(packet), "authority-netlink-send")
        _require(bool(select.select([wire], [], [], 5.0)[0]), "authority-netlink-wait")
        raw, anc, flags, source = wire.recvmsg(256, 0, socket.MSG_DONTWAIT)
        _require(
            source == (0, 0) and not anc and not flags,
            "authority-netlink-recv",
        )
        length, message, msg_flags, returned, nl_pid = _NL_HEADER.unpack_from(raw)
        _require(
            length == len(raw)
            and length >= 20
            and message == 88  # RTM_NEWNSID
            and msg_flags == 0
            and returned == seq
            and nl_pid == pid
            and raw[16:20] == b"\0" * 4,
            "authority-netlink-nsid-reply",
        )
        offset = 20
        identity = None
        while offset < length:
            size, kind = _NL_ATTR.unpack_from(raw, offset)
            _require(size == 8 and offset + size <= length, "authority-netlink-attr")
            (val,) = _FD.unpack_from(raw, offset + 4)
            _require(kind == 1 and identity is None, "authority-netlink-attr")
            identity = val
            offset += size
        _require(identity is not None, "authority-netlink-nsid-missing")
        return identity


def _ensure_netns_id(peer_fd, preferred=-1):
    """Ensure current netns has an assigned non-negative NSID for peer_fd."""
    existing = _netlink_get_nsid(peer_fd)
    if existing >= 0:
        return existing
    with socket.socket(
        socket.AF_NETLINK, socket.SOCK_RAW | socket.SOCK_NONBLOCK, socket.NETLINK_ROUTE
    ) as wire:
        wire.bind((0, 0))
        pid, groups = wire.getsockname()
        _require(pid > 0 and groups == 0, "authority-netlink-bind-failed")
        seq = int.from_bytes(os.urandom(4), "little") or 1
        # RTM_NEWNSID (88), NLM_F_REQUEST|NLM_F_ACK (5), NETNSA_NSID (1), NETNSA_FD (3)
        packet = (
            _NL_HEADER.pack(36, 88, 5, seq, pid)
            + bytes(4)
            + _NL_ATTR.pack(8, 1)
            + _FD.pack(preferred)
            + _NL_ATTR.pack(8, 3)
            + _FD.pack(peer_fd)
        )
        _require(wire.sendto(packet, (0, 0)) == len(packet), "authority-netlink-send")
        _require(bool(select.select([wire], [], [], 5.0)[0]), "authority-netlink-wait")
        raw, anc, flags, source = wire.recvmsg(256, 0, socket.MSG_DONTWAIT)
        _require(
            source == (0, 0) and not anc and not flags and len(raw) >= 20,
            "authority-netlink-ack",
        )
        _, message, _, returned, nl_pid = _NL_HEADER.unpack_from(raw)
        _require(
            message == 2 and returned == seq and nl_pid == pid,  # NLMSG_ERROR
            "authority-netlink-ack",
        )
        (err,) = _NL_ERR.unpack_from(raw, 16)
        _require(err in (0, -errno.EEXIST), "authority-netlink-newnsid-failed")
    assigned = _netlink_get_nsid(peer_fd)
    _require(assigned >= 0, "authority-netlink-nsid-unassigned")
    return assigned


def open_initial_namespaces(files):
    """Open and verify PID 1's initial network and user namespaces."""
    _require_root()
    init_net = os.open("/proc/1/ns/net", os.O_RDONLY | os.O_CLOEXEC)
    files.callback(os.close, init_net)
    userns = os.open("/proc/1/ns/user", os.O_RDONLY | os.O_CLOEXEC)
    files.callback(os.close, userns)
    _require(
        fcntl.ioctl(init_net, NS_GET_NSTYPE) == CLONE_NEWNET
        and fcntl.ioctl(userns, NS_GET_NSTYPE) == CLONE_NEWUSER
        and os.fstat(userns).st_ino == INITIAL_USERNS_INO
        and os.path.samestat(os.fstat(userns), os.stat("/proc/thread-self/ns/user"))
        and os.path.samestat(os.fstat(init_net), os.stat("/proc/thread-self/ns/net")),
        "authority-initial-namespaces-unverified",
    )
    return init_net, userns


def _check_rules(ip_path):
    for family, tables in (
        ("-4", ((0, "local"), (32766, "main"), (32767, "default"))),
        ("-6", ((0, "local"), (32766, "main"))),
    ):
        _require(
            _ip_json(ip_path, family, "rule", "show")
            == [
                dict(priority=number, src="all", table=table, protocol="kernel")
                for number, table in tables
            ],
            "authority-rules-unverified",
        )


def _check_veth_address(ip_path, interface, expected_ip):
    rows = _ip_json(ip_path, "-4", "address", "show", "dev", interface)
    _require(len(rows) == 1 and rows[0]["ifname"] == interface, "authority-addr")
    addrs = rows[0]["addr_info"]
    _require(len(addrs) == 1, "authority-addr")
    row = addrs[0]
    _require(
        row["family"] == "inet"
        and row["local"] == expected_ip
        and row["prefixlen"] == PRIVATE_PREFIXLEN
        and row["scope"] == "global"
        and not any(
            row.get(flag)
            for flag in ("tentative", "deprecated", "temporary", "dadfailed")
        )
        and row["valid_life_time"] == row["preferred_life_time"] == 0xFFFFFFFF,
        "authority-addr",
    )
    _require(
        not any(
            rec.get("addr_info")
            for rec in _ip_json(ip_path, "-6", "address", "show", "dev", interface)
        ),
        "authority-ipv6-present",
    )


def _check_permanent_arp(ip_path, interface, peer_ip, peer_mac):
    rows = _ip_json(ip_path, "-4", "neigh", "show", "dev", interface)
    _require(len(rows) == 1, "authority-arp-unverified")
    row = rows[0]
    _require(
        row["dst"] == peer_ip
        and row["lladdr"] == peer_mac
        and row["state"] == ["PERMANENT"]
        and not row.get("proxy"),
        "authority-arp-unverified",
    )


def _check_veth_link(row):
    _require(
        type(row.get("ifindex")) is int
        and row["ifindex"] > 1
        and type(row.get("link_index")) is int
        and row["link_index"] > 1
        and type(row.get("address")) is str
        and _MAC.fullmatch(row["address"]) is not None
        and type(row.get("link_netnsid")) is int
        and row["link_netnsid"] >= 0
        and row.get("link_type") == "ether"
        and row.get("linkinfo") == {"info_kind": "veth"}
        and {"UP", "LOWER_UP"} <= set(row.get("flags", ()))
        and not any(k in row for k in ("master", "linkinfo_slave_kind", "xdp")),
        "authority-veth-unverified",
    )


def _verify_approval_ns(ip_path, nft_path, guardian_fd):
    _check_no_forward()
    _read_sysctl(f"ipv6/conf/{APPROVAL_VETH}/disable_ipv6", b"1\n")
    links = {row["ifname"]: row for row in _ip_json(ip_path, "link", "show")}
    _require(
        set(links) == {"lo", APPROVAL_VETH}
        and links["lo"]["link_type"] == "loopback"
        and links["lo"]["ifindex"] == 1
        and "UP" in links["lo"]["flags"],
        "authority-approval-links-unverified",
    )
    veth = links[APPROVAL_VETH]
    _check_veth_link(veth)
    _require(
        _netlink_get_nsid(guardian_fd) == veth["link_netnsid"],
        "authority-approval-nsid-unverified",
    )
    _check_veth_address(ip_path, APPROVAL_VETH, APPROVAL_IP)
    _check_rules(ip_path)
    for family in ("-4", "-6"):
        rows = _ip_json(ip_path, family, "route", "show", "table", "all")
        main = []
        for row in rows:
            if row.get("table") == "local":
                _require(
                    row.get("dev") in ("lo", APPROVAL_VETH)
                    and row["type"] in ("local", "broadcast")
                    and "gateway" not in row
                    and "nexthops" not in row,
                    "authority-approval-routes-unverified",
                )
            else:
                main.append(row)
        if family == "-6":
            _require(not main, "authority-approval-routes-unverified")
        else:
            routes = {row["dst"]: row for row in main}
            _require(
                len(routes) == len(main) == 2
                and set(routes) == {PRIVATE_NETWORK, "default"}
                and all(
                    row["dev"] == APPROVAL_VETH and "nexthops" not in row
                    for row in main
                )
                and routes[PRIVATE_NETWORK].get("scope") == "link"
                and routes["default"].get("gateway") == GUARDIAN_IP,
                "authority-approval-routes-unverified",
            )
    _require(
        not _run_tool(nft_path, ("-n", "list", "ruleset"), limit=8192),
        "authority-approval-nft-not-empty",
    )
    neigh = _ip_json(ip_path, "-4", "neigh", "show", "dev", APPROVAL_VETH)
    _require(len(neigh) == 1, "authority-approval-arp-unverified")
    return {
        "approval_index": veth["ifindex"],
        "guardian_index": veth["link_index"],
        "approval_mac": veth["address"],
        "peer_mac": neigh[0]["lladdr"],
    }


def _verify_guardian_ns(ip_path, nft_path, approval_fd, expected_approval):
    _check_no_forward()
    _read_sysctl(f"ipv6/conf/{GUARDIAN_VETH}/disable_ipv6", b"1\n")
    links = {row["ifname"]: row for row in _ip_json(ip_path, "link", "show")}
    _require(
        len(links) == 3
        and "lo" in links
        and GUARDIAN_VETH in links
        and links["lo"]["link_type"] == "loopback"
        and links["lo"]["ifindex"] == 1
        and "UP" in links["lo"]["flags"],
        "authority-guardian-links-unverified",
    )
    (uplink,) = [name for name in links if name not in ("lo", GUARDIAN_VETH)]
    _require(
        _IFNAME.fullmatch(uplink) is not None
        and uplink not in ("lo", GUARDIAN_VETH, APPROVAL_VETH),
        "authority-guardian-uplink-unverified",
    )
    veth = links[GUARDIAN_VETH]
    _check_veth_link(veth)
    _require(
        veth["ifindex"] == expected_approval["guardian_index"]
        and veth["link_index"] == expected_approval["approval_index"]
        and veth["address"] == expected_approval["peer_mac"]
        and _netlink_get_nsid(approval_fd) == veth["link_netnsid"],
        "authority-guardian-veth-unverified",
    )
    uplink_index = links[uplink]["ifindex"]
    _require(type(uplink_index) is int and uplink_index > 1, "authority-uplink-index")
    _check_veth_address(ip_path, GUARDIAN_VETH, GUARDIAN_IP)
    _check_rules(ip_path)
    _check_permanent_arp(
        ip_path, GUARDIAN_VETH, APPROVAL_IP, expected_approval["approval_mac"]
    )
    for target, device in ((APPROVAL_IP, GUARDIAN_VETH), (RESOLVER, uplink)):
        route = _ip_json(ip_path, "-4", "route", "get", target)
        _require(
            len(route) == 1 and route[0]["dev"] == device,
            "authority-guardian-route-get-unverified",
        )
    routes = _ip_json(ip_path, "-4", "route", "show", "table", "all")
    nonlocal_routes = [row for row in routes if row.get("table") != "local"]
    _require(
        len(nonlocal_routes) == 3
        and {row["dst"] for row in nonlocal_routes}
        == {"default", UPLINK_NETWORK, PRIVATE_NETWORK},
        "authority-guardian-routes-unverified",
    )
    for row in nonlocal_routes:
        device = GUARDIAN_VETH if row["dst"] == PRIVATE_NETWORK else uplink
        _require(
            row["dev"] == device and "nexthops" not in row,
            "authority-guardian-routes-unverified",
        )
        if row["dst"] == "default":
            _require(
                row.get("gateway") == UPLINK_GATEWAY,
                "authority-guardian-gateway-unverified",
            )
        else:
            _require(
                row.get("scope") == "link" and "gateway" not in row,
                "authority-guardian-routes-unverified",
            )
    _require(
        all(
            row.get("table") == "local" and row.get("dev") == "lo"
            for row in _ip_json(ip_path, "-6", "route", "show", "table", "all")
        ),
        "authority-guardian-ipv6-routes-unverified",
    )
    _require(
        not _run_tool(nft_path, ("-n", "list", "ruleset"), limit=8192),
        "authority-guardian-nft-not-empty",
    )
    return {
        "guardian_mac": veth["address"],
        "uplink": uplink,
        "uplink_index": uplink_index,
    }


def _verify_browser_ns(ip_path, nft_path):
    _check_no_forward()
    links = {row["ifname"]: row for row in _ip_json(ip_path, "link", "show")}
    _require(
        set(links) == {"lo"}
        and links["lo"]["link_type"] == "loopback"
        and links["lo"]["ifindex"] == 1
        and "UP" in links["lo"]["flags"],
        "authority-browser-links-unverified",
    )
    for family in ("-4", "-6"):
        for row in _ip_json(ip_path, family, "route", "show", "table", "all"):
            _require(
                row.get("table") == "local"
                and row.get("dev") == "lo"
                and row["type"] in ("local", "broadcast")
                and "gateway" not in row
                and "nexthops" not in row,
                "authority-browser-routes-unverified",
            )
    _require(
        not _run_tool(nft_path, ("-n", "list", "ruleset"), limit=8192),
        "authority-browser-nft-not-empty",
    )
    return True


def verify_topology(namespace_fds, *, ip_path=IP_PATH, nft_path=NFT_PATH):
    """Verify five opened namespace FDs match the exact conversion topology."""
    _require_root()
    _require(
        type(namespace_fds) is tuple
        and len(namespace_fds) == 5
        and all(
            type(fd) is int and fd >= 3 and not os.get_inheritable(fd)
            for fd in namespace_fds
        )
        and len(set(namespace_fds)) == 5,
        "authority-namespace-fds-unverified",
    )
    initial_net, userns, approval, guardian, browser = namespace_fds
    _require(
        len({_identity_stamp(os.fstat(fd)) for fd in namespace_fds}) == 5
        and fcntl.ioctl(userns, NS_GET_NSTYPE) == CLONE_NEWUSER
        and os.fstat(userns).st_ino == INITIAL_USERNS_INO
        and os.path.samestat(os.fstat(userns), os.stat("/proc/1/ns/user"))
        and fcntl.ioctl(initial_net, NS_GET_NSTYPE) == CLONE_NEWNET
        and os.path.samestat(os.fstat(initial_net), os.stat("/proc/1/ns/net")),
        "authority-initial-namespaces-unverified",
    )
    for net_fd in (approval, guardian, browser):
        _require(
            fcntl.ioctl(net_fd, NS_GET_NSTYPE) == CLONE_NEWNET,
            "authority-netns-type-unverified",
        )
        owner_fd = fcntl.ioctl(net_fd, NS_GET_USERNS)
        try:
            _require(
                os.path.samestat(os.fstat(owner_fd), os.fstat(userns)),
                "authority-netns-owner-unverified",
            )
        finally:
            os.close(owner_fd)

    # Confirm initial netns is loopback-only and UP.
    def check_initial():
        _require(
            [name for _, name in socket.if_nameindex()] == ["lo"],
            "authority-initial-netns-not-loopback-only",
        )
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            flags = fcntl.ioctl(probe, 0x8913, struct.pack("16s24x", b"lo"))
            _require(struct.unpack_from("H", flags, 16)[0] & 1, "authority-lo-down")
        return True

    _require(_run_in_netns(initial_net, check_initial) is True)
    approval_info = _run_in_netns(
        approval, lambda: _verify_approval_ns(ip_path, nft_path, guardian)
    )
    guardian_info = _run_in_netns(
        guardian,
        lambda: _verify_guardian_ns(ip_path, nft_path, approval, approval_info),
    )
    _require(
        _run_in_netns(
            approval,
            lambda: (
                _check_permanent_arp(
                    ip_path, APPROVAL_VETH, GUARDIAN_IP, guardian_info["guardian_mac"]
                )
                or True
            ),
        )
        is True
    )
    _require(
        _run_in_netns(browser, lambda: _verify_browser_ns(ip_path, nft_path)) is True
    )
    return LinkTopology(
        approval_index=approval_info["approval_index"],
        guardian_index=approval_info["guardian_index"],
        approval_mac=approval_info["approval_mac"],
        guardian_mac=guardian_info["guardian_mac"],
        uplink=guardian_info["uplink"],
        uplink_index=guardian_info["uplink_index"],
        resolver=RESOLVER,
    )


def _discover_uplink(ip_path, *, uplink=None, uplink_cidr=None):
    links = {row["ifname"]: row for row in _ip_json(ip_path, "link", "show")}
    non_lo = [name for name in links if name != "lo"]
    if uplink is not None:
        _require(
            _IFNAME.fullmatch(uplink) is not None
            and non_lo == [uplink]
            and uplink not in ("lo", APPROVAL_VETH, GUARDIAN_VETH),
            "authority-uplink-unverified",
        )
    else:
        _require(len(non_lo) == 1, "authority-uplink-ambiguous")
        uplink = non_lo[0]
        _require(
            _IFNAME.fullmatch(uplink) is not None
            and uplink not in ("lo", APPROVAL_VETH, GUARDIAN_VETH),
            "authority-uplink-unverified",
        )
    if uplink_cidr is None:
        addr_rows = _ip_json(ip_path, "-4", "address", "show", "dev", uplink)
        _require(len(addr_rows) == 1, "authority-uplink-address-missing")
        inet_addrs = [
            row
            for row in addr_rows[0].get("addr_info", ())
            if row.get("family") == "inet" and row.get("scope") == "global"
        ]
        _require(len(inet_addrs) == 1, "authority-uplink-address-ambiguous")
        uplink_cidr = f"{inet_addrs[0]['local']}/{inet_addrs[0]['prefixlen']}"
    iface = IPv4Interface(uplink_cidr)
    net = IPv4Network(UPLINK_NETWORK)
    _require(
        iface.network == net
        and iface.network.prefixlen == 24
        and str(iface.ip) not in (UPLINK_GATEWAY, RESOLVER)
        and iface.ip != net.network_address
        and iface.ip != net.broadcast_address,
        "authority-uplink-cidr-unverified",
    )
    return uplink, str(iface)


def provision_topology(
    files,
    *,
    ip_path=IP_PATH,
    nft_path=NFT_PATH,
    uplink=None,
    uplink_cidr=None,
):
    """Provision approval, guardian and browser netnses and verify exact readback."""
    _require_root()
    init_net, userns = open_initial_namespaces(files)
    chosen_uplink, chosen_cidr = _discover_uplink(
        ip_path, uplink=uplink, uplink_cidr=uplink_cidr
    )
    approval = _create_isolated_netns(files, userns)
    guardian = _create_isolated_netns(files, userns)
    browser = _create_isolated_netns(files, userns)

    with _held_netns_pid(guardian) as guardian_pid:
        _run_tool(
            ip_path, ("link", "set", "dev", chosen_uplink, "netns", str(guardian_pid))
        )

        def create_veth():
            _run_tool(
                ip_path,
                (
                    "link",
                    "add",
                    APPROVAL_VETH,
                    "type",
                    "veth",
                    "peer",
                    "name",
                    GUARDIAN_VETH,
                    "netns",
                    str(guardian_pid),
                ),
            )
            return True

        _require(_run_in_netns(approval, create_veth) is True)

    def setup_approval():
        _write_sysctl("ipv4/ip_forward", "0\n")
        _write_sysctl("ipv6/conf/all/forwarding", "0\n")
        _write_sysctl("ipv6/conf/default/disable_ipv6", "1\n")
        _write_sysctl(f"ipv6/conf/{APPROVAL_VETH}/disable_ipv6", "1\n")
        _run_tool(ip_path, ("link", "set", "dev", "lo", "up"))
        _run_tool(ip_path, ("link", "set", "dev", APPROVAL_VETH, "up"))
        _run_tool(
            ip_path,
            (
                "-4",
                "addr",
                "add",
                f"{APPROVAL_IP}/{PRIVATE_PREFIXLEN}",
                "dev",
                APPROVAL_VETH,
            ),
        )
        _run_tool(
            ip_path,
            ("-4", "route", "add", "default", "via", GUARDIAN_IP, "dev", APPROVAL_VETH),
        )
        _ensure_netns_id(guardian)
        links = _ip_json(ip_path, "link", "show", "dev", APPROVAL_VETH)
        _require(len(links) == 1, "authority-approval-setup-failed")
        return links[0]["address"]

    def setup_guardian():
        _write_sysctl("ipv4/ip_forward", "0\n")
        _write_sysctl("ipv6/conf/all/forwarding", "0\n")
        _write_sysctl("ipv6/conf/default/disable_ipv6", "1\n")
        _write_sysctl(f"ipv6/conf/{GUARDIAN_VETH}/disable_ipv6", "1\n")
        _write_sysctl(f"ipv6/conf/{chosen_uplink}/disable_ipv6", "1\n")
        _run_tool(ip_path, ("link", "set", "dev", "lo", "up"))
        _run_tool(ip_path, ("link", "set", "dev", GUARDIAN_VETH, "up"))
        _run_tool(ip_path, ("link", "set", "dev", chosen_uplink, "up"))
        _run_tool(
            ip_path,
            (
                "-4",
                "addr",
                "add",
                f"{GUARDIAN_IP}/{PRIVATE_PREFIXLEN}",
                "dev",
                GUARDIAN_VETH,
            ),
        )
        _run_tool(
            ip_path,
            ("-4", "addr", "add", chosen_cidr, "dev", chosen_uplink),
        )
        _run_tool(
            ip_path,
            (
                "-4",
                "route",
                "add",
                "default",
                "via",
                UPLINK_GATEWAY,
                "dev",
                chosen_uplink,
            ),
        )
        _ensure_netns_id(approval)
        links = _ip_json(ip_path, "link", "show", "dev", GUARDIAN_VETH)
        _require(len(links) == 1, "authority-guardian-setup-failed")
        return links[0]["address"]

    def setup_browser():
        _write_sysctl("ipv4/ip_forward", "0\n")
        _write_sysctl("ipv6/conf/all/forwarding", "0\n")
        _run_tool(ip_path, ("link", "set", "dev", "lo", "up"))
        return True

    approval_mac = _run_in_netns(approval, setup_approval)
    guardian_mac = _run_in_netns(guardian, setup_guardian)

    def set_approval_arp():
        _run_tool(ip_path, ("-4", "neigh", "flush", "dev", APPROVAL_VETH))
        _run_tool(
            ip_path,
            (
                "-4",
                "neigh",
                "replace",
                GUARDIAN_IP,
                "lladdr",
                guardian_mac,
                "nud",
                "permanent",
                "dev",
                APPROVAL_VETH,
            ),
        )
        return True

    def set_guardian_arp():
        _run_tool(ip_path, ("-4", "neigh", "flush", "dev", GUARDIAN_VETH))
        _run_tool(
            ip_path,
            (
                "-4",
                "neigh",
                "replace",
                APPROVAL_IP,
                "lladdr",
                approval_mac,
                "nud",
                "permanent",
                "dev",
                GUARDIAN_VETH,
            ),
        )
        return True

    _require(_run_in_netns(approval, set_approval_arp) is True)
    _require(_run_in_netns(guardian, set_guardian_arp) is True)
    _require(_run_in_netns(browser, setup_browser) is True)

    namespace_fds = (init_net, userns, approval, guardian, browser)
    topology = verify_topology(namespace_fds, ip_path=ip_path, nft_path=nft_path)
    return namespace_fds, topology


def open_preprovisioned_topology(
    files,
    *,
    approval_netns,
    guardian_netns,
    browser_netns,
    ip_path=IP_PATH,
    nft_path=NFT_PATH,
):
    """Open three pre-provisioned namespace paths and verify the complete topology."""
    _require_root()
    init_net, userns = open_initial_namespaces(files)
    opened = []
    for path in (approval_netns, guardian_netns, browser_netns):
        resolved = _require_root_ancestry(Path(path))
        fd = os.open(resolved, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        files.callback(os.close, fd)
        opened.append(fd)
    namespace_fds = (init_net, userns, *opened)
    topology = verify_topology(namespace_fds, ip_path=ip_path, nft_path=nft_path)
    return namespace_fds, topology


# ---------------------------------------------------------------------------
# Descriptor-only kernel-authenticated handoff into run_studio_external_acceptance
# ---------------------------------------------------------------------------


def handoff_argv_binding(argv):
    """Canonical SHA-256 binding over the exact runner CLI argv."""
    return sha256(
        b"oc-box/studio-conversion-authority-v2/handoff\0"
        + b"\0".join(os.fsencode(word) for word in argv)
    ).digest()


def pack_handoff_frame(
    *, expected_sha256, boot, source_commit, runner_commit, runner_argv
):
    """Build the fixed 124-byte kernel-authenticated authority handoff frame."""
    _require(
        _hex(expected_sha256, _SHA)
        and type(boot) is bytes
        and len(boot) == 16
        and _hex(source_commit, _COMMIT)
        and _hex(runner_commit, _COMMIT)
        and all(type(word) is str for word in runner_argv),
        "authority-handoff-frame-unverified",
    )
    return HANDOFF_FRAME.pack(
        HANDOFF_MAGIC,
        bytes.fromhex(expected_sha256),
        boot,
        bytes.fromhex(source_commit),
        bytes.fromhex(runner_commit),
        handoff_argv_binding(runner_argv),
    )


def prepare_handoff_socket(
    files,
    approval_input,
    *,
    boot,
    source_commit,
    runner_commit,
    base_argv,
):
    """Create an anonymous SOCK_SEQPACKET handoff carrying the 7 sealed/ns FDs."""
    _require_root()
    _require(
        HANDOFF_FLAG not in base_argv
        and type(approval_input.namespace_fds) is tuple
        and len(approval_input.namespace_fds) == 5,
        "authority-handoff-inputs-unverified",
    )
    fds = (
        approval_input.record_fd,
        approval_input.sdk_fd,
        *approval_input.namespace_fds,
    )
    _require(
        all(type(fd) is int and fd >= 3 and not os.get_inheritable(fd) for fd in fds)
        and len(set(fds)) == 7
        and len({_identity_stamp(os.fstat(fd)) for fd in fds}) == 7,
        "authority-handoff-fds-unverified",
    )
    parent_sock, child_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    files.enter_context(parent_sock)
    files.enter_context(child_sock)
    child_sock.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    child_sock.setsockopt(socket.SOL_SOCKET, SO_PASSPIDFD, 1)
    handoff_fd = child_sock.fileno()
    runner_argv = (*base_argv, HANDOFF_FLAG, str(handoff_fd))
    frame = pack_handoff_frame(
        expected_sha256=approval_input.expected_sha256,
        boot=boot,
        source_commit=source_commit,
        runner_commit=runner_commit,
        runner_argv=runner_argv,
    )
    sent = parent_sock.sendmsg(
        [frame],
        [(socket.SOL_SOCKET, socket.SCM_RIGHTS, _FD_7.pack(*fds))],
    )
    _require(sent == len(frame), "authority-handoff-send-failed")
    parent_sock.shutdown(socket.SHUT_WR)
    return parent_sock, child_sock, runner_argv


def launch_runner(
    *,
    interpreter,
    runner_script,
    base_argv,
    deployment,
    source_commit,
    runner_commit,
    env=None,
    cwd="/",
):
    """Launch run_studio_external_acceptance.py with exact -I -S -B argv."""
    _require_root()
    interpreter = _require_root_ancestry(Path(interpreter).resolve(strict=True))
    runner_script = _require_root_ancestry(Path(runner_script).resolve(strict=True))
    _require(
        "--ordered-disposable-guest" in base_argv and HANDOFF_FLAG not in base_argv,
        "authority-runner-argv-unverified",
    )
    child_env = dict(_ENV if env is None else env)
    _require(
        child_env.get("OC_BOX_CONTAINER") != "1" and "container" not in child_env,
        "authority-runner-env-unverified",
    )
    with ExitStack() as files:
        parent_sock, child_sock, runner_argv = prepare_handoff_socket(
            files,
            deployment.approval_input,
            boot=deployment.boot,
            source_commit=source_commit,
            runner_commit=runner_commit,
            base_argv=tuple(base_argv),
        )
        handoff_fd = child_sock.fileno()
        command = [
            str(interpreter),
            "-I",
            "-S",
            "-B",
            str(runner_script),
            *runner_argv,
        ]
        process = subprocess.Popen(
            command,
            cwd=str(cwd),
            env=child_env,
            close_fds=True,
            pass_fds=(handoff_fd,),
        )
        # Release our duplicate of the child endpoint while keeping parent_sock
        # (and the caller's namespace FDs) open for the lifetime of the runner.
        child_sock.close()
        return process.wait()


def _extract_runner_options(runner_argv):
    switches = {
        "--confirm-disposable-host",
        "--confirm-frozen-candidate",
        "--allow-operator-original-send",
        "--ordered-disposable-guest",
    }
    options = {}
    items = iter(runner_argv)
    for token in items:
        _require(
            re.fullmatch(r"--[a-z][a-z0-9-]*", token) is not None
            and token not in options
            and token != HANDOFF_FLAG,
            "authority-runner-options-unverified",
        )
        options[token] = True if token in switches else next(items)
    return options


def _build_parser():
    parser = argparse.ArgumentParser(
        description=(
            "Provision/verify disposable guest conversion namespaces, seal "
            "studio-conversion-deployment-v2 inputs, and launch the ordered runner."
        ),
        allow_abbrev=False,
    )
    parser.add_argument("--warm-sdk", type=Path, required=True)
    parser.add_argument("--runner", type=Path, required=True)
    parser.add_argument("--interpreter", type=Path, default=DEFAULT_PYTHON)
    parser.add_argument("--preflight-python-sha256")
    parser.add_argument("--uplink")
    parser.add_argument("--uplink-cidr")
    parser.add_argument("--approval-netns", type=Path)
    parser.add_argument("--guardian-netns", type=Path)
    parser.add_argument("--browser-netns", type=Path)
    return parser


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--" not in argv:
        print(
            "Studio conversion authority refused: missing '--' runner argv separator",
            file=sys.stderr,
        )
        return 2
    split = argv.index("--")
    args = _build_parser().parse_args(argv[:split])
    base_argv = tuple(argv[split + 1 :])
    try:
        _require_root()
        options = _extract_runner_options(base_argv)
        _require(
            options.get("--ordered-disposable-guest") is True,
            "authority-ordered-guest-required",
        )
        source = Path(options["--source"])
        source_commit = options["--expect-commit"]
        runner_commit = options["--expect-runner-commit"]
        boot_bytes, boot_uuid = read_boot_id()
        _require(
            options.get("--expect-guest-boot-id") == boot_uuid,
            "authority-boot-mismatch",
        )
        interpreter_path = Path(args.interpreter).resolve(strict=True)
        interpreter_sha = digest_executable(interpreter_path)
        _require(
            options.get("--expect-guest-python-sha256") == interpreter_sha,
            "authority-interpreter-mismatch",
        )
        ip_sha = digest_executable(IP_PATH)
        nft_sha = digest_executable(NFT_PATH)
        catatonit_sha = digest_executable(system_catatonit())
        if "--expect-guest-podman-sha256" in options:
            _require(
                digest_executable(Path("/usr/bin/podman"))
                == options["--expect-guest-podman-sha256"],
                "authority-podman-mismatch",
            )

        base_image_sha = digest_artifact(
            Path(options["--image-archive"]), limit=IMAGE_MAX
        )
        preflight_image_path = Path(options["--preflight-image-archive"])
        preflight_image_sha = digest_artifact(preflight_image_path, limit=IMAGE_MAX)
        native_sha = digest_artifact(
            Path(options["--opencode-v2"]), limit=NATIVE_MAX, native_elf=True
        )
        _require(
            options.get("--expect-image-sha256") == base_image_sha
            and options.get("--expect-preflight-image-sha256") == preflight_image_sha,
            "authority-artifact-pin-mismatch",
        )
        if args.preflight_python_sha256 is not None:
            _require(
                _hex(args.preflight_python_sha256, _SHA),
                "authority-preflight-python-sha-invalid",
            )
            preflight_python_sha = args.preflight_python_sha256
        else:
            preflight_python_sha = measure_preflight_python_from_oci(
                preflight_image_path
            )

        stage_reference = stage_reference_from_source(source, git_commit=source_commit)
        sdk_policy = sdk_policy_sha256_from_source(source, git_commit=source_commit)
        account = measure_account(ACCOUNT_NAME)
        artifacts = ArtifactPins(
            stage_reference=stage_reference,
            base_image=base_image_sha,
            preflight_image=preflight_image_sha,
            native=native_sha,
        )

        preprovisioned = (args.approval_netns, args.guardian_netns, args.browser_netns)
        _require(
            all(p is None for p in preprovisioned)
            or all(p is not None for p in preprovisioned),
            "authority-partial-netns-paths",
        )

        with ExitStack() as files:
            sdk_fd, warm_sdk_sha = seal_warm_sdk(files, args.warm_sdk)
            tools = ToolDigests(
                interpreter=interpreter_sha,
                ip=ip_sha,
                nft=nft_sha,
                catatonit=catatonit_sha,
                preflight_python=preflight_python_sha,
                warm_sdk=warm_sdk_sha,
            )
            if preprovisioned[0] is not None:
                namespace_fds, topology = open_preprovisioned_topology(
                    files,
                    approval_netns=args.approval_netns,
                    guardian_netns=args.guardian_netns,
                    browser_netns=args.browser_netns,
                )
            else:
                namespace_fds, topology = provision_topology(
                    files,
                    uplink=args.uplink,
                    uplink_cidr=args.uplink_cidr,
                )
            deployment = build_approval_deployment(
                files,
                boot=boot_bytes,
                boot_uuid=boot_uuid,
                source_commit=source_commit,
                runner_commit=runner_commit,
                account=account,
                namespace_fds=namespace_fds,
                link=topology,
                tools=tools,
                sdk_policy_sha256=sdk_policy,
                artifacts=artifacts,
                sdk_fd=sdk_fd,
            )
            return launch_runner(
                interpreter=interpreter_path,
                runner_script=args.runner,
                base_argv=base_argv,
                deployment=deployment,
                source_commit=source_commit,
                runner_commit=runner_commit,
            )
    except (AuthorityRefused, OSError, ValueError, subprocess.SubprocessError) as error:
        reason = (
            error.args[0] if isinstance(error, AuthorityRefused) else "authority-failed"
        )
        print(f"Studio conversion authority refused: {reason}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

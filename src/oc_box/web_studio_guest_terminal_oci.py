"""Offline evidence reader for the stock Debian amd64 Studio Terminal profile.

The reviewed crun 1.21-1 saves the OCI config and the raw sock_filter array
it uses for init/exec in its per-container state directory. A filter count,
an OCI profile alone, or a file chosen by the workspace cannot establish
the installed policy. This module neither locates the runtime state nor
installs a filter or authorizes a launch.
"""

from contextlib import ExitStack
from hashlib import sha256
import json
import os
import re
import stat
from struct import Struct

if __package__:
    from . import web_studio_guest_prepared_profile as prepared
else:
    import web_studio_guest_prepared_profile as prepared


_MAX_CONFIG_BYTES = 256 * 1024
_INSTRUCTION = Struct("<HBBI")  # Linux amd64 struct sock_filter
_MAX_FILTER_BYTES = 4096 * _INSTRUCTION.size
_ARCHITECTURES = ["SCMP_ARCH_X86_64", "SCMP_ARCH_X86", "SCMP_ARCH_X32"]
_RETURN = 0x06  # Both the BPF_RET class and the BPF_RET | BPF_K opcode.
_ERRNO_ENOSYS, _ALLOW = 0x00050026, 0x7FFF0000
_STOCK_RETURNS = frozenset((0, 0x00050001, 0x00050016, _ERRNO_ENOSYS, _ALLOW))
_CAP_FIELDS = (b"CapInh", b"CapPrm", b"CapEff", b"CapBnd", b"CapAmb")


class TerminalOCIError(ValueError):
    def __init__(self):
        super().__init__(
            "The original Studio Terminal OCI restrictions could not be verified."
        )


def _require(ok):
    if not ok:
        raise TerminalOCIError()


def _unique_object(pairs):
    value = dict(pairs)
    _require(len(value) == len(pairs))
    return value


def _invalid_constant(_):
    raise TerminalOCIError()


def _stamp(info):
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


def _pin(stack, directory, name, mount):
    fd = os.open(name, os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=directory)
    stack.callback(os.close, fd)
    info = os.fstat(fd)
    _require(
        stat.S_ISREG(info.st_mode)
        and info.st_uid == os.geteuid()
        and stat.S_IMODE(info.st_mode) in (0o600, 0o700)
        and prepared._mount(fd) == mount
    )
    return fd, info


def _read(fd, info, limit):
    _require(0 < info.st_size <= limit)
    # O_PATH lets us reject special nodes and mount substitutions before
    # opening anything for I/O. Reopen the pinned regular inode on trusted procfs.
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK
    with os.fdopen(os.open(f"/proc/thread-self/fd/{fd}", flags), "rb") as stream:
        data_fd = stream.fileno()
        _require(
            _stamp(os.fstat(data_fd)) == _stamp(info)
            and prepared._mount(data_fd) == prepared._mount(fd)
        )
        raw = os.pread(data_fd, info.st_size + 1, 0)
        _require(len(raw) == info.st_size and _stamp(os.fstat(data_fd)) == _stamp(info))
    return raw


def _profile_digest(config):
    document = json.loads(
        config.decode("utf-8"),
        object_pairs_hook=_unique_object,
        parse_constant=_invalid_constant,
    )
    _require(type(document) is dict)
    process, linux = document["process"], document["linux"]
    annotations = document.get("annotations", {})
    _require(
        type(process) is type(linux) is type(annotations) is dict
        and document.get("hooks", {}) == {}
        and not any(key.startswith("run.oci.seccomp") for key in annotations)
        and type(process.get("noNewPrivileges", False)) is bool
        and process.get("apparmorProfile", "") == ""
        and process.get("selinuxLabel", "") == ""
        and linux.get("mountLabel", "") == ""
    )
    profile = linux["seccomp"]
    # No custom flags, listeners, notifications or profile forms. The digest
    # binds the rule order, names, errno returns and arguments. Stock crun
    # requests SPEC_ALLOW when flags are absent; the program does not encode it.
    _require(
        type(profile) is dict
        and set(profile)
        == {"architectures", "defaultAction", "defaultErrnoRet", "syscalls"}
        and profile["architectures"] == _ARCHITECTURES
        and profile["defaultAction"] == "SCMP_ACT_ERRNO"
        and type(profile["defaultErrnoRet"]) is int
        and profile["defaultErrnoRet"] == 38
        and type(profile["syscalls"]) is list
        and 0 < len(profile["syscalls"]) <= 128
        and all(
            type(rule) is dict
            and rule.get("action") in ("SCMP_ACT_ALLOW", "SCMP_ACT_ERRNO")
            for rule in profile["syscalls"]
        )
    )
    encoded = json.dumps(
        profile, ensure_ascii=True, sort_keys=True, separators=(",", ":")
    )
    return sha256(encoded.encode("ascii")).hexdigest()


def _check_filter(raw, expected_digest):
    _require(
        len(raw) % _INSTRUCTION.size == 0 and sha256(raw).hexdigest() == expected_digest
    )
    instructions = tuple(_INSTRUCTION.iter_unpack(raw))
    # Check the stock architecture load and immediate returns alongside the
    # independently approved digest; the kernel still verifies the program.
    returns = set()
    for opcode, jt, jf, arg in instructions:
        if opcode & 7 == _RETURN:
            _require(opcode == _RETURN and jt == jf == 0)
            returns.add(arg)
    _require(
        len(instructions) > 1
        and instructions[0] == (0x20, 0, 0, 4)  # load seccomp_data.arch
        and instructions[-1][0] == _RETURN
        and {0, _ERRNO_ENOSYS, _ALLOW} <= returns <= _STOCK_RETURNS
    )


def read_original_seccomp(directory, *, profile_sha256, filter_sha256):
    """Read approved config/profile and kernel program bytes from a held crun dir.

    The caller must pin the exact private local runtime directory and bind it
    to the live init, bundle and generation independently. Supply the approved
    SHA-256 pair from trusted measurement, never derive the expectations from
    files being checked. The OCI digest is of the ASCII-escaped sorted-key
    compact JSON linux.seccomp object, with ordered arrays. A missing digest, custom
    profile or configured MAC transition refuses. Effective LSM state and
    successful filter installation require separate kernel evidence.
    """
    try:
        _require(
            os.uname().machine == "x86_64"
            and type(directory) is int
            and directory >= 3
            and not os.get_inheritable(directory)
            and all(
                type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value)
                for value in (profile_sha256, filter_sha256)
            )
        )
        original = os.fstat(directory)
        _require(
            stat.S_ISDIR(original.st_mode)
            and stat.S_IMODE(original.st_mode) == 0o700
            and original.st_uid == os.geteuid()
        )
        mount = prepared._mount(directory)
        with ExitStack() as stack:
            config, config_info = _pin(stack, directory, "config.json", mount)
            program, program_info = _pin(stack, directory, "seccomp.bpf", mount)
            # Only the BPF may be hard-linked by the signed crun's cache.
            _require(config_info.st_nlink == 1 and program_info.st_nlink >= 1)
            _require(
                _profile_digest(_read(config, config_info, _MAX_CONFIG_BYTES))
                == profile_sha256
            )
            raw = _read(program, program_info, _MAX_FILTER_BYTES)
            _check_filter(raw, filter_sha256)
            for name, fd, info in (
                ("config.json", config, config_info),
                ("seccomp.bpf", program, program_info),
            ):
                _, current = _pin(stack, directory, name, mount)
                _require(_stamp(current) == _stamp(os.fstat(fd)) == _stamp(info))
            _require(_stamp(os.fstat(directory)) == _stamp(original))
            return raw
    except (OSError, ValueError, KeyError, OverflowError, RecursionError):
        raise TerminalOCIError() from None


def verify_parked_status(status, *, inherited_filters):
    """Check pinned kernel status after a single trusted filter installation.

    The filter count corroborates installation, and does not identify the
    program or show which filters were inherited.
    """
    _require(
        type(status) is bytes
        and 0 < len(status) <= 8192
        and status.endswith(b"\n")
        and type(inherited_filters) is int
        and 0 <= inherited_filters < 4096
    )
    expected = {
        b"Threads": b"1",
        b"NoNewPrivs": b"1",
        b"Seccomp": b"2",
        b"Seccomp_filters": str(inherited_filters + 1).encode("ascii"),
        **dict.fromkeys(_CAP_FIELDS, b"0000000000000000"),
    }
    observed = {}
    for line in status.split(b"\n"):
        key, _, value = line.partition(b":")
        if key in expected:
            _require(key not in observed)
            observed[key] = value.strip(b" \t")
    _require(observed == expected)

"""Readbacks for the stock Studio Terminal profile and placed tasks.

The reviewed crun 1.21-1 saves the OCI config and the raw sock_filter array
it uses for init/exec in its per-container state directory. A filter count,
an OCI profile alone, or a file chosen by the workspace cannot establish
the installed policy. The parked OCI loader owns installation; these
local readbacks neither install restrictions nor authorize a launch.
"""

from contextlib import ExitStack
import ctypes
import errno
from hashlib import sha256
import json
import os
import re
import stat
from struct import Struct

if __package__:
    from . import file_preview_io as linux
    from . import web_studio_guest_prepared_profile as prepared
    from .web_studio_guest_terminal_sibling import _LocalSibling
else:
    import file_preview_io as linux
    import web_studio_guest_prepared_profile as prepared
    from web_studio_guest_terminal_sibling import _LocalSibling


_MAX_CONFIG_BYTES = 256 * 1024
_MAX_THREADS = 256  # Bound one complete native thread census.
_THREAD_CENSUS_ATTEMPTS = 12  # Retry boundedly only on transient thread churn.
_INSTRUCTION = Struct("<HBBI")  # Linux amd64 struct sock_filter
_MAX_FILTER_BYTES = 4096 * _INSTRUCTION.size
_ARCHITECTURES = ["SCMP_ARCH_X86_64", "SCMP_ARCH_X86", "SCMP_ARCH_X32"]
_RETURN = 0x06  # Both the BPF_RET class and the BPF_RET | BPF_K opcode.
_ERRNO_ENOSYS, _ALLOW = 0x00050026, 0x7FFF0000
_STOCK_RETURNS = frozenset((0, 0x00050001, 0x00050016, _ERRNO_ENOSYS, _ALLOW))
_CAP_FIELDS = (b"CapInh", b"CapPrm", b"CapEff", b"CapBnd", b"CapAmb")
_SUPPORTED_LSMS = frozenset(
    (
        "capability",
        "lockdown",
        "yama",
        "apparmor",
        "landlock",
        "tomoyo",
        "bpf",
        "ipe",
        "ima",
        "evm",
    )
)
_KERNEL_READ = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
_PR_GET_DUMPABLE = 3
_PR_GET_SPECULATION_CTRL = 52
_SPECULATION_FIELDS = (b"Speculation_Store_Bypass", b"SpeculationIndirectBranch")
# Audited Linux x86 prctl results and their procfs encodings. Two distinct
# store-bypass controls can both print "vulnerable"; that value is ambiguous.
_SPECULATION_LABELS = (
    {
        0: b"not vulnerable",
        2: b"vulnerable",
        4: b"globally mitigated",
        3: b"thread vulnerable",
        5: b"thread mitigated",
        9: b"thread force mitigated",
        17: b"vulnerable",
    },
    {
        0: b"not affected",
        2: b"always enabled",
        4: b"always disabled",
        3: b"conditional enabled",
        5: b"conditional disabled",
        9: b"conditional force disabled",
    },
)
_TASK_DIRECTORY = os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW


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


def _status_fields(status, names):
    _require(
        type(status) is bytes and 0 < len(status) <= 8192 and status.endswith(b"\n")
    )
    observed = {}
    for line in status.split(b"\n"):
        key, _, value = line.partition(b":")
        if key in names:
            _require(key not in observed)
            observed[key] = value.strip(b" \t")
    return observed


def _read_status(task):
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open("status", flags, dir_fd=task), "rb") as stream:
        return stream.read(8193)


def _status_speculation(status):
    seen = _status_fields(status, _SPECULATION_FIELDS)
    controls = []
    for field, labels in zip(_SPECULATION_FIELDS, _SPECULATION_LABELS, strict=True):
        matches = [code for code, label in labels.items() if label == seen.get(field)]
        _require(len(matches) == 1)
        controls.append(matches[0])
    return tuple(controls)


def _self_speculation(libc, status):
    # A local getter cannot make an ambiguous procfs reading comparable to
    # another task. Both representations must identify the same state.
    expected = _status_speculation(status)
    current = tuple(
        libc.prctl(_PR_GET_SPECULATION_CTRL, control, 0, 0, 0)
        for control in (0, 1)  # PR_SPEC_STORE_BYPASS, PR_SPEC_INDIRECT_BRANCH
    )
    _require(current == expected)
    return current


def _require_supported_lsms(names):
    _require(
        type(names) is tuple
        and all(type(name) is str and name in _SUPPORTED_LSMS for name in names)
        and len(names) == len(set(names))
        and "capability" in names
    )


def _kernel_attr(directory, name, limit, *, read_errno=None):
    with os.fdopen(
        linux._openat2(directory, name, _KERNEL_READ),
        "rb",
        buffering=0 if read_errno is not None else -1,
    ) as stream:
        _require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode))
        try:
            value = stream.read(limit + 1)
        except OSError as error:
            if read_errno is None or error.errno != read_errno:
                raise
            return None
    _require(len(value) <= limit)
    return value


def _lsm_task(task, names):
    if "apparmor" in names:
        # The reviewed AppArmor getprocattr hook returns EINVAL *from read*
        # when the exec label is unset. Opening the exact proc leaf must still
        # succeed; missing files and other read errors are refusals.
        # Debian's stock /etc/apparmor.d/crun uses flags=(unconfined), so
        # container tasks inherit "crun (unconfined)" while host tasks are
        # "unconfined"; any enforced/complaining profile still refuses.
        _require(
            _kernel_attr(task, b"attr/apparmor/current", 128)
            in (b"unconfined\n", b"crun (unconfined)\n")
            and _kernel_attr(task, b"attr/apparmor/exec", 128, read_errno=errno.EINVAL)
            is None
        )


def _verify_restrictions(status, inherited_filters, *, parked):
    _require(type(inherited_filters) is int and 0 <= inherited_filters < 4096)
    expected = {
        b"NoNewPrivs": b"1",
        b"Seccomp": b"2",
        b"Seccomp_filters": str(inherited_filters + 1).encode("ascii"),
        **dict.fromkeys(_CAP_FIELDS, b"0000000000000000"),
    }
    if parked:
        expected[b"Threads"] = b"1"
    _require(_status_fields(status, expected) == expected)


def _dumpable():
    prctl = ctypes.CDLL(None, use_errno=True).prctl
    prctl.argtypes = (ctypes.c_int, *(ctypes.c_ulong,) * 4)
    return prctl(_PR_GET_DUMPABLE, 0, 0, 0, 0)


def verify_parked_status(status, *, inherited_filters):
    """Check pinned kernel status after a single trusted filter installation.

    The filter count corroborates installation, and does not identify the
    program or show which filters were inherited.
    """
    _verify_restrictions(status, inherited_filters, parked=True)


def _verify_process_threads(
    process, process_id, proc_mount, names, speculation, deadline
):
    """Check task-local restrictions on one complete, stable thread census."""
    with ExitStack() as files:
        tasks = prepared._open(files, "task", _TASK_DIRECTORY & ~os.O_PATH, process)
        _require(prepared._mount(tasks) == proc_mount)
        group = str(process_id)

        def census():
            seen = set()
            with os.scandir(tasks) as entries:
                for entry in entries:
                    prepared._budget(deadline)
                    _require(
                        len(seen) < _MAX_THREADS
                        and re.fullmatch(r"[1-9][0-9]{0,9}", entry.name)
                        and entry.name not in seen
                    )
                    seen.add(entry.name)
            _require(group in seen)
            return seen

        for attempt in range(_THREAD_CENSUS_ATTEMPTS):
            members = census()
            count = str(len(members)).encode("ascii")
            settled = True
            for tid in sorted(members, key=int):
                prepared._budget(deadline)
                with ExitStack() as threads:
                    try:
                        thread = prepared._open(threads, tid, _TASK_DIRECTORY, tasks)
                        _require(prepared._mount(thread) == proc_mount)
                        status = _read_status(thread)
                    except (FileNotFoundError, ProcessLookupError):
                        _require(tid != group and tid not in census())
                        settled = False
                        break
                    fields = _status_fields(status, (b"Pid", b"Tgid", b"Threads"))
                    _require(
                        fields.get(b"Pid") == tid.encode("ascii")
                        and fields.get(b"Tgid") == group.encode("ascii")
                    )
                    if fields.get(b"Threads") != count:
                        settled = False
                        break
                    _verify_restrictions(status, 0, parked=False)
                    _require(_status_speculation(status) == speculation)
                    try:
                        _lsm_task(thread, names)
                    except (FileNotFoundError, ProcessLookupError):
                        _require(tid != group and tid not in census())
                        settled = False
                        break
            if settled and census() == members:
                return
            _require(attempt + 1 < _THREAD_CENSUS_ATTEMPTS)


def verify_placed_restrictions(sibling, active_lsms, *children, speculation, deadline):
    """Corroborate a confirmed single-filter install in the local PID view."""
    try:
        _require_supported_lsms(active_lsms)
        _require(
            type(sibling) is _LocalSibling
            and type(speculation) is tuple
            and len(speculation) == 2
            and all(type(control) is int for control in speculation)
            and sibling.census(*children, deadline=deadline) is sibling
            and _dumpable() == 0
        )
        status = _read_status(sibling._task)
        verify_parked_status(status, inherited_filters=0)
        _require(
            _self_speculation(ctypes.CDLL(None, use_errno=True), status) == speculation
        )
        _lsm_task(sibling._task, active_lsms)
        proc_mount = prepared._mount(sibling._proc)
        with ExitStack() as tasks:
            for child in children:
                prepared._budget(deadline)
                fd = os.open(str(child), _TASK_DIRECTORY, dir_fd=sibling._proc)
                tasks.callback(os.close, fd)
                _require(prepared._mount(fd) == proc_mount)
                _verify_process_threads(
                    fd, child, proc_mount, active_lsms, speculation, deadline
                )
        _require(sibling.census(*children, deadline=deadline) is sibling)
    except (OSError, ValueError, OverflowError):
        raise TerminalOCIError() from None

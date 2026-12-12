"""Creation-time rootless crun seccomp measurement for original Studio starts.

Runs inside the pinned local rootless Podman engine's user namespace to trace
one exact ``podman --remote=false start <cid>`` launch through conmon, crun's
self-reexec, crun's ``seccomp(SECCOMP_SET_MODE_FILTER, ...)`` call, and its
handoff to the verified catatonit init binary.

Single-threaded execution and private, non-shared VMA coverage are checked
around every ``PTRACE_PEEKDATA`` read of ``struct sock_fprog`` and its
``sock_filter`` array before the kernel copies them into kernel memory.
"""

from contextlib import ExitStack
import ctypes
from dataclasses import dataclass
import errno
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import signal
import stat
import struct
import subprocess
import sys
from time import monotonic

if __package__:
    from . import file_preview_io as linux
    from . import web_studio_guest_terminal_oci as oci
    from . import web_studio_guest_terminal_oci_load as loader
else:
    import file_preview_io as linux
    import web_studio_guest_terminal_oci as oci
    import web_studio_guest_terminal_oci_load as loader


_PODMAN_PATHS = ("/usr/bin/podman",)
_CONMON_PATHS = ("/usr/bin/conmon", "/usr/libexec/podman/conmon")
_CRUN_PATHS = ("/usr/bin/crun",)
_CATATONIT_PATHS = (
    "/usr/bin/catatonit",
    "/usr/libexec/podman/catatonit",
    "/usr/lib/podman/catatonit",
    "/usr/libexec/catatonit/catatonit",
    "/usr/libexec/catatonit",
)
_EXECUTABLES = {
    "podman": _PODMAN_PATHS,
    "conmon": _CONMON_PATHS,
    "crun": _CRUN_PATHS,
    "catatonit": _CATATONIT_PATHS,
}
_KERNEL_IMAGE_PATH = Path("/boot/vmlinuz-7.3.4+deb13-amd64")

_WAIT_ALL = 0x40000000  # Linux __WALL
_PEEKDATA, _CONT, _SYSCALL, _DETACH = 2, 7, 24, 17
_GETEVENTMSG, _SEIZE, _INTERRUPT, _LISTEN = 0x4201, 0x4206, 0x4207, 0x4208
_GET_SYSCALL_INFO = 0x420E
_FORK, _VFORK, _CLONE, _EXEC, _EXIT, _STOP = 1, 2, 3, 4, 6, 128
_F_ADD_SEALS = getattr(fcntl, "F_ADD_SEALS", 1033)
_F_GET_SEALS = getattr(fcntl, "F_GET_SEALS", 1034)
_FORK_EVENTS = {_FORK: "fork", _VFORK: "vfork", _CLONE: "clone"}
_OPTIONS = 1 | sum(1 << event for event in (*_FORK_EVENTS, _EXEC, _EXIT))
_SYSCALL_STOP = signal.SIGTRAP | 0x80
_GROUP_SIGNALS = {signal.SIGSTOP, signal.SIGTSTP, signal.SIGTTIN, signal.SIGTTOU}
_OP_ENTRY, _OP_EXIT = 1, 2
_AUDIT_ARCH_X86_64 = 0xC000003E
_SYS_SECCOMP, _SYS_PRCTL = 317, 157
_SYS_FCNTL, _SYS_MEMFD_CREATE, _SYS_EXECVEAT = 72, 319, 322
_SYS_OPEN_TREE, _SYS_MOUNT_SETATTR = 428, 442
_AT_EMPTY_PATH = 0x1000
_CRUN_SELF_EXE = b"/proc/self/exe\0"
_CRUN_OPEN_TREE_FLAGS = 0x800 | os.O_CLOEXEC | 1  # AT_NO_AUTOMOUNT | CLOEXEC | CLONE
_CRUN_MOUNT_ATTR = struct.pack("<4Q", 1, 0, 0, 0)  # MOUNT_ATTR_RDONLY only
_PUTENV_MEMORY_CALLS = frozenset({9, 11, 12, 25})  # mmap, munmap, brk, mremap
_CRUN_BYTES = 618536
_CRUN_MEMFD_NAME = b"crun_cloned:/proc/self/exe\0"
_CRUN_MEMFD_LINK = "/memfd:crun_cloned:/proc/self/exe (deleted)"
_CRUN_MEMFD_FLAGS = 3  # MFD_CLOEXEC | MFD_ALLOW_SEALING
_CRUN_SEALS = 15  # F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE
_READ_PIN = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
_MAX_SECONDS, _DETACH_SECONDS = 45.0, 5.0
_MAX_TASKS, _MAX_STOPS, _MAX_ROWS, _MAX_DEPTH = 512, 120_000, 32, 24
_MAX_PROC_BYTES, _MAX_MAPS_BYTES, _MAX_BPF_INSNS = 65536, 512 * 1024, 4096
_MAX_REPORT_BYTES = 16384
_HEX64 = re.compile(r"[0-9a-f]{64}")
_LIBSECCOMP_MAP = re.compile(
    r"^/usr/lib/x86_64-linux-gnu/libseccomp\.so\.2(?:\.[0-9]+)*$"
)
_MAP_ROW = re.compile(
    rb"^([0-9a-f]{1,16})-([0-9a-f]{1,16}) ([r-][w-][x-][ps]) "
    rb"[0-9a-f]{1,16} ([0-9a-f]{2,4}):([0-9a-f]{2,4}) ([0-9]+)(?:[ \t]+(.*))?$"
)
_BOOTSTRAP = """\
import sys
sys.path.insert(0, sys.argv[1])
from importlib import import_module
sys.exit(import_module(sys.argv[2])._child(sys.argv[3:]))
"""


class CrunTraceError(ValueError):
    def __init__(self, reason="crun-trace-unverified"):
        self.reason = reason
        super().__init__(
            "The creation-time Studio crun seccomp measurement could not be verified."
        )


def _require(ok, reason="crun-trace-unverified"):
    if not ok:
        raise CrunTraceError(reason)


def _libc():
    lib = ctypes.CDLL(None, use_errno=True)
    lib.ptrace.argtypes = (
        ctypes.c_uint,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_void_p,
    )
    lib.ptrace.restype = ctypes.c_long
    return lib


def _ptrace(lib, request, tid, addr=0, data=0):
    ctypes.set_errno(0)
    result = lib.ptrace(request, tid, addr, data)
    if result == -1 and ctypes.get_errno():
        raise CrunTraceError("ptrace_request_failed")
    return result


def _event_message(lib, tid):
    value = ctypes.c_ulong()
    _ptrace(lib, _GETEVENTMSG, tid, 0, ctypes.byref(value))
    return value.value


def _proc_bytes(path, limit=_MAX_PROC_BYTES):
    with open(path, "rb") as stream:
        raw = stream.read(limit + 1)
    _require(len(raw) <= limit, "proc_record_limit")
    return raw


def _start_ticks(tid):
    raw = _proc_bytes(f"/proc/{tid}/stat", 4096)
    prefix, separator, tail = raw.rpartition(b") ")
    fields = tail.split()
    _require(
        separator
        and prefix.startswith(f"{tid} (".encode("ascii"))
        and len(fields) > 19
        and re.fullmatch(rb"[1-9][0-9]{0,19}", fields[19]),
        "task_identity_unverified",
    )
    return int(fields[19])


def _file_id(info):
    return info.st_dev, info.st_ino


def _fdinfo(tid, fd):
    record = {}
    wanted = {b"mnt_id", b"flags", b"ino"}
    for line in _proc_bytes(f"/proc/{tid}/fdinfo/{fd}", 4096).splitlines():
        key, separator, value = line.partition(b":")
        if separator and key in wanted:
            _require(key not in record, "duplicate_fdinfo_field")
            record[key] = value
    return record


def _fd_mount_id(record):
    mount_id = int(record[b"mnt_id"])
    _require(mount_id > 0, "invalid_fdinfo_mount_id")
    return mount_id


def _mount_id(fd):
    return _fd_mount_id(_fdinfo("self", fd))


def _release_signal(status):
    sig = os.WSTOPSIG(status)
    return 0 if status >> 16 or sig == _SYSCALL_STOP else sig


def _sha256_fd(
    fd, *, expected_size=None, expected_digest=None, deadline=None, stop_check=None
):
    before = os.fstat(fd)
    _require(stat.S_ISREG(before.st_mode), "file_not_regular")
    if expected_size is not None:
        _require(before.st_size == expected_size, "file_size_mismatch")
    _require(0 < before.st_size <= 128 * 1024 * 1024, "file_size_out_of_range")
    digest = hashlib.sha256()
    offset = 0
    while offset < before.st_size:
        if stop_check is not None and stop_check():
            raise CrunTraceError("digest_interrupted")
        if deadline is not None and monotonic() >= deadline:
            raise CrunTraceError("digest_timeout")
        size = min(65536, before.st_size - offset)
        chunk = os.pread(fd, size, offset)
        _require(len(chunk) == size, "short_read")
        digest.update(chunk)
        offset += size
    after = os.fstat(fd)
    _require(
        (
            before.st_dev,
            before.st_ino,
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
        )
        == (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        ),
        "file_changed_during_digest",
    )
    hex_digest = digest.hexdigest()
    if expected_digest is not None:
        _require(hex_digest == expected_digest, "file_digest_mismatch")
    return hex_digest, _file_id(after)


def _parse_maps(raw):
    """Parse /proc/<tid>/maps into sorted (start, end, perms, dev, inode, path) rows."""
    _require(raw and raw.endswith(b"\n"), "invalid_maps")
    rows = []
    previous_end = 0
    for line in raw.splitlines():
        match = _MAP_ROW.fullmatch(line)
        _require(match is not None, "invalid_maps_row")
        start = int(match[1], 16)
        end = int(match[2], 16)
        _require(previous_end <= start < end, "invalid_maps_range")
        previous_end = end
        perms = match[3].decode("ascii")
        dev = (int(match[4], 16), int(match[5], 16))
        inode = int(match[6])
        path = os.fsdecode(match[7].strip()) if match[7] else ""
        rows.append((start, end, perms, dev, inode, path))
    return rows


def _verify_private_range(rows, address, length):
    """Require [address, address + length) to reside strictly in private VMAs.

    Shared mappings ('s') are refused unconditionally so no external task can
    modify struct sock_fprog or its filter instructions between SYSCALL_ENTRY
    and the kernel's copy_from_user. File-backed private mappings are accepted
    only when read-only (no writable file-backed CoW ambiguity).
    """
    _require(
        type(address) is int
        and type(length) is int
        and address >= 4096
        and length > 0
        and address + length < (1 << 64),
        "invalid_filter_pointer",
    )
    cursor = address
    target_end = address + length
    for start, end, perms, dev, inode, path in rows:
        if end <= cursor:
            continue
        if start > cursor:
            raise CrunTraceError("filter_memory_unmapped")
        # Must be readable and private (never 's' shared).
        _require(perms[0] == "r" and perms[3] == "p", "filter_memory_not_private")
        if inode == 0:
            _require(
                dev == (0, 0)
                and (
                    path == ""
                    or path in ("[heap]", "[stack]")
                    or path.startswith("[anon:")
                ),
                "filter_memory_unexpected_anon",
            )
        else:
            # Read-only private mapping (e.g. ELF rodata); reject writable file maps.
            _require(perms[1] == "-", "filter_memory_writable_file_map")
        cursor = min(end, target_end)
        if cursor >= target_end:
            return
    raise CrunTraceError("filter_memory_unmapped")


def _expected_host_root_uid():
    """Return the st_uid value that host UID 0 maps to in this user namespace."""
    uid_map = [
        tuple(map(int, line.split()))
        for line in _proc_bytes("/proc/self/uid_map", 4096).splitlines()
    ]
    for inside, outside, count in uid_map:
        if outside == 0 and count > 0:
            return inside
    raw = _proc_bytes("/proc/sys/kernel/overflowuid", 32).strip()
    _require(re.fullmatch(rb"[1-9][0-9]{0,9}", raw) is not None, "overflowuid_invalid")
    return int(raw)


def _verify_mapped_libseccomp(rows, expected_digest, *, deadline=None, stop_check=None):
    """Verify the exact libseccomp shared object mapped in crun's address space."""
    matches = []
    for _, _, perms, dev, inode, path in rows:
        if not path or inode == 0:
            continue
        if "libseccomp" in Path(path).name:
            _require(
                _LIBSECCOMP_MAP.fullmatch(path) is not None,
                "unexpected_libseccomp_path",
            )
            _require(perms[3] == "p", "libseccomp_shared_mapping")
            matches.append((path, dev, inode))
    _require(bool(matches), "libseccomp_not_mapped")
    paths = {item[0] for item in matches}
    identities = {(os.makedev(item[1][0], item[1][1]), item[2]) for item in matches}
    _require(len(paths) == 1 and len(identities) == 1, "ambiguous_libseccomp_mapping")
    (lib_path,) = paths
    (expected_id,) = identities
    host_root = _expected_host_root_uid()
    fd = os.open(lib_path, _READ_PIN | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        _require(
            stat.S_ISREG(info.st_mode)
            and info.st_uid == host_root
            and not info.st_mode & (0o022 | stat.S_ISUID | stat.S_ISGID)
            and _file_id(info) == expected_id,
            "libseccomp_identity_mismatch",
        )
        digest, _ = _sha256_fd(
            fd,
            expected_digest=expected_digest,
            deadline=deadline,
            stop_check=stop_check,
        )
        return digest
    finally:
        os.close(fd)


@dataclass
class _Reexec:
    source: dict
    waiting: str | None = None
    tracee_fd: int | None = None
    pin: int | None = None
    sealed: bool = False
    had_birth: bool = False
    source_mount: int | None = None
    bind_mount: int | None = None
    bind_mount_flags: int | None = None
    bind_readonly: bool = False


@dataclass
class _Task:
    role: str = "gate"
    scope: str | None = None
    edges: tuple = ()
    anchors: tuple = ()
    pending: dict | None = None
    exiting: bool = False
    interrupted: bool = False
    incarnation_changed: bool = False
    crun_image: tuple | None = None
    reexec: _Reexec | None = None
    reexec_index: int | None = None
    libseccomp_sha256: str | None = None


class _Observer:
    def __init__(self, cid, podman_path, *, deadline):
        self.cid = cid.encode("ascii")
        self.podman_path = podman_path
        self.lib = _libc()
        self.pins = []
        self.images = {}
        self.digests = {}
        self.crun_install = None
        self.reexec_pins = []
        self.key = os.urandom(32)
        self.deadline = deadline
        self.stop_requested = False
        self.tasks = {}
        self.held = {}
        self.root = None
        self.root_exec = None
        self.root_status = None
        self.boot_id = None
        self.runtime_execs = []
        self.crun_self_reexecs = []
        self.filters = []
        self.handoffs = []
        self.task_count = 0
        self.stop_count = 0

    def close(self):
        for fd in (*self.pins, *self.reexec_pins):
            try:
                os.close(fd)
            except OSError:
                pass
        self.pins.clear()
        self.reexec_pins.clear()

    def _stop_check(self):
        return self.stop_requested

    def configure(self):
        _require(
            os.uname().machine == "x86_64"
            and ctypes.sizeof(ctypes.c_void_p) == 8
            and sys.byteorder == "little",
            "unsupported_arch",
        )
        uid_map = [
            tuple(map(int, line.split()))
            for line in _proc_bytes("/proc/self/uid_map", 4096).splitlines()
        ]
        _require(
            os.geteuid() == 0
            and bool(uid_map)
            and uid_map[0][0] == 0
            and uid_map[0][1] != 0
            and sum(count for _, _, count in uid_map) > 1,
            "rootless_subuid_namespace_required",
        )
        raw_boot = _proc_bytes("/proc/sys/kernel/random/boot_id", 80).strip()
        _require(
            re.fullmatch(rb"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", raw_boot)
            is not None,
            "boot_identity_unavailable",
        )
        self.boot_id = raw_boot.decode("ascii").replace("-", "")
        expected_role_digests = {
            "podman": loader._NATIVE_DIGESTS[0],
            "crun": loader._NATIVE_DIGESTS[1],
            "catatonit": loader._NATIVE_DIGESTS[3],
        }
        paths_by_role = dict(_EXECUTABLES)
        paths_by_role["podman"] = (self.podman_path,)
        host_root = _expected_host_root_uid()
        for role, paths in paths_by_role.items():
            for path in paths:
                try:
                    fd = os.open(
                        path,
                        _READ_PIN
                        if role in expected_role_digests
                        else os.O_PATH | os.O_CLOEXEC,
                    )
                except FileNotFoundError:
                    continue
                self.pins.append(fd)
                info = os.fstat(fd)
                _require(
                    stat.S_ISREG(info.st_mode)
                    and info.st_uid == host_root
                    and not info.st_mode & (0o022 | stat.S_ISUID | stat.S_ISGID)
                    and bool(info.st_mode & 0o111),
                    "stock_executable_unavailable",
                )
                identity = _file_id(info)
                if role in expected_role_digests:
                    digest, verified_id = _sha256_fd(
                        fd,
                        expected_size=_CRUN_BYTES if role == "crun" else None,
                        expected_digest=expected_role_digests[role],
                        deadline=self.deadline,
                        stop_check=self._stop_check,
                    )
                    _require(verified_id == identity, f"{role}_identity_mismatch")
                    self.digests[role] = digest
                    if role == "crun":
                        self.crun_install = fd
                _require(
                    identity not in self.images or self.images[identity] == role,
                    "ambiguous_executable_identity",
                )
                self.images[identity] = role
            _require(role in self.images.values(), "stock_executable_unavailable")

    def launch(self, old_mask):
        _require(not self.stop_requested, "interrupted")
        _require(monotonic() < self.deadline, "observation_timeout")
        read_gate, write_gate = os.pipe2(os.O_CLOEXEC)
        devnull = None
        try:
            devnull = os.open("/dev/null", os.O_RDWR | os.O_CLOEXEC)
            self.root = os.fork()
            if self.root == 0:
                try:
                    signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)
                    for signum in (
                        signal.SIGINT,
                        signal.SIGTERM,
                        signal.SIGHUP,
                        signal.SIGQUIT,
                        signal.SIGPIPE,
                        signal.SIGXFSZ,
                    ):
                        signal.signal(signum, signal.SIG_DFL)
                    os.close(write_gate)
                    if os.read(read_gate, 1) != b"1":
                        os._exit(125)
                    for stream in (0, 1, 2):
                        os.dup2(devnull, stream)
                    os.execv(
                        self.podman_path,
                        [
                            self.podman_path,
                            "--remote=false",
                            "start",
                            self.cid.decode("ascii"),
                        ],
                    )
                except BaseException:
                    os._exit(126)
            _ptrace(self.lib, _SEIZE, self.root, 0, _OPTIONS)
            self.tasks[self.root] = _Task()
            self.task_count = 1
            _require(not self.stop_requested, "interrupted")
            os.write(write_gate, b"1")
        finally:
            os.close(write_gate)
            os.close(read_gate)
            if devnull is not None:
                os.close(devnull)

    def snapshot(self, tid, crun_image=None, *, single_thread=False):
        base = f"/proc/{tid}"
        began = _start_ticks(tid)
        status = dict(
            line.split(b":", 1)
            for line in _proc_bytes(base + "/status").splitlines()
            if b":" in line
        )
        _require(
            int(status[b"TracerPid"]) == os.getpid() and int(status[b"Pid"]) == tid,
            "task_identity_unverified",
        )
        if single_thread:
            _require(
                int(status[b"Threads"]) == 1 and int(status[b"Tgid"]) == tid,
                "task_not_single_threaded",
            )
        image = _file_id(os.stat(base + "/exe"))
        pidns = _file_id(os.stat(base + "/ns/pid"))
        cmdline = _proc_bytes(base + "/cmdline")
        _require(
            bool(cmdline) and cmdline.endswith(b"\0") and began == _start_ticks(tid),
            "task_identity_unverified",
        )
        identity = {
            "tid": tid,
            "tgid": int(status[b"Tgid"]),
            "start_ticks": began,
            "pid_namespace": pidns,
            "namespace_tids": tuple(map(int, status[b"NSpid"].split())),
        }
        _require(
            bool(identity["namespace_tids"]) and identity["namespace_tids"][0] == tid,
            "task_identity_unverified",
        )
        view = {
            "identity": identity,
            "exe_role": "crun" if image == crun_image else self.images.get(image),
            "exe_device_inode": image,
            "cmdline_run_fingerprint": hmac.digest(self.key, cmdline, "sha256").hex(),
            "seccomp_mode": int(status[b"Seccomp"]),
            "seccomp_filters": (
                int(status[b"Seccomp_filters"])
                if b"Seccomp_filters" in status
                else None
            ),
        }
        return view, cmdline[:-1].split(b"\0")

    def _pin_exec_role(self, tid):
        image = _file_id(os.stat(f"/proc/{tid}/exe"))
        if image not in self.images:
            return None, ()
        return self.snapshot(tid)

    def _detach(self, tid, status):
        _ptrace(self.lib, _DETACH, tid, 0, _release_signal(status))
        self.tasks.pop(tid)
        self.held.pop(tid)

    def _resume(self, tid, command, sig=0):
        _ptrace(self.lib, command, tid, 0, sig)
        self.held.pop(tid)

    def _bind_event(self, tid, status, cleanup):
        event = status >> 16
        if event == _EXEC:
            former = _event_message(self.lib, tid)
            if former != tid:
                if former in self.tasks:
                    task = self.tasks.pop(former)
                    self.held.pop(former, None)
                    self.tasks[tid] = task
                elif not cleanup:
                    raise CrunTraceError("exec_former_tid_unverified")
                if tid in self.tasks:
                    self.tasks[tid].incarnation_changed = True
                    self.tasks[tid].pending = None
        task = self.tasks.get(tid)
        if task is None or event not in _FORK_EVENTS:
            return
        child = _event_message(self.lib, tid)
        _require(child > 0 and child != tid, "invalid_birth_event")
        if child in self.tasks:
            if cleanup:
                return
            raise CrunTraceError("duplicate_birth_event")
        newborn = _Task(
            role=task.role,
            scope=task.scope,
            anchors=task.anchors,
            crun_image=task.crun_image,
            reexec_index=task.reexec_index,
            libseccomp_sha256=task.libseccomp_sha256,
        )
        self.tasks[child] = newborn
        self.task_count += 1
        if cleanup:
            return
        if task.reexec:
            _require(
                not task.reexec.waiting and task.reexec.pin is None,
                "crun_reexec_unexpected_birth",
            )
            task.reexec.had_birth = True
        _require(
            self.task_count <= _MAX_TASKS and len(task.edges) < _MAX_DEPTH,
            "trace_task_limit",
        )
        newborn.edges = (
            *task.edges,
            {
                "from_tid": tid,
                "from_start_ticks": _start_ticks(tid),
                "to_tid": child,
                "event": _FORK_EVENTS[event],
            },
        )

    def _conmon_target(self, argv):
        matches = []
        for index, arg in enumerate(argv[1:], start=1):
            if arg in {b"-c", b"--cid"}:
                matches.append(argv[index + 1] if index + 1 < len(argv) else None)
            elif arg.startswith(b"--cid="):
                matches.append(arg.removeprefix(b"--cid="))
        return matches == [self.cid]

    def _on_exec(self, tid, task, status):
        if task.reexec and task.reexec.waiting == "execveat":
            self._finish_reexec(tid, task)
            self._resume(tid, _SYSCALL)
            return
        view, argv = self._pin_exec_role(tid)
        role = view["exe_role"] if view else None
        if tid == self.root:
            _require(
                role == "podman"
                and argv
                == [
                    os.fsencode(self.podman_path),
                    b"--remote=false",
                    b"start",
                    self.cid,
                ],
                "exact_start_exec_unverified",
            )
            self.root_exec = view
            task.role = "podman"
        elif role == "conmon" and task.role == "podman" and self._conmon_target(argv):
            task.role = "conmon"
        elif (
            role == "crun"
            and task.role in {"podman", "conmon"}
            and self.cid in argv[1:]
        ):
            _require(not task.incarnation_changed, "crun_reexec_incarnation_mismatch")
            fd = os.open(f"/proc/{tid}/exe", _READ_PIN)
            try:
                _, image = _sha256_fd(
                    fd,
                    expected_size=_CRUN_BYTES,
                    expected_digest=loader._NATIVE_DIGESTS[1],
                    deadline=self.deadline,
                    stop_check=self._stop_check,
                )
            finally:
                os.close(fd)
            _require(image == view["exe_device_inode"], "crun_exec_identity_mismatch")
            task.scope = "via_conmon" if task.role == "conmon" else "direct_from_podman"
            task.role = "crun"
            task.crun_image = image
            task.reexec = _Reexec(source=view)
        elif role == "catatonit" and task.role == "crun":
            _require(len(self.handoffs) < _MAX_ROWS, "report_limit")
            fd = os.open(f"/proc/{tid}/exe", _READ_PIN)
            try:
                _, cat_image = _sha256_fd(
                    fd,
                    expected_digest=loader._NATIVE_DIGESTS[3],
                    deadline=self.deadline,
                    stop_check=self._stop_check,
                )
            finally:
                os.close(fd)
            _require(
                cat_image == view["exe_device_inode"], "catatonit_identity_mismatch"
            )
            self.handoffs.append(
                {
                    "scope": task.scope,
                    "exec": view,
                    "crun_self_reexec_index": task.reexec_index,
                    "libseccomp_sha256": task.libseccomp_sha256,
                    "exec_tid_unchanged": not task.incarnation_changed,
                    "filter_rows": [
                        index
                        for index, row in enumerate(self.filters)
                        if row["crun_self_reexec_index"] == task.reexec_index
                        and not task.incarnation_changed
                        and row["entry"]["identity"] == view["identity"]
                    ],
                }
            )
            self._detach(tid, status)
            return
        else:
            _require(task.reexec is None, "crun_reexec_without_verified_execveat")
            self._detach(tid, status)
            return
        task.anchors = (*task.anchors, view)
        if role in {"conmon", "crun"}:
            _require(len(self.runtime_execs) < _MAX_ROWS, "report_limit")
            self.runtime_execs.append({"exec": view, "scope": task.scope})
        self._resume(tid, _SYSCALL if task.role == "crun" else _CONT)

    def _open_reexec_memfd(self, tid, tracee_fd):
        path = f"/proc/{tid}/fd/{tracee_fd}"
        try:
            _require(
                os.readlink(path) == _CRUN_MEMFD_LINK, "crun_reexec_unexpected_memfd"
            )
            fd = os.open(path, _READ_PIN)
        except OSError:
            raise CrunTraceError("crun_reexec_memfd_unavailable") from None
        try:
            info = os.fstat(fd)
            record = _fdinfo(tid, tracee_fd)
            flags = int(record[b"flags"], 8)
            _require(
                stat.S_ISREG(info.st_mode)
                and info.st_nlink == 0
                and _file_id(info) not in self.images
                and _file_id(info) == _file_id(os.stat(path))
                and int(record[b"ino"]) == info.st_ino
                and (flags & os.O_ACCMODE) == os.O_RDWR
                and bool(flags & os.O_CLOEXEC)
                and os.readlink(path) == _CRUN_MEMFD_LINK,
                "crun_reexec_unexpected_memfd",
            )
            return fd
        except (OSError, KeyError, ValueError):
            os.close(fd)
            raise CrunTraceError("crun_reexec_memfd_metadata_unavailable") from None
        except BaseException:
            os.close(fd)
            raise

    def _check_reexec_memfd(self, tid, state, seals):
        fresh = self._open_reexec_memfd(tid, state.tracee_fd)
        try:
            _require(
                _file_id(os.fstat(fresh)) == _file_id(os.fstat(state.pin)),
                "crun_reexec_memfd_substituted",
            )
            _require(
                fcntl.fcntl(state.pin, _F_GET_SEALS) == seals,
                "crun_reexec_seals_mismatch",
            )
        finally:
            os.close(fresh)

    def _check_bind_scope(self, tid):
        try:
            ours = _file_id(os.stat("/proc/self/ns/mnt"))
            _require(
                _file_id(os.stat(f"/proc/{tid}/ns/mnt")) == ours, "crun_bind_cross_root"
            )
            roots = []
            for subject in ("self", tid):
                fd = os.open(f"/proc/{subject}/root", os.O_PATH | os.O_CLOEXEC)
                try:
                    roots.append((_file_id(os.fstat(fd)), _mount_id(fd)))
                finally:
                    os.close(fd)
            _require(roots[0] == roots[1], "crun_bind_cross_root")
        except (OSError, KeyError, ValueError):
            raise CrunTraceError("crun_bind_root_metadata_unavailable") from None

    def _check_reexec_source(self, tid, state, *, bind=False):
        view, _ = self.snapshot(tid, single_thread=bind)
        source = state.source
        _require(
            view["identity"] == source["identity"]
            and view["exe_device_inode"] == source["exe_device_inode"]
            and view["cmdline_run_fingerprint"] == source["cmdline_run_fingerprint"],
            "crun_reexec_source_mismatch",
        )
        if bind:
            self._check_bind_scope(tid)
            try:
                fd = os.open(f"/proc/{tid}/exe", _READ_PIN)
                try:
                    current_mount = _mount_id(fd)
                    _require(
                        _file_id(os.fstat(fd)) == source["exe_device_inode"]
                        and current_mount == _mount_id(self.crun_install)
                        and (
                            state.source_mount is None
                            or current_mount == state.source_mount
                        )
                        and not (os.fstatvfs(fd).f_flag & os.ST_RDONLY),
                        "crun_bind_source_mismatch",
                    )
                    if state.source_mount is None:
                        _sha256_fd(
                            fd,
                            expected_size=_CRUN_BYTES,
                            expected_digest=loader._NATIVE_DIGESTS[1],
                            deadline=self.deadline,
                            stop_check=self._stop_check,
                        )
                        state.source_mount = current_mount
                finally:
                    os.close(fd)
            except (OSError, KeyError, ValueError):
                raise CrunTraceError("crun_bind_source_metadata_unavailable") from None

    def _open_reexec_bind(self, tid, state):
        path = f"/proc/{tid}/fd/{state.tracee_fd}"
        try:
            fd = os.open(path, _READ_PIN)
        except OSError:
            raise CrunTraceError("crun_bind_descriptor_unavailable") from None
        try:
            record = _fdinfo(tid, state.tracee_fd)
            info = os.fstat(fd)
            current_mount = _mount_id(fd)
            _require(
                stat.S_ISREG(info.st_mode)
                and _file_id(info) == state.source["exe_device_inode"]
                and int(record[b"ino"]) == info.st_ino
                and int(record[b"flags"], 8) == (os.O_PATH | os.O_CLOEXEC)
                and _fd_mount_id(record) == current_mount
                and current_mount != state.source_mount
                and (state.bind_mount is None or current_mount == state.bind_mount),
                "crun_bind_descriptor_mismatch",
            )
            return fd, current_mount
        except (OSError, KeyError, ValueError):
            os.close(fd)
            raise CrunTraceError("crun_bind_descriptor_metadata_unavailable") from None
        except BaseException:
            os.close(fd)
            raise

    def _check_bind_mount(self, fd, state, readonly):
        expected_flags = state.bind_mount_flags | (os.ST_RDONLY if readonly else 0)
        try:
            _require(_mount_id(fd) == state.bind_mount, "crun_bind_mount_mismatch")
            _require(
                os.fstatvfs(fd).f_flag == expected_flags,
                "crun_bind_mount_flags_mismatch",
            )
        except (OSError, KeyError, ValueError):
            raise CrunTraceError("crun_bind_mount_metadata_unavailable") from None

    def _check_reexec_bind(self, tid, state, readonly):
        fd, _ = self._open_reexec_bind(tid, state)
        try:
            self._check_bind_mount(fd, state, readonly)
            self._check_bind_mount(state.pin, state, readonly)
        finally:
            os.close(fd)

    def _reexec_entry(self, tid, task, number, args):
        state = task.reexec
        _require(state.waiting is None, "crun_reexec_unpaired_syscall")
        if state.bind_mount is not None:
            if state.bind_readonly and number in _PUTENV_MEMORY_CALLS:
                return
            expected = _SYS_EXECVEAT if state.bind_readonly else _SYS_MOUNT_SETATTR
            _require(number == expected, "crun_bind_unexpected_syscall")
        if number == _SYS_OPEN_TREE:
            _require(
                not state.had_birth
                and state.pin is None
                and state.source_mount is None
                and (args[0] & 0xFFFFFFFF) == 0xFFFFFFFF
                and args[2] == _CRUN_OPEN_TREE_FLAGS
                and self._peek(tid, args[1], len(_CRUN_SELF_EXE)) == _CRUN_SELF_EXE,
                "crun_bind_open_tree_mismatch",
            )
            self._check_reexec_source(tid, state, bind=True)
            state.waiting = "open_tree"
        elif number == _SYS_MOUNT_SETATTR:
            _require(
                state.bind_mount is not None
                and not state.bind_readonly
                and args[0] == state.tracee_fd
                and args[2] == _AT_EMPTY_PATH
                and args[4] == len(_CRUN_MOUNT_ATTR)
                and self._peek(tid, args[1], 1) == b"\0"
                and self._peek(tid, args[3], len(_CRUN_MOUNT_ATTR)) == _CRUN_MOUNT_ATTR,
                "crun_bind_mount_setattr_mismatch",
            )
            self._check_reexec_source(tid, state, bind=True)
            self._check_reexec_bind(tid, state, readonly=False)
            state.waiting = "mount_setattr"
        elif number == _SYS_MEMFD_CREATE:
            _require(
                not state.had_birth
                and state.pin is None
                and args[1] == _CRUN_MEMFD_FLAGS
                and self._peek(tid, args[0], len(_CRUN_MEMFD_NAME)) == _CRUN_MEMFD_NAME,
                "crun_reexec_memfd_create_mismatch",
            )
            state.waiting = "memfd_create"
        elif (
            number == _SYS_FCNTL
            and args[0] == state.tracee_fd
            and args[1] == _F_ADD_SEALS
        ):
            _require(
                not state.sealed and args[2] == _CRUN_SEALS,
                "crun_reexec_seals_mismatch",
            )
            self._check_reexec_memfd(tid, state, 0)
            state.waiting = "add_seals"
        elif number == _SYS_EXECVEAT:
            _require(
                state.sealed or state.bind_readonly, "crun_reexec_route_unverified"
            )
            _require(
                args[0] == state.tracee_fd
                and args[4] == _AT_EMPTY_PATH
                and bool(args[2])
                and self._peek(tid, args[1], 1) == b"\0",
                "crun_reexec_execveat_mismatch",
            )
            self._check_reexec_source(tid, state, bind=state.bind_readonly)
            if state.bind_readonly:
                self._check_reexec_bind(tid, state, readonly=True)
            else:
                self._check_reexec_memfd(tid, state, _CRUN_SEALS)
            _sha256_fd(
                state.pin,
                expected_size=_CRUN_BYTES,
                expected_digest=loader._NATIVE_DIGESTS[1],
                deadline=self.deadline,
                stop_check=self._stop_check,
            )
            state.waiting = "execveat"

    def _reexec_return(self, tid, state, returned, is_error):
        call = state.waiting
        state.waiting = None
        _require(call != "execveat", "crun_reexec_execveat_without_exec_event")
        if call == "open_tree":
            if is_error:
                _require(
                    -4095 <= returned < 0 and returned not in {-512, -513, -514, -516},
                    "crun_bind_open_tree_result_invalid",
                )
                return
            _require(0 <= returned < (1 << 31), "crun_bind_open_tree_result_invalid")
            _require(len(self.reexec_pins) < _MAX_ROWS, "report_limit")
            self._check_reexec_source(tid, state, bind=True)
            state.tracee_fd = returned
            state.pin, state.bind_mount = self._open_reexec_bind(tid, state)
            self.reexec_pins.append(state.pin)
            try:
                state.bind_mount_flags = os.fstatvfs(state.pin).f_flag
            except OSError:
                raise CrunTraceError("crun_bind_mount_metadata_unavailable") from None
            _require(
                not (state.bind_mount_flags & os.ST_RDONLY),
                "crun_bind_initial_mount_readonly",
            )
        elif call == "mount_setattr":
            _require(not is_error and returned == 0, "crun_bind_mount_setattr_failed")
            self._check_reexec_source(tid, state, bind=True)
            self._check_reexec_bind(tid, state, readonly=True)
            state.bind_readonly = True
        elif call == "memfd_create":
            _require(
                not is_error and 0 <= returned < (1 << 31),
                "crun_reexec_memfd_create_failed",
            )
            _require(len(self.reexec_pins) < _MAX_ROWS, "report_limit")
            state.tracee_fd = returned
            state.pin = self._open_reexec_memfd(tid, returned)
            self.reexec_pins.append(state.pin)
            _require(os.fstat(state.pin).st_size == 0, "crun_reexec_memfd_not_new")
            _require(
                fcntl.fcntl(state.pin, _F_GET_SEALS) == 0,
                "crun_reexec_seals_mismatch",
            )
        elif call == "add_seals":
            _require(not is_error and returned == 0, "crun_reexec_add_seals_failed")
            self._check_reexec_memfd(tid, state, _CRUN_SEALS)
            state.sealed = True

    def _finish_reexec(self, tid, task):
        state = task.reexec
        _require(
            not task.incarnation_changed and (state.sealed or state.bind_readonly),
            "crun_reexec_incarnation_mismatch",
        )
        expected = _file_id(os.fstat(state.pin))
        path = f"/proc/{tid}/exe"
        try:
            if state.sealed:
                _require(
                    os.readlink(path) == _CRUN_MEMFD_LINK,
                    "crun_reexec_executed_descriptor_mismatch",
                )
            fd = os.open(path, _READ_PIN)
        except OSError:
            raise CrunTraceError(
                "crun_reexec_executed_descriptor_unavailable"
            ) from None
        try:
            _require(
                _file_id(os.fstat(fd)) == expected,
                "crun_reexec_executed_descriptor_mismatch",
            )
            if state.bind_readonly:
                self._check_bind_scope(tid)
                self._check_bind_mount(fd, state, readonly=True)
                self._check_bind_mount(state.pin, state, readonly=True)
            else:
                _require(
                    fcntl.fcntl(fd, _F_GET_SEALS) == _CRUN_SEALS,
                    "crun_reexec_executed_descriptor_mismatch",
                )
            _sha256_fd(
                fd,
                expected_size=_CRUN_BYTES,
                expected_digest=loader._NATIVE_DIGESTS[1],
                deadline=self.deadline,
                stop_check=self._stop_check,
            )
            view, _ = self.snapshot(tid, expected, single_thread=state.bind_readonly)
            _require(
                view["exe_device_inode"] == expected
                and view["identity"] == state.source["identity"]
                and view["cmdline_run_fingerprint"]
                == state.source["cmdline_run_fingerprint"],
                "crun_reexec_incarnation_mismatch",
            )
        finally:
            os.close(fd)
        task.reexec_index = len(self.crun_self_reexecs)
        self.crun_self_reexecs.append(
            {
                "scope": task.scope,
                "route": "readonly_bind" if state.bind_readonly else "sealed_memfd",
                "image_sha256": loader._NATIVE_DIGESTS[1],
            }
        )
        task.anchors = (*task.anchors, view)
        task.crun_image = expected
        task.reexec = None

    def _peek(self, tid, address, length):
        _require(
            address >= 4096 and length > 0 and address + length < (1 << 64),
            "invalid_filter_pointer",
        )
        aligned = address & ~7
        value = bytearray()
        for word_address in range(aligned, address + length, 8):
            _require(
                not self.stop_requested and monotonic() < self.deadline,
                "filter_read_interrupted",
            )
            word = _ptrace(self.lib, _PEEKDATA, tid, word_address)
            value.extend(struct.pack("<q", word))
        offset = address - aligned
        return bytes(value[offset : offset + length])

    def _syscall_stop(self, tid, task):
        info = ctypes.create_string_buffer(88)
        length = _ptrace(
            self.lib, _GET_SYSCALL_INFO, tid, len(info), ctypes.byref(info)
        )
        _require(length >= 24, "syscall_info_unavailable")
        op, arch = struct.unpack_from("<B3xI", info)
        _require(arch == _AUDIT_ARCH_X86_64, "unexpected_syscall_arch")
        if op == _OP_ENTRY and length >= 80:
            _require(task.pending is None, "unpaired_filter_stop")
            number, *args = struct.unpack_from("<7Q", info, 24)
            if task.reexec is not None:
                self._reexec_entry(tid, task, number, args)
            arg0, arg1, program = args[:3]
            if number == _SYS_SECCOMP and (arg0 & 0xFFFFFFFF) == 1:
                self._filter_entry(tid, task, arg1 & 0xFFFFFFFF, program)
            elif number == _SYS_PRCTL and (arg0 & 0xFFFFFFFF) == 22 and arg1 == 2:
                raise CrunTraceError("prctl_seccomp_fallback_unsupported")
            return
        _require(op == _OP_EXIT and length >= 33, "syscall_info_unavailable")
        reexec = task.reexec if task.reexec and task.reexec.waiting else None
        if task.pending is None and reexec is None:
            return
        returned, is_error = struct.unpack_from("<qB", info, 24)
        _require(is_error in (0, 1), "invalid_syscall_result")
        if reexec is not None:
            self._reexec_return(tid, reexec, returned, is_error)
            return
        row = task.pending
        task.pending = None
        view, _ = self.snapshot(tid, task.crun_image, single_thread=True)
        _require(
            view["identity"] == row["entry"]["identity"]
            and view["exe_device_inode"] == row["entry"]["exe_device_inode"],
            "filter_incarnation_mismatch",
        )
        row["exit"] = view
        row["raw_return"] = returned
        row["kernel_is_error"] = bool(is_error)
        row["matching_return_zero"] = returned == 0 and not is_error
        if row["matching_return_zero"]:
            _require(
                view["seccomp_mode"] == 2 and view["seccomp_filters"] == 1,
                "post_install_seccomp_count_mismatch",
            )

    def _filter_entry(self, tid, task, flags, program):
        _require(len(self.filters) < _MAX_ROWS, "report_limit")
        _require(
            task.reexec is None and task.reexec_index is not None,
            "filter_before_crun_reexec",
        )
        # Require single-threaded crun and empty inherited seccomp chain.
        view, _ = self.snapshot(tid, task.crun_image, single_thread=True)
        _require(
            view["exe_role"] == "crun"
            and view["exe_device_inode"] == task.crun_image
            and view["seccomp_mode"] == 0
            and view["seccomp_filters"] == 0,
            "filter_executable_or_chain_unverified",
        )
        maps_before = _parse_maps(_proc_bytes(f"/proc/{tid}/maps", _MAX_MAPS_BYTES))
        task.libseccomp_sha256 = _verify_mapped_libseccomp(
            maps_before,
            loader._NATIVE_DIGESTS[2],
            deadline=self.deadline,
            stop_check=self._stop_check,
        )
        _verify_private_range(maps_before, program, 16)
        count, code = struct.unpack("<H6xQ", self._peek(tid, program, 16))
        _require(1 <= count <= _MAX_BPF_INSNS, "instruction_count_out_of_range")
        _verify_private_range(maps_before, code, count * 8)
        copied = self._peek(tid, code, count * 8)
        # Re-verify single-threaded state and maps unchanged after PEEKDATA.
        after_peek, _ = self.snapshot(tid, task.crun_image, single_thread=True)
        maps_after = _parse_maps(_proc_bytes(f"/proc/{tid}/maps", _MAX_MAPS_BYTES))
        _require(
            after_peek["identity"] == view["identity"]
            and after_peek["exe_device_inode"] == view["exe_device_inode"]
            and maps_after == maps_before,
            "filter_writer_exclusion_unverified",
        )
        row = {
            "operation": loader._SECCOMP_SET_MODE_FILTER,
            "flags": flags,
            "scope": task.scope,
            "crun_self_reexec_index": task.reexec_index,
            "entry": view,
            "exit": None,
            "raw_return": None,
            "kernel_is_error": None,
            "matching_return_zero": False,
            "instruction_count": count,
            "filter_sha256": hashlib.sha256(copied).hexdigest(),
            "writer_excluded": True,
        }
        self.filters.append(row)
        task.pending = row

    def _collect_one(self, cleanup):
        for tid, status in self.held.items():
            if tid in self.tasks or status >> 16 == _EXEC:
                break
        else:
            return False
        self._bind_event(tid, status, cleanup)
        task = self.tasks.get(tid)
        _require(task is not None, "unattributed_exec_stop")
        if cleanup:
            self._detach(tid, status)
            return True
        event, sig = status >> 16, os.WSTOPSIG(status)
        state = task.reexec
        if (
            state
            and (state.bind_mount is not None or state.waiting == "open_tree")
            and not (not event and sig == _SYSCALL_STOP)
            and not (event == _EXEC and state.waiting == "execveat")
        ):
            raise CrunTraceError("crun_bind_interrupted")
        if (
            state
            and state.waiting == "execveat"
            and not (event == _EXEC or (not event and sig == _SYSCALL_STOP))
        ):
            raise CrunTraceError("crun_reexec_not_immediate")
        if event == _EXEC:
            self._on_exec(tid, task, status)
        elif event == _EXIT:
            task.exiting = True
            self._resume(tid, _CONT)
        elif event == _STOP and sig in _GROUP_SIGNALS:
            self._resume(tid, _LISTEN)
        else:
            if not event and sig == _SYSCALL_STOP and task.role == "crun":
                self._syscall_stop(tid, task)
            elif event and event not in _FORK_EVENTS and event != _STOP:
                raise CrunTraceError("unexpected_ptrace_event")
            self._resume(
                tid,
                _SYSCALL if task.role == "crun" else _CONT,
                _release_signal(status),
            )
        return True

    def _wait_one(self, deadline):
        try:
            tid, status = os.waitpid(-1, _WAIT_ALL | os.WNOHANG)
        except ChildProcessError:
            _require(
                not self.tasks
                and not self.held
                and not (self.root and self.root_status is None),
                "missing_wait_evidence",
            )
            return
        if tid == 0:
            timeout = min(0.05, max(0.0, deadline - monotonic()))
            signal.sigtimedwait({signal.SIGCHLD}, timeout)
        elif os.WIFSTOPPED(status):
            _require(tid not in self.held, "duplicate_wait_stop")
            self.held[tid] = status
            self.stop_count += 1
        elif os.WIFEXITED(status) or os.WIFSIGNALED(status):
            self.tasks.pop(tid, None)
            self.held.pop(tid, None)
            if tid == self.root:
                self.root_status = os.waitstatus_to_exitcode(status)
        else:
            raise CrunTraceError("unexpected_wait_status")

    def observe(self):
        while True:
            _require(not self.stop_requested, "interrupted")
            _require(monotonic() < self.deadline, "observation_timeout")
            _require(self.stop_count <= _MAX_STOPS, "trace_stop_limit")
            if self.root_status is not None and not self.held:
                if all(task.role == "conmon" for task in self.tasks.values()):
                    return
            if not self._collect_one(cleanup=False):
                self._wait_one(self.deadline)

    def release(self):
        deadline = monotonic() + _DETACH_SECONDS
        final_stop_count = self.stop_count + _MAX_TASKS * 4
        while self.tasks or self.held or (self.root and self.root_status is None):
            if monotonic() >= deadline or self.stop_count > final_stop_count:
                return False
            if self._collect_one(cleanup=True):
                continue
            for tid, task in self.tasks.items():
                if task.interrupted or task.exiting:
                    continue
                task.interrupted = True
                try:
                    _ptrace(self.lib, _INTERRUPT, tid)
                except CrunTraceError:
                    pass
            self._wait_one(deadline)
        return True


def _verify_kernel_and_lsms(*, deadline, stop_check=None):
    with ExitStack() as stack:
        proc = linux._keep(stack, os.open("/proc", loader._PATH_DIR))
        sysfs = linux._keep(stack, os.open("/sys", loader._PATH_DIR))
        securityfs = linux._keep(
            stack, os.open("/sys/kernel/security", loader._PATH_DIR)
        )
        _require(
            oci._kernel_attr(proc, b"sys/kernel/osrelease", 128)
            == loader._SUPPORTED_KERNEL_RELEASE + b"\n",
            "unsupported_kernel_release",
        )
        loader._check_kernel_build(sysfs)
        active_lsms = loader._lsm_names(securityfs)
        host_root = _expected_host_root_uid()
        kfd = linux._keep(stack, os.open(_KERNEL_IMAGE_PATH, _READ_PIN | os.O_NOFOLLOW))
        kinfo = os.fstat(kfd)
        _require(
            stat.S_ISREG(kinfo.st_mode)
            and kinfo.st_uid == host_root
            and not kinfo.st_mode & 0o022,
            "kernel_image_metadata_unverified",
        )
        kernel_sha, _ = _sha256_fd(
            kfd,
            expected_digest=loader._KERNEL_IMAGE_SHA256,
            deadline=deadline,
            stop_check=stop_check,
        )
    return kernel_sha, active_lsms


def _read_crun_artifacts(crun_root_path, cid, filter_sha256, init_pid, init_ticks):
    with ExitStack() as stack:
        crun_root = linux._keep(stack, os.open(crun_root_path, loader._PATH_DIR))
        info = os.fstat(crun_root)
        _require(
            stat.S_ISDIR(info.st_mode)
            and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o700,
            "crun_root_unverified",
        )
        directory = linux._keep(
            stack, linux._openat2(crun_root, cid.encode("ascii"), loader._PATH_DIR)
        )
        mount = oci.prepared._mount(directory)
        cfg_fd, cfg_info = oci._pin(stack, directory, "config.json", mount)
        _require(cfg_info.st_nlink == 1, "config_hardlinked")
        profile_sha256 = oci._profile_digest(
            oci._read(cfg_fd, cfg_info, oci._MAX_CONFIG_BYTES)
        )
        # Validate saved seccomp.bpf matches the traced creation-time digest.
        oci.read_original_seccomp(
            directory, profile_sha256=profile_sha256, filter_sha256=filter_sha256
        )
        st_fd, st_info = oci._pin(stack, directory, "status", mount)
        _require(st_info.st_nlink == 1, "status_hardlinked")
        status_doc = json.loads(
            oci._read(st_fd, st_info, 16384).decode("utf-8"),
            object_pairs_hook=oci._unique_object,
            parse_constant=oci._invalid_constant,
        )
        _require(
            type(status_doc) is dict
            and status_doc.get("pid") == init_pid
            and status_doc.get("process-start-time") == init_ticks
            and loader._path(status_doc.get("bundle"))
            and loader._path(status_doc.get("cgroup-path")),
            "crun_status_mismatch",
        )
        return status_doc["bundle"], status_doc["cgroup-path"], profile_sha256


def _extract_filter_calls(observer, handoff):
    rows = [observer.filters[index] for index in handoff["filter_rows"]]
    _require(1 <= len(rows) <= 2, "unexpected_filter_call_count")
    if len(rows) == 1:
        success = rows[0]
        _require(
            success["matching_return_zero"] is True
            and success["writer_excluded"] is True
            and success["flags"] in (0, loader._SPEC_ALLOW),
            "successful_filter_unverified",
        )
        return (
            success["filter_sha256"],
            (success["operation"], success["flags"], 0),
            None,
        )
    prior, success = rows
    _require(
        prior["writer_excluded"] is True
        and success["writer_excluded"] is True
        and prior["filter_sha256"] == success["filter_sha256"]
        and prior["operation"] == loader._SECCOMP_SET_MODE_FILTER
        and prior["flags"] == loader._SPEC_ALLOW
        and prior["kernel_is_error"] is True
        and prior["raw_return"] == -errno.EINVAL
        and success["matching_return_zero"] is True
        and success["operation"] == loader._SECCOMP_SET_MODE_FILTER
        and success["flags"] == 0,
        "filter_fallback_sequence_unverified",
    )
    return (
        success["filter_sha256"],
        (success["operation"], success["flags"], 0),
        (prior["operation"], prior["flags"], prior["raw_return"]),
    )


def _child(argv):
    """Run inside ``podman --remote=false unshare``; print one JSON measurement."""
    if len(argv) != 4:
        return 125
    cid, crun_root_path, podman_path, timeout_raw = argv
    if not _HEX64.fullmatch(cid):
        return 125
    try:
        timeout = float(timeout_raw)
        _require(0 < timeout <= _MAX_SECONDS, "invalid_timeout")
    except (ValueError, CrunTraceError):
        return 125
    deadline = monotonic() + timeout
    observer = _Observer(cid, podman_path, deadline=deadline)

    def interrupt(_signum, _frame):
        observer.stop_requested = True

    for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT):
        signal.signal(signum, interrupt)
    old_mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGCHLD})
    outcome = "ok"
    payload = None
    try:
        kernel_sha, active_lsms = _verify_kernel_and_lsms(
            deadline=deadline, stop_check=observer._stop_check
        )
        observer.configure()
        observer.launch(old_mask)
        observer.observe()
        _require(observer.root_exec is not None, "exact_start_exec_unverified")
        _require(observer.root_status == 0, "podman_nonzero")
        _require(len(observer.handoffs) == 1, "expected_single_catatonit_handoff")
        handoff = observer.handoffs[0]
        _require(
            handoff["scope"] == "via_conmon"
            and handoff["exec_tid_unchanged"] is True
            and handoff["libseccomp_sha256"] == loader._NATIVE_DIGESTS[2],
            "handoff_unverified",
        )
        identity = handoff["exec"]["identity"]
        init_pid = identity["tid"]
        init_ticks = identity["start_ticks"]
        filter_sha, successful, prior = _extract_filter_calls(observer, handoff)
        bundle, cgroup, profile_sha = _read_crun_artifacts(
            crun_root_path, cid, filter_sha, init_pid, init_ticks
        )
        payload = {
            "container_id": cid,
            "boot_id": observer.boot_id,
            "init_pid": init_pid,
            "init_start_ticks": init_ticks,
            "bundle": bundle,
            "cgroup": cgroup,
            "profile_sha256": profile_sha,
            "filter_sha256": filter_sha,
            "kernel_image_sha256": kernel_sha,
            "successful": list(successful),
            "preceding_rejection": None if prior is None else list(prior),
            "native_digests": [
                observer.digests["podman"],
                observer.digests["crun"],
                handoff["libseccomp_sha256"],
                observer.digests["catatonit"],
            ],
            "active_lsms": list(active_lsms),
            "crun_reexec_route": observer.crun_self_reexecs[
                handoff["crun_self_reexec_index"]
            ]["route"],
        }
    except CrunTraceError as error:
        outcome = error.reason
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        struct.error,
        oci.TerminalOCIError,
    ):
        outcome = "observer_error"
    finally:
        try:
            released = observer.release()
        except (CrunTraceError, OSError, ValueError):
            released = False
        observer.close()
    if outcome != "ok" or not released or payload is None:
        return 125
    encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode(
        "ascii"
    )
    if len(encoded) > _MAX_REPORT_BYTES:
        return 125
    os.write(1, encoded + b"\n")
    return 0


def parse_measurement(raw, *, expected_container_id):
    """Parse and strictly validate one tracer output into MeasuredCrunRuntime."""
    _require(
        type(raw) is bytes
        and 0 < len(raw) <= _MAX_REPORT_BYTES
        and type(expected_container_id) is str
        and _HEX64.fullmatch(expected_container_id) is not None,
        "invalid_trace_payload",
    )
    try:
        doc = json.loads(
            raw.decode("ascii"),
            object_pairs_hook=oci._unique_object,
            parse_constant=oci._invalid_constant,
        )
    except (UnicodeError, ValueError, oci.TerminalOCIError):
        raise CrunTraceError("invalid_trace_json") from None
    expected_keys = {
        "container_id",
        "boot_id",
        "init_pid",
        "init_start_ticks",
        "bundle",
        "cgroup",
        "profile_sha256",
        "filter_sha256",
        "kernel_image_sha256",
        "successful",
        "preceding_rejection",
        "native_digests",
        "active_lsms",
        "crun_reexec_route",
    }
    _require(
        type(doc) is dict
        and doc.keys() == expected_keys
        and doc["container_id"] == expected_container_id
        and type(doc["boot_id"]) is str
        and re.fullmatch(r"[0-9a-f]{32}", doc["boot_id"]) is not None
        and doc["crun_reexec_route"] in ("readonly_bind", "sealed_memfd")
        and type(doc["successful"]) is list
        and len(doc["successful"]) == 3
        and all(type(v) is int for v in doc["successful"])
        and (
            doc["preceding_rejection"] is None
            or (
                type(doc["preceding_rejection"]) is list
                and len(doc["preceding_rejection"]) == 3
                and all(type(v) is int for v in doc["preceding_rejection"])
            )
        )
        and type(doc["native_digests"]) is list
        and len(doc["native_digests"]) == 4
        and type(doc["active_lsms"]) is list,
        "invalid_trace_fields",
    )
    observed = loader.ObservedCrunSeccompInstall(
        container_id=doc["container_id"],
        boot_id=bytes.fromhex(doc["boot_id"]),
        task_pid=doc["init_pid"],
        task_start_ticks=doc["init_start_ticks"],
        crun_sha256=doc["native_digests"][1],
        kernel_image_sha256=doc["kernel_image_sha256"],
        filter_sha256=doc["filter_sha256"],
        successful=loader.CrunSeccompCall(*doc["successful"]),
        preceding_rejection=(
            None
            if doc["preceding_rejection"] is None
            else loader.CrunSeccompCall(*doc["preceding_rejection"])
        ),
    )
    measured = loader.MeasuredCrunRuntime(
        container_id=doc["container_id"],
        boot_id=bytes.fromhex(doc["boot_id"]),
        init_pid=doc["init_pid"],
        init_start_ticks=doc["init_start_ticks"],
        bundle=doc["bundle"],
        cgroup=doc["cgroup"],
        profile_sha256=doc["profile_sha256"],
        installed_filter=observed,
        native_digests=tuple(doc["native_digests"]),
        active_lsms=tuple(doc["active_lsms"]),
        privileged=False,
        runtime_overrides=(),
    )
    try:
        loader._validate_measurement(measured)
    except oci.TerminalOCIError:
        raise CrunTraceError("measurement_validation_failed") from None
    return measured


def trace_passive_start(
    box,
    *,
    exact_prefix,
    env,
    container_id,
    crun_root,
    deadline,
):
    """Run one traced passive container start through the pinned local engine."""
    remaining = deadline - monotonic()
    _require(
        0 < remaining <= _MAX_SECONDS
        and type(exact_prefix) is tuple
        and len(exact_prefix) == 2
        and exact_prefix[1] == "--remote=false"
        and type(container_id) is str
        and _HEX64.fullmatch(container_id) is not None,
        "invalid_trace_call",
    )
    podman_path = os.readlink(exact_prefix[0])
    _require(
        podman_path in _PODMAN_PATHS and not podman_path.endswith(" (deleted)"),
        "podman_path_unverified",
    )
    module = Path(__file__).resolve()
    root = module.parent.parent if __package__ else module.parent
    crun_root_str = str(Path(crun_root))
    _require(loader._path(crun_root_str), "invalid_crun_root")
    result = box.run(
        [
            *exact_prefix,
            "unshare",
            sys.executable,
            "-I",
            "-S",
            "-B",
            "-c",
            _BOOTSTRAP,
            str(root),
            __name__,
            container_id,
            crun_root_str,
            podman_path,
            f"{min(remaining, _MAX_SECONDS):.3f}",
        ],
        cwd="/",
        env=env,
        capture=True,
        private=True,
        stdin=subprocess.DEVNULL,
        timeout=remaining,
    )
    _require(result.returncode == 0, "traced_start_failed")
    stdout = (
        result.stdout.encode("ascii") if type(result.stdout) is str else result.stdout
    )
    return parse_measurement(stdout.strip(), expected_container_id=container_id)

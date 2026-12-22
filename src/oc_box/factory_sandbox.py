"""Kernel sandbox for one Factory agent command: build it completely, or run nothing.

``python3 -I -B factory_sandbox.py SPEC_FD REPORT_FD`` runs inside the workspace
container. SPEC_FD is a sealed in-memory JSON document written by ``spawn``. The
command is executed only after every step succeeds. Otherwise one fixed refusal
code is written to REPORT_FD and the process exits 78.

This file is the enforcement boundary. It is stdlib-only and, when run as the
launcher, imports no sibling module (isolated mode hides this directory).
"""

import contextlib
import ctypes
import errno
import fcntl
import json
import os
import re
import resource
import select
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time


MIN_KERNEL = (7, 1)
# Shipped by Linux 7.1. ABI 9 adds the Unix socket path rule; with an older ABI an
# agent could reach a socket that sits in a visible system folder.
MIN_LANDLOCK_ABI = 9
REFUSED_EXIT = 78
SANDBOX_UID = 1000
# Processes and threads of one launch, well below the container's own limit.
PROCESS_LIMIT = 1024

REASONS = {
    "platform": "The agent sandbox needs Linux on x86_64.",
    "kernel": "The agent sandbox needs Linux 7.1 or later.",
    "landlock": "The agent sandbox needs Landlock ABI 9 or later to be enabled.",
    "userns": "The agent sandbox needs unprivileged user namespaces in this container.",
    "mounts": "The agent sandbox could not set up its private mounts.",
    "network": "The agent sandbox could not set up its private network.",
    "seccomp": "The agent sandbox could not install its system call filter.",
    "layout": "The agent folder overlaps the project or another protected folder.",
    "setup": "The agent sandbox could not be set up.",
}

# Replaced by private instances inside the sandbox.
PRIVATE_DIRS = ("/tmp", "/var/tmp", "/run", "/dev/shm")
SYSTEM_DIRS = (
    "/usr",
    "/etc",
    "/opt",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/var/lib/ca-certificates",
)
RUNTIME_DIR = "/opt/oc-box/runtime"
_CONTAINER_MOUNTS = ("/etc/hostname", "/etc/hosts", "/etc/resolv.conf")
# Interpreters and compilers only, never the folders that hold their credentials
# (for example ~/.cargo/credentials.toml and ~/.npmrc stay hidden).
TOOLCHAINS = (
    ".rustup",
    ".cargo/bin",
    ".nvm/versions",
    ".pyenv/versions",
    ".local/share/uv/python",
    ".local/share/fnm/node-versions",
    ".local/share/mise/installs",
    ".asdf/installs",
    ".volta/tools/image",
    ".sdkman/candidates",
    ".bun/bin",
    ".deno/bin",
)

# Landlock access rights (linux/landlock.h).
EXECUTE, WRITE_FILE, READ_FILE, READ_DIR = 1, 2, 4, 8
MAKE_CHAR, MAKE_BLOCK = 1 << 6, 1 << 11
TRUNCATE, IOCTL_DEV, RESOLVE_UNIX = 1 << 14, 1 << 15, 1 << 16
ALL_RIGHTS = (1 << 17) - 1
_READ = EXECUTE | READ_FILE | READ_DIR
_OWN = ALL_RIGHTS & ~(MAKE_CHAR | MAKE_BLOCK)
_FILE_RIGHTS = EXECUTE | WRITE_FILE | READ_FILE | TRUNCATE | IOCTL_DEV | RESOLVE_UNIX
_SCOPES = 1 | 2  # abstract Unix sockets and signals

_SYS_MOUNT, _SYS_CAPSET, _SYS_UNSHARE, _SYS_SECCOMP = 165, 126, 272, 317
_SYS_MOUNT_SETATTR, _SYS_LANDLOCK_CREATE = 442, 444
_SYS_LANDLOCK_ADD, _SYS_LANDLOCK_RESTRICT = 445, 446
# Newest system call reviewed for this filter (rseq_slice_yield). Later numbers
# report ENOSYS so a future kernel cannot add an unfiltered way out.
_LAST_SYSCALL = 471
_NAMESPACE_FLAGS = 0x7E020080

_CLONE_NEWNS, _CLONE_NEWUTS, _CLONE_NEWIPC = 0x00020000, 0x04000000, 0x08000000
_CLONE_NEWUSER, _CLONE_NEWNET = 0x10000000, 0x40000000
_MS_RDONLY, _MS_NOSUID, _MS_NODEV = 1, 2, 4
_MS_BIND, _MS_REC, _MS_PRIVATE = 4096, 16384, 1 << 18

_FORWARD_LIMIT = 64
_START_TIMEOUT = 60


class Refused(Exception):
    """A required sandbox property is unavailable. Carries only a fixed code."""

    def __init__(self, code):
        self.code = code if code in REASONS else "setup"
        super().__init__(REASONS[self.code])


@contextlib.contextmanager
def _step(code):
    try:
        yield
    except Refused:
        raise
    except Exception:
        raise Refused(code) from None


_libc = None


def _c_library():
    global _libc
    if _libc is None:
        _libc = ctypes.CDLL(None, use_errno=True)
    return _libc


def _syscall(number, *args):
    converted = []
    for value in args:
        if isinstance(value, int):
            value = ctypes.c_long(value)
        elif isinstance(value, (str, bytes)):
            value = ctypes.c_char_p(os.fsencode(value))
        elif value is None:
            value = ctypes.c_void_p(None)
        converted.append(value)
    result = _c_library().syscall(ctypes.c_long(number), *converted)
    if result < 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))
    return result


def _prctl(option, value):
    if _c_library().prctl(option, ctypes.c_ulong(value), 0, 0, 0) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


# ---- requirements ----------------------------------------------------------
def kernel_supported(release):
    match = re.match(r"([0-9]{1,4})\.([0-9]{1,4})(?![0-9])", release)
    return bool(match) and (int(match[1]), int(match[2])) >= MIN_KERNEL


def landlock_abi():
    try:
        return _syscall(_SYS_LANDLOCK_CREATE, None, 0, 1)
    except OSError:
        return 0


def check_host(*, platform=None, machine=None, release=None, abi=None):
    """Refuse hosts that cannot enforce the whole sandbox."""
    if (platform or sys.platform) != "linux" or (
        machine or os.uname().machine
    ) != "x86_64":
        raise Refused("platform")
    if not kernel_supported(os.uname().release if release is None else release):
        raise Refused("kernel")
    if (landlock_abi() if abi is None else abi) < MIN_LANDLOCK_ABI:
        raise Refused("landlock")
    if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        raise Refused("kernel")


# ---- policy -----------------------------------------------------------------
def inside(path, parent):
    return path == parent or path.startswith(parent.rstrip("/") + "/")


def _overlaps(first, second):
    return inside(first, second) or inside(second, first)


def check_layout(agent_dir, project, home):
    """The agent folder must be a private place below the workspace home."""
    for path in (agent_dir, project, home):
        if not os.path.isabs(path) or os.path.realpath(path) != path:
            raise Refused("layout")
    if (
        home == "/"
        or project == "/"
        or agent_dir == home
        or not inside(agent_dir, home)
        or _overlaps(agent_dir, project)
        or inside(home, project)
        or any(inside(home, path) for path in PRIVATE_DIRS)
        or any(_overlaps(agent_dir, os.path.join(home, name)) for name in TOOLCHAINS)
    ):
        raise Refused("layout")


def toolchain_dirs(home, project):
    """Toolchain folders that are real directories at their literal home path."""
    found = []
    for name in TOOLCHAINS:
        path = os.path.join(home, name)
        if (
            os.path.realpath(path) == path
            and os.path.isdir(path)
            and not _overlaps(path, project)
        ):
            found.append(path)
    return found


def landlock_rules(agent_dir, toolchains=()):
    """Every path a sandboxed command may use. Anything absent is denied."""
    rules = [(path, _READ) for path in (*SYSTEM_DIRS, "/sys", *toolchains)]
    rules.append(("/proc", READ_FILE | READ_DIR))
    rules.extend((path, _OWN) for path in (agent_dir, "/tmp", "/var/tmp", "/dev/shm"))
    rules.extend(
        (f"/dev/{name}", READ_FILE | WRITE_FILE | TRUNCATE | IOCTL_DEV)
        for name in ("null", "zero", "full", "random", "urandom")
    )
    return rules


def mount_points(mountinfo):
    points = []
    for line in mountinfo.splitlines():
        fields = line.split()
        if len(fields) > 4:
            points.append(
                re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), fields[4])
            )
    return points


def foreign_mounts(points):
    """Volumes and shares added below the system folders agents can read."""
    return [
        point
        for point in points
        if point not in _CONTAINER_MOUNTS
        and not inside(point, RUNTIME_DIR)
        and any(inside(point, parent) for parent in SYSTEM_DIRS)
    ]


def private_entries(root, skip=()):
    """System files an unprivileged user could not read, such as keys and shadow.

    The sandbox maps its user onto the workspace user (container root by default),
    so ownership alone would otherwise expose them.
    """
    found = []
    for directory, names, files in os.walk(root):
        keep = []
        for name in names:
            path = os.path.join(directory, name)
            mode = os.lstat(path).st_mode
            if stat.S_ISDIR(mode) and path not in skip:
                if mode & 0o005 == 0o005:
                    keep.append(name)
                else:
                    found.append(path)
        names[:] = keep
        for name in files:
            path = os.path.join(directory, name)
            mode = os.lstat(path).st_mode
            if stat.S_ISREG(mode) and not mode & 0o004:
                found.append(path)
    return found


# ---- system call filter ------------------------------------------------------
_LD, _AND, _RET, _JEQ, _JGE, _JSET = 0x20, 0x54, 0x06, 0x15, 0x35, 0x45
_ALLOW = 0x7FFF0000
_KILL = 0x80000000
_EPERM = 0x00050000 | errno.EPERM
_ENOSYS = 0x00050000 | errno.ENOSYS
_DENIED = (
    165,  # mount
    166,  # umount2
    155,  # pivot_root
    428,  # open_tree
    429,  # move_mount
    103,  # syslog
    430,  # fsopen
    431,  # fsconfig
    432,  # fsmount
    433,  # fspick
    442,  # mount_setattr
    467,  # open_tree_attr
    308,  # setns
    304,  # open_by_handle_at
    248,  # add_key
    249,  # request_key
    250,  # keyctl
    321,  # bpf
    323,  # userfaultfd
    298,  # perf_event_open
    460,  # lsm_set_self_attr
)
_UNAVAILABLE = (425, 435)  # io_uring_setup; clone3 (libc falls back to clone)
# Calls that name another process: allow them only for the caller itself.
_SELF_ONLY = {
    302: ((0, 0),),  # prlimit64(pid)
    141: ((0, 0), (1, 0)),  # setpriority(PRIO_PROCESS, 0)
    251: ((0, 1), (1, 0)),  # ioprio_set(IOPRIO_WHO_PROCESS, 0)
    142: ((0, 0),),  # sched_setparam
    144: ((0, 0),),  # sched_setscheduler
    203: ((0, 0),),  # sched_setaffinity
    314: ((0, 0),),  # sched_setattr
}


def seccomp_program():
    """Classic BPF as (code, jump-true, jump-false, value) tuples."""
    source = []

    def argument(index):
        return (_LD, 16 + 8 * index)

    def rule(number, *body):
        source.append((_LD, 0))
        source.append((_JEQ, number, None, f"not-{number}"))
        source.extend(body)
        source.append(f"not-{number}")

    source.extend(
        [
            (_LD, 4),
            (_JEQ, 0xC000003E, "x86_64", None),
            (_RET, _KILL),
            "x86_64",
            (_LD, 0),
            (_JGE, 0x40000000, None, "native"),  # x32 aliases
            (_RET, _EPERM),
            "native",
            (_JGE, _LAST_SYSCALL + 1, None, "known"),
            (_RET, _ENOSYS),
            "known",
        ]
    )
    for number in _DENIED:
        rule(number, (_RET, _EPERM))
    for number in _UNAVAILABLE:
        rule(number, (_RET, _ENOSYS))
    for number in (56, 272):  # clone, unshare
        rule(
            number,
            argument(0),
            (_JSET, _NAMESPACE_FLAGS, None, f"plain-{number}"),
            (_RET, _EPERM),
            f"plain-{number}",
            (_RET, _ALLOW),
        )
    for number, wanted in _SELF_ONLY.items():
        body = []
        for index, value in wanted:
            body += [argument(index), (_JEQ, value, None, f"deny-{number}")]
        rule(number, *body, (_RET, _ALLOW), f"deny-{number}", (_RET, _EPERM))
    rule(
        16,  # ioctl: no terminal input injection
        argument(1),
        (_JEQ, 0x5412, "tty", None),
        (_JEQ, 0x541C, "tty", None),
        (_RET, _ALLOW),
        "tty",
        (_RET, _EPERM),
    )
    # socketpair: Unix only (other families can offer it too).
    rule(
        53,
        argument(0),
        (_JEQ, 1, None, "pair-deny"),
        (_RET, _ALLOW),
        "pair-deny",
        (_RET, _EPERM),
    )
    # socket: Unix, route netlink, and plain TCP or UDP. This rules out MPTCP,
    # which Landlock network rules do not see, and vsock or packet sockets.
    rule(
        41,
        argument(0),
        (_JEQ, 1, "sock-allow", None),
        (_JEQ, 16, "netlink", None),
        (_JEQ, 2, "inet", None),
        (_JEQ, 10, "inet", None),
        (_RET, _EPERM),
        "netlink",
        argument(2),
        (_JEQ, 0, "sock-allow", None),
        (_RET, _EPERM),
        "inet",
        argument(1),
        (_AND, 0xF),
        (_JEQ, 1, "protocol", None),
        (_JEQ, 2, "protocol", None),
        (_RET, _EPERM),
        "protocol",
        argument(2),
        (_JEQ, 0, "sock-allow", None),
        (_JEQ, 6, "sock-allow", None),
        (_JEQ, 17, "sock-allow", None),
        (_RET, _EPERM),
        "sock-allow",
        (_RET, _ALLOW),
    )
    source.append((_RET, _ALLOW))

    labels, instructions = {}, []
    for item in source:
        if isinstance(item, str):
            labels[item] = len(instructions)
        else:
            instructions.append(item)
    program = []
    for index, item in enumerate(instructions):
        if item[0] in (_LD, _AND, _RET):
            program.append((item[0], 0, 0, item[1]))
        else:
            jumps = [
                0 if name is None else labels[name] - index - 1 for name in item[2:]
            ]
            program.append((item[0], *jumps, item[1]))
    return program


def install_seccomp(program):
    class Instruction(ctypes.Structure):
        _fields_ = [
            ("code", ctypes.c_uint16),
            ("jt", ctypes.c_uint8),
            ("jf", ctypes.c_uint8),
            ("k", ctypes.c_uint32),
        ]

    class Program(ctypes.Structure):
        _fields_ = [
            ("len", ctypes.c_uint16),
            ("filter", ctypes.POINTER(Instruction)),
        ]

    filters = (Instruction * len(program))(*(Instruction(*item) for item in program))
    _syscall(_SYS_SECCOMP, 1, 0, ctypes.byref(Program(len(program), filters)))


# ---- enforcement -------------------------------------------------------------
def _mount(source, target, fstype, flags, data=None):
    _syscall(_SYS_MOUNT, source, target, fstype, flags, data)


def _set_read_only(path, read_only=True, recursive=True):
    class Attributes(ctypes.Structure):
        _fields_ = [
            (name, ctypes.c_uint64)
            for name in ("attr_set", "attr_clr", "propagation", "userns_fd")
        ]

    attributes = Attributes(int(read_only), int(not read_only), 0, 0)
    _syscall(
        _SYS_MOUNT_SETATTR,
        -100,
        path,
        0x8000 if recursive else 0,
        ctypes.byref(attributes),
        ctypes.sizeof(attributes),
    )


def _directory_fd(path):
    """Pin a real directory; a symbolic link planted by earlier code is refused."""
    if os.path.realpath(path) != path:
        raise Refused("layout")
    return os.open(path, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW)


def _build_mounts(agent_dir, project, home, toolchains, masked):
    _mount(None, "/", None, _MS_REC | _MS_PRIVATE)
    _mount(agent_dir, agent_dir, None, _MS_BIND | _MS_REC)
    _set_read_only("/")
    _set_read_only(agent_dir, False)
    agent_fd = _directory_fd(agent_dir)
    scratch_fd = _directory_fd(os.path.join(agent_dir, "tmp"))
    tools = [(path, _directory_fd(path)) for path in toolchains]
    flags = _MS_NOSUID | _MS_NODEV
    for target, extra, options in (
        ("/run", _MS_RDONLY, "mode=755,size=4k"),
        ("/dev/shm", 0, "mode=1777,size=512m"),
    ):
        if os.path.isdir(target):
            _mount("tmpfs", target, "tmpfs", flags | extra, options)
    # Disk backed and short: Unix socket paths are limited to 107 bytes.
    for target in ("/var/tmp", "/tmp"):
        if os.path.isdir(target):
            _mount(f"/proc/self/fd/{scratch_fd}", target, None, _MS_BIND)
    for path, is_dir in masked:
        if not os.path.lexists(path):
            continue
        if is_dir:
            _mount("tmpfs", path, "tmpfs", flags | _MS_RDONLY, "mode=000,size=4k")
        else:
            _mount("/dev/null", path, None, _MS_BIND)
    if os.path.lexists(project):
        _mount("tmpfs", project, "tmpfs", flags | _MS_RDONLY, "mode=000,size=4k")
    _mount("tmpfs", home, "tmpfs", flags, "mode=755,size=1m")
    for path, descriptor in tools:
        os.makedirs(path, exist_ok=True)
        _mount(f"/proc/self/fd/{descriptor}", path, None, _MS_BIND | _MS_REC)
        _set_read_only(path)
        os.close(descriptor)
    os.makedirs(agent_dir, exist_ok=True)
    _mount(f"/proc/self/fd/{agent_fd}", agent_dir, None, _MS_BIND | _MS_REC)
    _set_read_only(home, recursive=False)
    os.close(agent_fd)
    os.close(scratch_fd)
    if os.path.exists(project) and os.listdir(project):
        raise Refused("mounts")


def _new_namespaces(gid):
    """Private user, mount, network, IPC and UTS namespaces.

    ``gid`` is unique to this launch. It is visible in ``/proc/PID/gid_map``, which
    is how the coordinator later finds every process that belongs to the launch.
    """
    uid, outer_gid = os.getuid(), os.getgid()
    with contextlib.suppress(PermissionError):
        os.setgroups([])
    _syscall(
        _SYS_UNSHARE,
        _CLONE_NEWUSER | _CLONE_NEWNS | _CLONE_NEWNET | _CLONE_NEWIPC | _CLONE_NEWUTS,
    )
    for name, text in (
        ("setgroups", "deny"),
        ("uid_map", f"{SANDBOX_UID} {uid} 1"),
        ("gid_map", f"{gid} {outer_gid} 1"),
    ):
        descriptor = os.open(f"/proc/self/{name}", os.O_WRONLY)
        try:
            os.write(descriptor, text.encode())
        finally:
            os.close(descriptor)


def _loopback_up():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        request = struct.pack("16sH14s", b"lo", 0, b"")
        flags = struct.unpack("16sH14s", fcntl.ioctl(probe, 0x8913, request))[1]
        fcntl.ioctl(probe, 0x8914, struct.pack("16sH14s", b"lo", flags | 1, b""))


def _drop_capabilities():
    for capability in range(64):
        _c_library().prctl(24, capability, 0, 0, 0)  # PR_CAPBSET_DROP
    _c_library().prctl(47, 4, 0, 0, 0)  # PR_CAP_AMBIENT_CLEAR_ALL
    header = (ctypes.c_uint32 * 2)(0x20080522, 0)
    data = (ctypes.c_uint32 * 6)()
    _syscall(_SYS_CAPSET, header, data)
    _prctl(38, 1)  # PR_SET_NO_NEW_PRIVS


def _apply_landlock(rules):
    class Ruleset(ctypes.Structure):
        _fields_ = [
            ("handled_access_fs", ctypes.c_uint64),
            ("handled_access_net", ctypes.c_uint64),
            ("scoped", ctypes.c_uint64),
        ]

    class PathRule(ctypes.Structure):
        _pack_ = 1
        _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]

    attributes = Ruleset(ALL_RIGHTS, 0, _SCOPES)
    ruleset = _syscall(
        _SYS_LANDLOCK_CREATE,
        ctypes.byref(attributes),
        ctypes.sizeof(attributes),
        0,
    )
    try:
        for target, rights in rules:
            if isinstance(target, str):
                try:
                    descriptor = os.open(target, os.O_PATH)
                except FileNotFoundError:
                    continue
            else:
                descriptor = os.dup(target)
            try:
                if not stat.S_ISDIR(os.fstat(descriptor).st_mode):
                    rights &= _FILE_RIGHTS
                rule = PathRule(rights, descriptor)
                _syscall(_SYS_LANDLOCK_ADD, ruleset, 1, ctypes.byref(rule), 0)
            finally:
                os.close(descriptor)
        _syscall(_SYS_LANDLOCK_RESTRICT, ruleset, 0)
    finally:
        os.close(ruleset)


# ---- the only route in or out of the private network --------------------------
def pipe_sockets(first, second):
    def copy(source, target):
        with contextlib.suppress(OSError):
            while chunk := source.recv(65536):
                target.sendall(chunk)
        with contextlib.suppress(OSError):
            target.shutdown(socket.SHUT_WR)

    other = threading.Thread(target=copy, args=(second, first), daemon=True)
    other.start()
    copy(first, second)
    other.join()
    first.close()
    second.close()


def _serve(listener, family, address, slots):
    while True:
        client, _ = listener.accept()
        if not slots.acquire(blocking=False):
            client.close()
            continue

        def handle(client=client):
            upstream = socket.socket(family, socket.SOCK_STREAM)
            try:
                upstream.connect(address)
                pipe_sockets(client, upstream)
            except OSError:
                client.close()
                upstream.close()
            finally:
                slots.release()

        threading.Thread(target=handle, daemon=True).start()


def _start_forwarder(forwards, api_fd, server_port, report_fd):
    """Fork a byte forwarder that may only reach the given coordinator sockets.

    It stays outside the command's Landlock domain, so the command can neither
    signal, trace nor borrow its descriptors. It exits when the command does.
    """
    ready_read, ready_write = os.pipe()
    parent = os.getpid()
    if os.fork():
        os.close(ready_write)
        reply = os.read(ready_read, 32)
        os.close(ready_read)
        if reply != b"ready":
            raise Refused(reply.decode() or "network")
        return
    step = "network"
    try:
        os.close(ready_read)
        os.close(report_fd)
        # Not PR_SET_PDEATHSIG: the parent's Landlock signal scope would silently
        # drop that signal. Watching its process descriptor needs no permission.
        command = os.pidfd_open(parent)
        if os.getppid() != parent:
            os._exit(1)
        null = os.open("/dev/null", os.O_RDWR)
        for descriptor in (0, 1, 2):
            os.dup2(null, descriptor)
        jobs = []
        for port, descriptor in forwards.items():
            jobs.append(
                (
                    socket.create_server(("127.0.0.1", port)),
                    socket.AF_UNIX,
                    f"/proc/self/fd/{descriptor}",
                )
            )
        if api_fd is not None:
            jobs.append(
                (
                    socket.socket(fileno=api_fd),
                    socket.AF_INET,
                    ("127.0.0.1", server_port),
                )
            )
        step = "setup"
        _drop_capabilities()
        step = "landlock"
        _apply_landlock(
            [(descriptor, RESOLVE_UNIX) for descriptor in forwards.values()]
        )
        step = "seccomp"
        install_seccomp(seccomp_program())
        step = "network"
        slots = threading.BoundedSemaphore(_FORWARD_LIMIT)
        for listener, family, address in jobs:
            threading.Thread(
                target=_serve, args=(listener, family, address, slots), daemon=True
            ).start()
        os.write(ready_write, b"ready")
        os.close(ready_write)
        select.select([command], [], [])
        os._exit(0)
    except Exception:
        os.write(ready_write, step.encode())
    finally:
        os._exit(1)


def _close_other_descriptors(keep):
    for name in os.listdir("/proc/self/fd"):
        descriptor = int(name)
        if descriptor not in keep:
            with contextlib.suppress(OSError):
                os.close(descriptor)


def enter(spec, report_fd):
    """Confine the current single-threaded process exactly as ``spec`` describes."""
    check_host()
    agent_dir, project, home = spec["agent_dir"], spec["project"], spec["home"]
    with _step("layout"):
        check_layout(agent_dir, project, home)
    with _step("setup"):
        api_fd = spec.get("api_fd")
        _close_other_descriptors({0, 1, 2, report_fd, api_fd})
        if any(os.isatty(descriptor) for descriptor in (0, 1, 2)):
            raise Refused("setup")
        if os.getsid(0) != os.getpid():
            os.setsid()
        os.chdir("/")
        os.umask(0o022)
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        with contextlib.suppress(OSError):
            # Under memory pressure agents should go before the user's session.
            with open("/proc/self/oom_score_adj", "w") as handle:
                handle.write("500")
        forwards = {
            int(port): os.open(path, os.O_PATH)
            for port, path in spec.get("forward", {}).items()
        }
        toolchains = toolchain_dirs(home, project)
        with open("/proc/self/mountinfo") as handle:
            points = mount_points(handle.read())
        masked = [(path, os.path.isdir(path)) for path in foreign_mounts(points)]
        for root in ("/etc", "/opt", "/usr/local"):
            masked += [
                (path, os.path.isdir(path))
                for path in private_entries(root, (RUNTIME_DIR, project, home))
            ]
        # System OpenCode config outranks the agent's own, and the caller may name
        # further folders, such as a Git folder kept outside the project.
        masked += [
            (path, True)
            for path in ("/etc/opencode", *spec.get("hide", ()))
            if os.path.isdir(path)
        ]
        masked.sort(key=lambda item: item[0].count("/"))
    with _step("userns"):
        _new_namespaces(spec["gid"])
        # Counted per user namespace, so this bounds one launch only.
        hard = resource.getrlimit(resource.RLIMIT_NPROC)[1]
        limit = spec.get("processes", PROCESS_LIMIT)
        if hard != resource.RLIM_INFINITY:
            limit = min(limit, hard)
        resource.setrlimit(resource.RLIMIT_NPROC, (limit, limit))
    with _step("mounts"):
        _build_mounts(agent_dir, project, home, toolchains, masked)
    with _step("network"):
        _loopback_up()
        _start_forwarder(forwards, api_fd, spec.get("server_port"), report_fd)
        for descriptor in (*forwards.values(), *([] if api_fd is None else [api_fd])):
            os.close(descriptor)
    with _step("setup"):
        _drop_capabilities()
    with _step("landlock"):
        _apply_landlock(landlock_rules(agent_dir, toolchains))
    with _step("seccomp"):
        install_seccomp(seccomp_program())
    with _step("setup"):
        os.chdir(spec["cwd"])


# ---- coordinator side ---------------------------------------------------------
def launcher_python():
    """Prefer the system interpreter: one in the home would vanish with the home."""
    system = "/usr/bin/python3"
    return system if os.access(system, os.X_OK) else sys.executable


def spawn(spec, *, pass_fds=(), **popen):
    """Start the launcher for one spec and return once its command is running.

    The spec travels in sealed anonymous memory, never in argv or on disk.
    """
    if __package__:
        from . import private_memory
    else:
        import private_memory

    spec_fd = private_memory.create("oc-box-factory-sandbox", allow_sealing=True)
    report_read, report_write = os.pipe()
    try:
        data = memoryview(json.dumps(spec).encode())
        while data:
            data = data[os.write(spec_fd, data) :]
        os.lseek(spec_fd, 0, os.SEEK_SET)
        private_memory.seal(spec_fd)
        api = () if spec.get("api_fd") is None else (spec["api_fd"],)
        options = {"cwd": "/", "env": {"PATH": "/usr/bin:/bin"}, **popen}
        process = subprocess.Popen(
            [
                launcher_python(),
                "-I",
                "-B",
                os.path.abspath(__file__),
                str(spec_fd),
                str(report_write),
            ],
            pass_fds=(spec_fd, report_write, *api, *pass_fds),
            start_new_session=True,
            **options,
        )
        os.close(report_write)
        report_write = -1
        report, deadline = b"", time.monotonic() + _START_TIMEOUT
        while len(report) < 256:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([report_read], [], [], left)[0]:
                break
            chunk = os.read(report_read, 256)
            if not chunk:
                if report == b"ready\n":
                    return process
                break
            report += chunk
        process.kill()
        process.wait()
        for stream in (process.stdin, process.stdout, process.stderr):
            if stream:
                stream.close()
        match = re.search(rb"refused ([a-z]{1,16})\n", report)
        raise Refused(match[1].decode() if match else "setup")
    finally:
        os.close(spec_fd)
        os.close(report_read)
        if report_write >= 0:
            os.close(report_write)


def main(argv):
    spec_fd, report_fd = int(argv[1]), int(argv[2])
    os.set_inheritable(report_fd, False)
    try:
        with _step("setup"):
            with os.fdopen(spec_fd, "rb") as handle:
                spec = json.loads(handle.read())
        enter(spec, report_fd)
        os.write(report_fd, b"ready\n")
        with _step("setup"):
            os.execve(spec["argv"][0], spec["argv"], spec["env"])
    except Refused as refused:
        os.write(report_fd, f"refused {refused.code}\n".encode())
    return REFUSED_EXIT


if __name__ == "__main__":
    sys.exit(main(sys.argv))

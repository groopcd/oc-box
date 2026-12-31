"""Kernel sandbox for one Factory agent command: build it completely, or run nothing.

``python3 -I -B factory_sandbox.py SPEC_FD REPORT_FD`` runs inside the workspace
container. SPEC_FD is a sealed in-memory JSON document written by ``spawn``. The
command is executed only after every step succeeds. Otherwise one fixed refusal
code is written to REPORT_FD and the process exits 78.

This file is the enforcement boundary. It is stdlib-only and, when run as the
launcher, imports no sibling module (isolated mode hides this directory).
"""

import collections
import contextlib
import ctypes
import errno
import fcntl
import itertools
import json
import os
import re
import resource
import select
import shlex
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time


MIN_KERNEL = (6, 12)
# ABI 6 (Linux 6.12) keeps signals and abstract sockets inside. ABI 9 (Linux 7.1)
# adds the path rule for Unix sockets. Below that nothing keeps a command from a
# socket that sits in a visible system folder, so it may not create one at all.
MIN_LANDLOCK_ABI = 6
UNIX_RULE_ABI = 9
REFUSED_EXIT = 78
SANDBOX_UID = 1000
# Processes and threads of one launch, well below the container's own limit.
PROCESS_LIMIT = 1024
# The data each process may have that reads a repository: Git and helpers, inside a
# sandbox or outside it. The largest honest use measured is under 800 MiB.
MEMORY_LIMIT = 2 << 30
_NO_MEMORY = re.compile(
    rb"MemoryError|[Oo]ut of memory|[Cc]annot allocate|unable to create thread"
)
# With ``command_processes`` in a spec, a file that only the launcher can write:
# bash reads it first (BASH_ENV), takes that lower process limit and, for the
# commands of agents' shell tool, the variables of ``command_env``.
COMMAND_LIMITS = "/run/oc-box-command-limits"

REASONS = {
    "platform": "The agent sandbox needs Linux on x86_64 or arm64.",
    "kernel": "The agent sandbox needs Linux 6.12 or later.",
    "landlock": "The agent sandbox needs Landlock ABI 6 or later to be enabled.",
    "userns": "The agent sandbox needs unprivileged user namespaces in this container.",
    "mounts": "The agent sandbox could not set up its private mounts.",
    "network": "The agent sandbox could not set up its private network.",
    "seccomp": "The agent sandbox could not install its system call filter.",
    "layout": "The agent folder overlaps the project or another protected folder.",
    "setup": "The agent sandbox could not be set up.",
}

# Credentials and the state of Factory and OpenCode: no folder of the home that is
# one of these, holds one or is below one is ever made readable.
PRIVATE_HOME = (
    ".ssh",
    ".gnupg",
    ".aws",
    ".config/gh",
    ".local/share/opencode",
    ".local/state",
)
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
# Private files can live below these, and can be replaced or created while an
# agent runs, so none of them is granted as a tree.
GUARDED_DIRS = ("/etc", "/opt", "/usr/local")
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

# The architectures with a reviewed table: its column below and audit number.
_ARCHITECTURES = {"x86_64": (0, 0xC000003E), "aarch64": (1, 0xC00000B7)}
# System calls numbered differently, as (x86_64, arm64). From 424 up all agree.
_SYSCALLS = {
    "ioctl": (16, 29),
    "socket": (41, 198),
    "socketpair": (53, 199),
    "clone": (56, 220),
    "syslog": (103, 116),
    "capset": (126, 91),
    "setpriority": (141, 140),
    "sched_setparam": (142, 118),
    "sched_setscheduler": (144, 119),
    "pivot_root": (155, 41),
    "mount": (165, 40),
    "umount2": (166, 39),
    "sched_setaffinity": (203, 122),
    "add_key": (248, 217),
    "request_key": (249, 218),
    "keyctl": (250, 219),
    "ioprio_set": (251, 30),
    "unshare": (272, 97),
    "perf_event_open": (298, 241),
    "prlimit64": (302, 261),
    "open_by_handle_at": (304, 265),
    "setns": (308, 268),
    "sched_setattr": (314, 274),
    "seccomp": (317, 277),
    "bpf": (321, 280),
    "userfaultfd": (323, 282),
}
_SYS_MOUNT_SETATTR, _SYS_LANDLOCK_CREATE = 442, 444
_SYS_LANDLOCK_ADD, _SYS_LANDLOCK_RESTRICT = 445, 446
# Newest system call reviewed for this filter (rseq_slice_yield). Later numbers
# report ENOSYS so a future kernel cannot add an unfiltered way out.
_LAST_SYSCALL = 471
_NAMESPACE_FLAGS = 0x7E020080

_CLONE_NEWNS, _CLONE_NEWUTS, _CLONE_NEWIPC = 0x00020000, 0x04000000, 0x08000000
_CLONE_NEWUSER, _CLONE_NEWNET, _CLONE_NEWPID = 0x10000000, 0x40000000, 0x20000000
_MS_RDONLY, _MS_NOSUID, _MS_NODEV = 1, 2, 4
_MS_BIND, _MS_REC, _MS_PRIVATE = 4096, 16384, 1 << 18

# Connections at once for each forwarded port. They are separate so that nothing
# inside can use up the slots of the coordinator's control channel.
_FORWARD_LIMIT = 32
_CONTROL_LIMIT = 16
# With ``resolver`` in a spec, name lookups inside go to this port and on to that
# socket: TCP like any forwarded port, and UDP with its own limit.
DNS_PORT = 53
_DNS_LIMIT = 16  # lookups at once, over UDP and over TCP
_DNS_QUERY_LIMIT, _DNS_TIMEOUT = 4096, 30
RESOLV_CONF = "/etc/resolv.conf"
_RESOLVER = b"nameserver 127.0.0.1\n"
# Tries while system files change underneath the sandbox being set up.
_CHURN_ATTEMPTS = 5
_START_TIMEOUT = 60


class OverLimit(Exception):
    """A helper needed more than it may have: ``limit`` is "memory" or "time"."""

    def __init__(self, limit):
        self.limit = limit
        super().__init__(limit)


def ran_out(complaints):
    """Whether what a failed process wrote says that it was refused memory."""
    return bool(_NO_MEMORY.search(complaints))


def _data_limit(wanted, hard):
    return wanted if hard == resource.RLIM_INFINITY else min(wanted, hard)


def limit_memory(pid):
    """Hold process ``pid``, and what it starts from now, to ``MEMORY_LIMIT``."""
    with contextlib.suppress(ProcessLookupError):
        hard = resource.prlimit(pid, resource.RLIMIT_DATA)[1]
        limit = _data_limit(MEMORY_LIMIT, hard)
        resource.prlimit(pid, resource.RLIMIT_DATA, (limit, limit))


def tail_reader(stream):
    """A thread that reads ``stream`` to its end, and what it keeps of it: the
    last 8 KiB, so that no more is ever held."""
    kept = bytearray()

    def listen():
        with stream:
            for chunk in iter(lambda: stream.read1(65536), b""):
                kept.extend(chunk)
                del kept[:-8192]

    reader = threading.Thread(target=listen, daemon=True)
    reader.start()
    return reader, kept


def bounded_run(argv, *, input, timeout, **options):
    """``subprocess.run`` under ``limit_memory``, keeping the output only. Raises
    ``OverLimit`` when it took too long or failed for want of memory."""
    with subprocess.Popen(
        argv,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        **options,
    ) as process:
        limit_memory(process.pid)
        # Taken from ``communicate``, which would hold all of it.
        errors, process.stderr = process.stderr, None
        reader, complaints = tail_reader(errors)
        try:
            output, _ = process.communicate(input, timeout=timeout)
        except subprocess.TimeoutExpired:
            process.kill()
            raise OverLimit("time") from None
    reader.join(10)
    if process.returncode and ran_out(complaints):
        raise OverLimit("memory")
    return subprocess.CompletedProcess(argv, process.returncode, output)


class Refused(Exception):
    """A required sandbox property is unavailable.

    The message is fixed by ``code``. ``step`` and ``cause`` say what failed, for
    a bug report: words from closed sets, never a path, argument or value.
    """

    def __init__(self, code, step=None, cause="check"):
        self.code = code if code in REASONS else "setup"
        self.step, self.cause = step or self.code, cause
        super().__init__(REASONS[self.code])

    def report(self):
        """The line the launcher sends to whoever started it."""
        return f"refused {self.code} {self.step} {self.cause}\n".encode()


@contextlib.contextmanager
def _step(code, step=None):
    try:
        yield
    except Refused:
        raise
    except Exception as error:
        raise Refused(code, step or code, cause_of(error)) from None


# ---- diagnostics ----------------------------------------------------------------
# What failed, for a bug report: a step, and an errno, signal or exception name.
# Never a message, path, argument or value. ``activity_log`` keeps the same closed
# sets and records nothing outside them.
_EXCEPTIONS = frozenset(
    {
        "OSError",
        "ValueError",
        "TypeError",
        "KeyError",
        "IndexError",
        "AttributeError",
        "RuntimeError",
        "MemoryError",
        "RecursionError",
        "UnicodeDecodeError",
        "JSONDecodeError",
        "RemoteDisconnected",
        "BadStatusLine",
        "IncompleteRead",
    }
)
_NOTES = collections.deque(maxlen=32)
_NOTED = collections.Counter()
_NOTING = threading.Lock()


def cause_of(error):
    if isinstance(error, TimeoutError):  # including a socket's
        return "timeout"
    if isinstance(error, OSError) and error.errno in errno.errorcode:
        return errno.errorcode[error.errno]
    name = type(error).__name__
    return name if name in _EXCEPTIONS else "other"


def exit_cause(status):
    """How a launch or server ended: a signal's name, or "exit"."""
    if status is None:
        return "closed"
    number = -status if status < 0 else status - 128
    if number > 0:
        with contextlib.suppress(ValueError):
            return signal.Signals(number).name
    return "exit"


def note(step, cause):
    """Keep a failure until ``take_notes``; one that repeats only a few times."""
    with _NOTING:
        if _NOTED[step, cause] < 3:
            _NOTED[step, cause] += 1
            _NOTES.append(f"{step} {cause}")


def take_notes():
    with _NOTING:
        notes = list(_NOTES)
        _NOTES.clear()
    return notes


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


def _number(name, machine=None):
    """The system call ``name`` on this machine, or on ``machine``."""
    return _SYSCALLS[name][_ARCHITECTURES[machine or os.uname().machine][0]]


def landlock_abi():
    try:
        return _syscall(_SYS_LANDLOCK_CREATE, None, 0, 1)
    except OSError:
        return 0


def unix_sockets(abi):
    """Whether a command may create Unix sockets: only where Landlock keeps them
    from a socket outside the sandbox."""
    return abi >= UNIX_RULE_ABI


def check_host(*, platform=None, machine=None, release=None, abi=None):
    """Refuse hosts that cannot enforce the whole sandbox; return the Landlock ABI."""
    if (
        (platform or sys.platform) != "linux"
        or (machine or os.uname().machine) not in _ARCHITECTURES
        # A 32-bit program makes other system calls than the table lists.
        or ctypes.sizeof(ctypes.c_void_p) != 8
    ):
        raise Refused("platform")
    if not kernel_supported(os.uname().release if release is None else release):
        raise Refused("kernel")
    abi = landlock_abi() if abi is None else abi
    if abi < MIN_LANDLOCK_ABI:
        raise Refused("landlock")
    if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        raise Refused("kernel")
    return abi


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


def readable_dirs(paths, project, home):
    """Those of ``paths`` a launch may read: real folders below the home, none of
    them holding or held by the project or ``PRIVATE_HOME``."""
    private = [project, *(os.path.join(home, name) for name in PRIVATE_HOME)]
    return [
        path
        for path in paths
        if os.path.realpath(path) == path
        and os.path.isdir(path)
        and path != home
        and os.path.commonpath([path, home]) == home
        and not any(_overlaps(path, other) for other in private)
    ]


def parent_dirs(paths, home):
    """The folders from each of ``paths`` up to the home. In a sandbox they hold
    only what is bound into them; some resolvers list them to find packages."""
    found = []
    for path in paths:
        while path != home:
            path = os.path.dirname(path)
            if path not in found:
                found.append(path)
    return found


def landlock_rules(agent_dir, toolchains=()):
    """Every folder a sandboxed command may use. Anything absent is denied.

    The guarded folders can only be listed: ``system_file_rules`` adds the files.
    """
    trees = [path for path in SYSTEM_DIRS if path not in ("/usr", *GUARDED_DIRS)]
    # /usr folder by folder, so that /usr/local is in no granted tree.
    with os.scandir("/usr") as entries:
        trees += sorted(
            entry.path
            for entry in entries
            if entry.path not in GUARDED_DIRS and not entry.is_symlink()
        )
    rules = [(path, _READ) for path in (*trees, RUNTIME_DIR, "/sys", *toolchains)]
    rules.extend((path, READ_DIR) for path in ("/usr", *GUARDED_DIRS))
    rules.append(("/proc", READ_FILE | READ_DIR))
    rules.extend((path, _OWN) for path in (agent_dir, "/tmp", "/var/tmp", "/dev/shm"))
    rules.extend(
        (f"/dev/{name}", READ_FILE | WRITE_FILE | TRUNCATE | IOCTL_DEV)
        for name in ("null", "zero", "full", "random", "urandom")
    )
    return rules


def _changed(error):
    """True for what an unrelated process changing the system can cause."""
    return isinstance(
        error, (FileNotFoundError, NotADirectoryError, PermissionError)
    ) or (isinstance(error, OSError) and error.errno == errno.ELOOP)


def system_file_rules(skip=()):
    """Rules for the files below the guarded folders that anyone may read now.

    A rule belongs to the file, not to its name, so a private file that replaces
    one of them, or is created later, has none. A public file that is replaced is
    unreadable too, until the next launch. Whatever vanishes while it is listed
    gets no rule. Each descriptor is only open until the next one is asked for.
    """

    def failed(error):
        if not _changed(error):
            raise error

    for root in GUARDED_DIRS:
        if not os.path.isdir(root):
            continue
        for path, folders, files, folder in os.fwalk(root, onerror=failed):
            if path in skip or os.fstat(folder).st_mode & 0o005 != 0o005:
                folders.clear()
                continue
            for name in files:
                try:
                    descriptor = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=folder)
                except OSError as error:
                    failed(error)
                    continue
                try:
                    # Judged on the descriptor the rule is made from.
                    mode = os.fstat(descriptor).st_mode
                    if stat.S_ISREG(mode) and mode & 0o004:
                        yield descriptor, EXECUTE | READ_FILE
                finally:
                    os.close(descriptor)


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
    so ownership alone would otherwise expose them. They are masked on top of
    getting no Landlock rule, so one that changes during the walk may be left out.
    """

    def failed(error):
        if not _changed(error):
            raise error

    found = []
    if not os.path.isdir(root):
        return found
    for directory, names, files in os.walk(root, onerror=failed):
        keep = []
        for name in (*names, *files):
            path = os.path.join(directory, name)
            try:
                mode = os.lstat(path).st_mode
            except OSError as error:
                failed(error)
                continue
            if stat.S_ISDIR(mode):
                if path not in skip:
                    if mode & 0o005 == 0o005:
                        keep.append(name)
                    else:
                        found.append(path)
            elif stat.S_ISREG(mode) and not mode & 0o004:
                found.append(path)
        names[:] = keep
    return found


# ---- system call filter ------------------------------------------------------
_LD, _AND, _RET, _JEQ, _JGE, _JSET = 0x20, 0x54, 0x06, 0x15, 0x35, 0x45
_ALLOW = 0x7FFF0000
_KILL = 0x80000000
_EPERM = 0x00050000 | errno.EPERM
_ENOSYS = 0x00050000 | errno.ENOSYS
_DENIED = (
    "mount",
    "umount2",
    "pivot_root",
    "syslog",
    "setns",
    "open_by_handle_at",
    "add_key",
    "request_key",
    "keyctl",
    "bpf",
    "userfaultfd",
    "perf_event_open",
    428,  # open_tree
    429,  # move_mount
    430,  # fsopen
    431,  # fsconfig
    432,  # fsmount
    433,  # fspick
    442,  # mount_setattr
    460,  # lsm_set_self_attr
    467,  # open_tree_attr
)
# io_uring_setup, io_uring_enter and io_uring_register, so that not even a ring
# handed in can be used; clone3 (libc falls back to clone).
_UNAVAILABLE = (425, 426, 427, 435)
# Calls that name another process: allow them only for the caller itself.
_SELF_ONLY = {
    "prlimit64": ((0, 0),),  # (pid)
    "setpriority": ((0, 0), (1, 0)),  # (PRIO_PROCESS, 0)
    "ioprio_set": ((0, 1), (1, 0)),  # (IOPRIO_WHO_PROCESS, 0)
    "sched_setparam": ((0, 0),),
    "sched_setscheduler": ((0, 0),),
    "sched_setaffinity": ((0, 0),),
    "sched_setattr": ((0, 0),),
}


def seccomp_program(*, unix, machine=None):
    """Classic BPF as (code, jump-true, jump-false, value) tuples.

    Without ``unix`` no new Unix socket can be had: none from ``socket``, and only
    pairs that stay joined to each other.
    """
    machine = machine or os.uname().machine
    audit = _ARCHITECTURES[machine][1]
    source = []

    def number_of(name):
        return _number(name, machine) if isinstance(name, str) else name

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
            (_JEQ, audit, "own-architecture", None),
            (_RET, _KILL),  # 32-bit calls
            "own-architecture",
            (_LD, 0),
            (_JGE, 0x40000000, None, "native"),  # x32 aliases on x86_64
            (_RET, _EPERM),
            "native",
            (_JGE, _LAST_SYSCALL + 1, None, "known"),
            (_RET, _ENOSYS),
            "known",
        ]
    )
    for name in _DENIED:
        rule(number_of(name), (_RET, _EPERM))
    for number in _UNAVAILABLE:
        rule(number, (_RET, _ENOSYS))
    for number in (number_of("clone"), number_of("unshare")):
        rule(
            number,
            argument(0),
            (_JSET, _NAMESPACE_FLAGS, None, f"plain-{number}"),
            (_RET, _EPERM),
            f"plain-{number}",
            (_RET, _ALLOW),
        )
    for name, wanted in _SELF_ONLY.items():
        number, body = number_of(name), []
        for index, value in wanted:
            body += [argument(index), (_JEQ, value, None, f"deny-{number}")]
        rule(number, *body, (_RET, _ALLOW), f"deny-{number}", (_RET, _EPERM))
    rule(
        number_of("ioctl"),  # no terminal input injection
        argument(1),
        (_JEQ, 0x5412, "tty", None),
        (_JEQ, 0x541C, "tty", None),
        (_RET, _ALLOW),
        "tty",
        (_RET, _EPERM),
    )
    # socketpair: Unix only (other families can offer it too).
    pair = [argument(0), (_JEQ, 1, None, "pair-deny")]
    if not unix:
        # A datagram pair, which SOCK_RAW makes too, can be connected again, to
        # any path. Stream and seqpacket pairs keep their peer.
        pair += [
            argument(1),
            (_AND, 0xF),
            (_JEQ, 1, "pair-allow", None),
            (_JEQ, 5, "pair-allow", None),
            (_RET, _EPERM),
            "pair-allow",
        ]
    rule(number_of("socketpair"), *pair, (_RET, _ALLOW), "pair-deny", (_RET, _EPERM))
    # socket: Unix, route netlink, and plain TCP or UDP. This rules out MPTCP,
    # which Landlock network rules do not see, and vsock or packet sockets.
    rule(
        number_of("socket"),
        argument(0),
        *([(_JEQ, 1, "sock-allow", None)] if unix else []),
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
    _syscall(_number("seccomp"), 1, 0, ctypes.byref(Program(len(program), filters)))


# ---- enforcement -------------------------------------------------------------
def _mount(source, target, fstype, flags, data=None):
    _syscall(_number("mount"), source, target, fstype, flags, data)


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


def _mask(path, is_dir, flags, required):
    """Hide one file or folder; one that is gone needs no mask.

    Without ``required``, one that changes right now is left to Landlock, which
    has no rule for it.
    """
    for attempt in range(_CHURN_ATTEMPTS):
        if not os.path.lexists(path):
            return
        try:
            if is_dir:
                _mount("tmpfs", path, "tmpfs", flags | _MS_RDONLY, "mode=000,size=4k")
            else:
                _mount("/dev/null", path, None, _MS_BIND)
            return
        except (FileNotFoundError, NotADirectoryError):  # changed just now
            if not required:
                return
            if attempt == _CHURN_ATTEMPTS - 1:
                raise


def _accounts(gid, own_home):
    """``(file, entry)`` naming the sandbox's user and its group."""
    if ":" in own_home or "\n" in own_home:
        own_home = "/"
    shell = "/bin/bash" if os.access("/bin/bash", os.X_OK) else "/bin/sh"
    user = f"agent:x:{SANDBOX_UID}:{gid}:Factory agent:{own_home}:{shell}"
    return (
        ("/etc/passwd", os.fsencode(user)),
        ("/etc/group", f"agent:x:{gid}:".encode()),
    )


def _account_copy(path, entry):
    """``entry`` followed by what anyone may read of ``path``."""
    with open(path, "rb") as handle:
        public = os.fstat(handle.fileno()).st_mode & 0o004
        return entry + b"\n" + (handle.read() if public else b"")


def _add_account(path, entry):
    """Show the sandbox a copy of ``path`` that also names its user or group.

    Tools such as ``id`` and Node's ``os.userInfo`` fail without one. The copy
    lies over the original in this mount namespace only. Its source is removed at
    once: the mount keeps the content, and nothing else can reach or change it.
    """
    source = "/run/oc-box-account"
    for _ in range(_CHURN_ATTEMPTS):
        try:
            content = _account_copy(path, entry)
            with open(source, "xb") as handle:
                handle.write(content)
            try:
                _mount(source, path, None, _MS_BIND)
            finally:
                os.unlink(source)
            _set_read_only(path)
            return
        except FileNotFoundError:  # absent, or being replaced right now
            continue


def command_setup(processes, variables):
    """What bash runs first (BASH_ENV).

    The variables reach only the shells of OpenCode's shell tool, which names its
    session, and are set once, so that shells started by a command keep what that
    command changed.
    """
    lines = f"ulimit -u {processes:d} 2>/dev/null\n"
    if variables:
        exports = " ".join(f"{k}={shlex.quote(v)}" for k, v in variables.items())
        lines += (
            'if [ "${OPENCODE_SESSION_ID-}" ] && [ ! "${OC_BOX_COMMAND-}" ]; then\n'
        )
        lines += f"  export OC_BOX_COMMAND=1 {exports}\nfi\n"
    return lines


def _build_mounts(agent_dir, project, home, toolchains, masked, accounts, commands):
    """Arrange what the sandbox sees; return the empty folders it may list."""
    processes, variables = commands
    _mount(None, "/", None, _MS_REC | _MS_PRIVATE)
    _mount(agent_dir, agent_dir, None, _MS_BIND | _MS_REC)
    _set_read_only("/")
    _set_read_only(agent_dir, False)
    agent_fd = _directory_fd(agent_dir)
    scratch_fd = _directory_fd(os.path.join(agent_dir, "tmp"))
    tools = [(path, _directory_fd(path)) for path in toolchains]
    flags = _MS_NOSUID | _MS_NODEV
    for target, options in (
        ("/run", "mode=755,size=16m"),
        ("/dev/shm", "mode=1777,size=512m"),
    ):
        if os.path.isdir(target):
            _mount("tmpfs", target, "tmpfs", flags, options)
    # Disk backed and short: Unix socket paths are limited to 107 bytes.
    for target in ("/var/tmp", "/tmp"):
        if os.path.isdir(target):
            _mount(f"/proc/self/fd/{scratch_fd}", target, None, _MS_BIND)
    for path, is_dir, required in masked:
        _mask(path, is_dir, flags, required)
    if os.path.isdir("/run"):
        for path, entry in accounts:
            _add_account(path, entry)
        if processes:
            with open(COMMAND_LIMITS, "x") as handle:
                handle.write(command_setup(processes, variables))
        _set_read_only("/run", recursive=False)
    elif processes:
        raise Refused("mounts")
    empty = []
    if os.path.lexists(project):
        # Empty and listable: a link into the checkout finds nothing there, rather
        # than failing with "permission denied" and stopping tools that follow it.
        _mount("tmpfs", project, "tmpfs", flags | _MS_RDONLY, "mode=755,size=4k")
        empty.append(project)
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
    return empty


def _use_resolver():
    """Name the forwarder in this mount namespace's ``resolv.conf``, or refuse."""
    target = os.path.realpath(RESOLV_CONF)
    _set_read_only("/run", False, recursive=False)
    if inside(target, "/run"):  # a link into /run, which is private here
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "xb") as handle:
            handle.write(_RESOLVER)
    else:
        source = "/run/oc-box-resolver"
        with open(source, "xb") as handle:
            handle.write(_RESOLVER)
        try:
            _mount(source, target, None, _MS_BIND)
        finally:
            os.unlink(source)
        _set_read_only(target)
    _set_read_only("/run", recursive=False)
    with open(RESOLV_CONF, "rb") as handle:
        if handle.read() != _RESOLVER:
            raise Refused("network")


def _new_namespaces(gid):
    """Private user, mount, network, IPC, UTS and PID namespaces.

    The PID namespace starts with the next child. ``gid`` is unique to this launch.
    It is visible in ``/proc/PID/gid_map``, which is how the coordinator checks
    that no process of the launch is left.
    """
    uid, outer_gid = os.getuid(), os.getgid()
    with contextlib.suppress(PermissionError):
        os.setgroups([])
    _syscall(
        _number("unshare"),
        _CLONE_NEWUSER
        | _CLONE_NEWNS
        | _CLONE_NEWNET
        | _CLONE_NEWIPC
        | _CLONE_NEWUTS
        | _CLONE_NEWPID,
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
    _syscall(_number("capset"), header, data)
    _prctl(38, 1)  # PR_SET_NO_NEW_PRIVS


def _apply_landlock(rules, abi):
    handled = ALL_RIGHTS if unix_sockets(abi) else ALL_RIGHTS & ~RESOLVE_UNIX

    class Ruleset(ctypes.Structure):
        _fields_ = [
            ("handled_access_fs", ctypes.c_uint64),
            ("handled_access_net", ctypes.c_uint64),
            ("scoped", ctypes.c_uint64),
        ]

    class PathRule(ctypes.Structure):
        _pack_ = 1
        _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]

    attributes = Ruleset(handled, 0, _SCOPES)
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
                # Below ABI 9 a rule may hold the socket path right alone. One
                # empty from the start still reaches the kernel, which refuses it.
                if rights and not rights & handled:
                    continue
                rule = PathRule(rights & handled, descriptor)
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


def _forwarder_threads(limits, api, resolver):
    """The most threads a forwarder with these connection limits runs, with slack."""
    connections = sum(limits) + api * _CONTROL_LIMIT
    datagrams = _DNS_LIMIT + 1 if resolver else 0
    return connections * 2 + datagrams + len(limits) + api + 8


def _serve(listener, family, address, slots):
    while True:
        try:
            client, _ = listener.accept()
        except OSError:  # out of descriptors or memory: keep listening
            time.sleep(0.1)
            continue
        if not slots.acquire(blocking=False):
            client.close()
            continue

        def handle(client=client):
            upstream = socket.socket(family, socket.SOCK_STREAM)
            try:
                upstream.connect(address)
                pipe_sockets(client, upstream)
            except (OSError, RuntimeError):  # RuntimeError: no second thread
                client.close()
                upstream.close()
            finally:
                slots.release()

        try:
            threading.Thread(target=handle, daemon=True).start()
        except RuntimeError:  # no thread to be had: drop this one, keep serving
            client.close()
            slots.release()


def _serve_datagrams(listener, address, slots):
    """DNS over UDP, passed on in the framing that DNS uses over TCP."""
    while True:
        try:
            query, client = listener.recvfrom(_DNS_QUERY_LIMIT + 1)
        except OSError:
            time.sleep(0.1)
            continue
        if len(query) > _DNS_QUERY_LIMIT or not slots.acquire(blocking=False):
            continue  # the client asks again

        def handle(query=query, client=client):
            upstream = socket.socket(socket.AF_UNIX)
            try:
                upstream.settimeout(_DNS_TIMEOUT)
                upstream.connect(address)
                upstream.sendall(len(query).to_bytes(2, "big") + query)
                with upstream.makefile("rb") as stream:
                    size = int.from_bytes(stream.read(2), "big")
                    reply = stream.read(size)
                if size and len(reply) == size:
                    listener.sendto(reply, client)
            except OSError:
                pass
            finally:
                upstream.close()
                slots.release()

        try:
            threading.Thread(target=handle, daemon=True).start()
        except RuntimeError:
            slots.release()


def _discard_standard_streams():
    null = os.open("/dev/null", os.O_RDWR)
    for descriptor in (0, 1, 2):
        os.dup2(null, descriptor)
    os.close(null)


def _start_forwarder(forwards, api_fd, server_port, unrelated, limits, resolver, abi):
    """Fork a byte forwarder that may only reach the given coordinator sockets.

    It stays outside the command's Landlock domain, so the command can neither
    signal, trace nor borrow its descriptors. It ends with the launch.
    """
    ready_read, ready_write = os.pipe()
    if os.fork():
        os.close(ready_write)
        reply = os.read(ready_read, 64)
        os.close(ready_read)
        if reply != b"ready":
            code, _, cause = reply.decode().partition(" ")
            raise Refused(code or "network", "forwarder", cause or "closed")
        return
    step = "network"
    try:
        os.close(ready_read)
        for descriptor in unrelated:
            os.close(descriptor)
        _discard_standard_streams()
        jobs = []
        for port, descriptor in forwards.items():
            jobs.append(
                (
                    socket.create_server(("127.0.0.1", port)),
                    socket.AF_UNIX,
                    f"/proc/self/fd/{descriptor}",
                    limits[port],
                )
            )
        datagrams = None
        if resolver:
            datagrams = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            datagrams.bind(("127.0.0.1", DNS_PORT))
        if api_fd is not None:
            jobs.append(
                (
                    socket.socket(fileno=api_fd),
                    socket.AF_INET,
                    ("127.0.0.1", server_port),
                    _CONTROL_LIMIT,
                )
            )
        step = "setup"
        _drop_capabilities()
        step = "landlock"
        _apply_landlock(
            [(descriptor, RESOLVE_UNIX) for descriptor in forwards.values()], abi
        )
        step = "seccomp"
        # It connects to the coordinator's sockets, pinned before the launch.
        install_seccomp(seccomp_program(unix=True))
        step = "network"
        for listener, family, address, limit in jobs:
            slots = threading.BoundedSemaphore(limit)
            threading.Thread(
                target=_serve, args=(listener, family, address, slots), daemon=True
            ).start()
        if datagrams is not None:
            address = f"/proc/self/fd/{forwards[DNS_PORT]}"
            slots = threading.BoundedSemaphore(_DNS_LIMIT)
            threading.Thread(
                target=_serve_datagrams, args=(datagrams, address, slots), daemon=True
            ).start()
        os.write(ready_write, b"ready")
        os.close(ready_write)
        while True:
            signal.pause()
    except Exception as error:
        os.write(ready_write, f"{step} {cause_of(error)}".encode())
    finally:
        os._exit(1)


# ---- the launch's processes ------------------------------------------------------
# A launch is a PID namespace. Ending its first process makes the kernel kill all
# the others, however they detached, forked or hid, before it can be waited for.
def _exit_code(status):
    code = os.waitstatus_to_exitcode(status)
    return code if code >= 0 else 128 - code


def _gone(process_fd):
    return bool(select.select([process_fd], [], [], 0)[0])


def _supervise(first, owner, unrelated):
    """The launcher: wait for the launch, and end it on request or orphaning."""

    def end(*_):
        with contextlib.suppress(ProcessLookupError):
            os.kill(first, signal.SIGKILL)

    try:
        signal.signal(signal.SIGTERM, end)
        for descriptor in unrelated:
            os.close(descriptor)
        _discard_standard_streams()
        _drop_capabilities()
        first_fd = os.pidfd_open(first)
        watched = [first_fd, owner]
        while True:
            ready = select.select(watched, [], [])[0]
            if first_fd in ready:
                break
            end()  # the coordinator is gone
            watched.remove(owner)
        code = _exit_code(os.waitpid(first, 0)[1])
    except BaseException:
        end()
        code = 1
    os._exit(code)


def _run_first_process(spec, forwards, limits, api_fd, owner, launcher, report_fd, abi):
    """Process 1 of the launch. Returns only in the process that runs the command."""
    try:
        # Process 1 ignores signals from inside that it has no handler for.
        signal.signal(signal.SIGINT, signal.SIG_DFL)
        with _step("setup", "init"):
            # The launcher has no Landlock domain, so this signal is delivered.
            _prctl(1, signal.SIGKILL)  # PR_SET_PDEATHSIG
            if _gone(launcher) or _gone(owner):
                os._exit(1)
        with _step("network"):
            _start_forwarder(
                forwards,
                api_fd,
                spec.get("server_port"),
                [report_fd, owner, launcher],
                limits,
                bool(spec.get("resolver")),
                abi,
            )
        with _step("setup", "init"):
            go_read, go_write = os.pipe()
            command = os.fork()
        if not command:
            with _step("setup", "command"):
                for descriptor in (go_write, owner, launcher):
                    os.close(descriptor)
                if os.read(go_read, 1) != b"g":
                    raise Refused("setup", "command", "closed")
                os.close(go_read)
                for descriptor in (
                    *forwards.values(),
                    *([] if api_fd is None else [api_fd]),
                ):
                    os.close(descriptor)
            return
        with _step("setup", "init"):
            for descriptor in (
                go_read,
                report_fd,
                *forwards.values(),
                *([] if api_fd is None else [api_fd]),
            ):
                os.close(descriptor)
            _discard_standard_streams()
            _drop_capabilities()
        with _step("landlock"):
            _apply_landlock([], abi)  # no files, no signals out of its own domain
        with _step("seccomp"):
            install_seccomp(seccomp_program(unix=unix_sockets(abi)))
        with _step("setup", "init"):
            os.write(go_write, b"g")
            os.close(go_write)
        command_fd = os.pidfd_open(command)
        while True:
            ready = select.select([command_fd, owner, launcher], [], [], 1)[0]
            if owner in ready or launcher in ready:
                os._exit(1)
            with contextlib.suppress(ChildProcessError):
                while True:  # orphans of the command are reparented here
                    pid, status = os.waitpid(-1, os.WNOHANG)
                    if not pid:
                        break
                    if pid == command:
                        os._exit(_exit_code(status))
    except Refused as refused:
        os.write(report_fd, refused.report())
        os._exit(REFUSED_EXIT)
    except BaseException as error:
        with contextlib.suppress(OSError):  # closed once the command is on its way
            os.write(report_fd, Refused("setup", "init", cause_of(error)).report())
        os._exit(1)


def _close_other_descriptors(keep):
    for name in os.listdir("/proc/self/fd"):
        descriptor = int(name)
        if descriptor not in keep:
            with contextlib.suppress(OSError):
                os.close(descriptor)


def _anonymous(descriptor):
    """Whether it is a file of no folder, as an io_uring ring is."""
    return os.readlink(f"/proc/self/fd/{descriptor}").startswith("anon_inode:")


def _plain_stream(descriptor):
    """Whether it is a pipe, a file or /dev/null, which give a command no more
    than reading and writing."""
    status = os.fstat(descriptor)
    if stat.S_ISCHR(status.st_mode):
        return status.st_rdev == os.makedev(1, 3)
    return stat.S_ISREG(status.st_mode) or stat.S_ISFIFO(status.st_mode)


def enter(spec, report_fd):
    """Build the sandbox ``spec`` describes around a new process.

    Returns only in that process, fully confined. The calling launcher and the
    launch's first process never return.
    """
    abi = check_host()
    agent_dir, project, home = spec["agent_dir"], spec["project"], spec["home"]
    with _step("layout"):
        check_layout(agent_dir, project, home)
    with _step("setup", "descriptors"):
        api_fd, owner = spec.get("api_fd"), spec["owner_fd"]
        _close_other_descriptors({0, 1, 2, report_fd, api_fd, owner})
        if any(os.isatty(descriptor) for descriptor in (0, 1, 2)):
            raise Refused("setup", "descriptors")
        # A ring works as whoever made it, and one that polls needs no system
        # call, so the filter cannot stop one handed in.
        if any(map(_anonymous, (0, 1, 2))):
            raise Refused("setup", "descriptors")
        # Here only the filter keeps sockets inside: one handed in would not have
        # to be created.
        if not unix_sockets(abi) and not all(map(_plain_stream, (0, 1, 2))):
            raise Refused("setup", "descriptors")
        if os.getsid(0) != os.getpid():
            os.setsid()
        os.chdir("/")
        os.umask(0o022)
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        with contextlib.suppress(OSError):
            # Under memory pressure agents should go before the user's session.
            with open("/proc/self/oom_score_adj", "w") as handle:
                handle.write("500")
    with _step("setup", "paths"):
        forwards = {
            int(port): os.open(path, os.O_PATH)
            for port, path in spec.get("forward", {}).items()
        }
        readable = readable_dirs(spec.get("read", ()), project, home)
        toolchains = toolchain_dirs(home, project) + readable
        with open("/proc/self/mountinfo") as handle:
            points = mount_points(handle.read())
        wanted = spec.get("connections", {})
        limits = {port: wanted.get(str(port), _FORWARD_LIMIT) for port in forwards}
        # The resolver's socket is one more forwarded port, also served over UDP.
        resolver = spec.get("resolver")
        if resolver:
            forwards[DNS_PORT] = os.open(resolver, os.O_PATH)
            limits[DNS_PORT] = _DNS_LIMIT
    with _step("setup", "walk"):
        # (path, is a folder, whether the mask is the only thing that hides it)
        masked = [(path, os.path.isdir(path), True) for path in foreign_mounts(points)]
        for root in GUARDED_DIRS:
            masked += [
                (path, os.path.isdir(path), False)
                for path in private_entries(root, (RUNTIME_DIR, project, home))
            ]
        # System OpenCode config outranks the agent's own, and the caller may name
        # further folders, such as a Git folder kept outside the project.
        masked += [
            (path, True, True)
            for path in ("/etc/opencode", *spec.get("hide", ()))
            if os.path.isdir(path)
        ]
        masked.sort(key=lambda item: item[0].count("/"))
    with _step("userns"):
        _new_namespaces(spec["gid"])
        # Counted per user namespace, so this bounds one launch only. The command
        # later takes a lower limit than the forwarder keeps, so it can never use
        # up the threads the forwarder needs.
        spare = _forwarder_threads(limits.values(), api_fd is not None, bool(resolver))
        hard = resource.getrlimit(resource.RLIMIT_NPROC)[1]
        limit = spec.get("processes", PROCESS_LIMIT) + spare
        if hard != resource.RLIM_INFINITY:
            limit = min(limit, hard)
        resource.setrlimit(resource.RLIMIT_NPROC, (limit, limit))
        command_limit = max(limit - spare, limit // 2)
    with _step("mounts"):
        accounts = _accounts(spec["gid"], spec["env"].get("HOME") or agent_dir)
        processes = spec.get("command_processes")
        commands = processes, spec.get("command_env")
        empty = _build_mounts(
            agent_dir, project, home, toolchains, masked, accounts, commands
        )
        empty += parent_dirs(readable, home)
    with _step("network"):
        _loopback_up()
        if resolver:
            _use_resolver()
    with _step("setup", "fork"):
        launcher = os.pidfd_open(os.getpid())
        first = os.fork()
    if first:
        _supervise(
            first,
            owner,
            [
                report_fd,
                launcher,
                *forwards.values(),
                *([] if api_fd is None else [api_fd]),
            ],
        )
    _run_first_process(spec, forwards, limits, api_fd, owner, launcher, report_fd, abi)
    with _step("setup", "command"):
        resource.setrlimit(resource.RLIMIT_NPROC, (command_limit, command_limit))
        if wanted := spec.get("memory"):  # the command's own, and what it starts
            data = _data_limit(wanted, resource.getrlimit(resource.RLIMIT_DATA)[1])
            resource.setrlimit(resource.RLIMIT_DATA, (data, data))
        os.setsid()  # its own process group, apart from the launcher's
        _drop_capabilities()
    with _step("landlock"):
        _apply_landlock(
            itertools.chain(
                landlock_rules(agent_dir, toolchains),
                [(path, READ_DIR) for path in empty],
                [(COMMAND_LIMITS, READ_FILE)] if processes else [],
                [(RESOLV_CONF, READ_FILE)] if resolver else [],
                system_file_rules((RUNTIME_DIR, project, home)),
            ),
            abi,
        )
    with _step("seccomp"):
        install_seccomp(seccomp_program(unix=unix_sockets(abi)))
    with _step("setup", "command"):
        os.chdir(spec["cwd"])


# ---- coordinator side ---------------------------------------------------------
def launcher_python():
    """Prefer the system interpreter: one in the home would vanish with the home."""
    system = "/usr/bin/python3"
    return system if os.access(system, os.X_OK) else sys.executable


def end(process, grace=10):
    """End a launch and wait until every process in it is gone."""
    if process.poll() is None:
        process.terminate()  # the launcher kills the launch and waits for it
        with contextlib.suppress(subprocess.TimeoutExpired):
            process.wait(grace)
    if process.poll() is None:
        process.kill()  # the launch's first process still dies with its launcher
        process.wait()


def spawn(spec, *, pass_fds=(), **popen):
    """Start the launcher for one spec and return once its command is running.

    The spec travels in sealed anonymous memory, never in argv or on disk. The
    launch ends with its command, with ``end``, or when this process exits.
    """
    if __package__:
        from . import private_memory
    else:
        import private_memory

    spec_fd = private_memory.create("oc-box-factory-sandbox", allow_sealing=True)
    report_read, report_write = os.pipe()
    owner = -1
    try:
        owner = os.pidfd_open(os.getpid())  # readable once this process is gone
        spec = {**spec, "owner_fd": owner}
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
            pass_fds=(spec_fd, report_write, owner, *api, *pass_fds),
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
        end(process)
        for stream in (process.stdin, process.stdout, process.stderr):
            if stream:
                stream.close()
        match = re.search(
            rb"refused ([a-z]{1,16}) ([a-z-]{1,16}) ([A-Za-z0-9-]{1,32})\n", report
        )
        if match:
            code, step, cause = (part.decode() for part in match.groups())
        else:  # it ended, or hung, without saying why
            code, step = "setup", "launch"
            late = time.monotonic() >= deadline
            cause = "timeout" if late else exit_cause(process.returncode)
        note(step, cause)
        raise Refused(code, step, cause)
    except OSError as error:
        note("launch", cause_of(error))
        raise
    finally:
        os.close(spec_fd)
        os.close(report_read)
        for descriptor in (report_write, owner):
            if descriptor >= 0:
                os.close(descriptor)


def main(argv):
    spec_fd, report_fd = int(argv[1]), int(argv[2])
    os.set_inheritable(report_fd, False)
    try:
        with _step("setup", "launch"):
            with os.fdopen(spec_fd, "rb") as handle:
                spec = json.loads(handle.read())
        enter(spec, report_fd)
        os.write(report_fd, b"ready\n")
        with _step("setup", "exec"):
            os.execve(spec["argv"][0], spec["argv"], spec["env"])
    except Refused as refused:
        os.write(report_fd, refused.report())
    return REFUSED_EXIT


if __name__ == "__main__":
    sys.exit(main(sys.argv))

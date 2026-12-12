#!/usr/bin/env python3
"""Installed Studio exercise: frozen handoff and ordered fixture boundary.

Run only as the external batch runner's child. An admitted handoff by itself
is always INCOMPLETE.
"""

import argparse
from contextlib import ExitStack, contextmanager, nullcontext
from dataclasses import dataclass
import fcntl
import hashlib
from importlib import import_module
from importlib.machinery import (
    EXTENSION_SUFFIXES,
    SOURCE_SUFFIXES,
    BuiltinImporter,
    ExtensionFileLoader,
    FileFinder,
    FrozenImporter,
    ModuleSpec,
    SourceFileLoader,
)
import json
import os
from pathlib import Path
import pty
import pwd
import re
import resource
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import termios
import threading
from time import monotonic
from types import ModuleType, SimpleNamespace


_MIB = 1024**2
_COMMIT = re.compile(r"[a-f0-9]{40}")
_RUNNER = "tools/run_studio_external_acceptance.py"
_EXERCISE = "tools/exercise_studio_installed_podman.py"
_FIXTURE_PACKAGE = "_installed_studio_fixture"
_FOREGROUND_CONTROLS = _FIXTURE_PACKAGE + ".foreground_controls"
_FOREGROUND_CASE = _FIXTURE_PACKAGE + ".foreground_case"
_FOREGROUND_INVITATION = _FIXTURE_PACKAGE + ".foreground_invitation"
_ARCHIVE_FOREGROUND = _FIXTURE_PACKAGE + ".archive_foreground"
_ARCHIVE_RESULT_WITNESS = _FIXTURE_PACKAGE + ".archive_result_witness"
_ARCHIVE_BACKUP_PROMPT = _FIXTURE_PACKAGE + ".archive_backup_prompt"
_ARCHIVE_BACKUP_ARTIFACT = _FIXTURE_PACKAGE + ".archive_backup_artifact"
_ARCHIVE_RESTORE = _FIXTURE_PACKAGE + ".archive_workspace_restore"
_ARCHIVE_RESTORE_PROMPT = _FIXTURE_PACKAGE + ".archive_restore_prompt"
_ARCHIVE_SESSION_SEED = _FIXTURE_PACKAGE + ".archive_session_seed"
_ARCHIVE_SESSION_PROMPT = _FIXTURE_PACKAGE + ".archive_session_prompt"
_ARCHIVE_SESSION_ARTIFACT = _FIXTURE_PACKAGE + ".archive_session_artifact"
_PROVIDER_PROFILE = _FIXTURE_PACKAGE + ".provider_profile"
_WORKSPACE_SETUP = _FIXTURE_PACKAGE + ".workspace_setup"
_X11_INPUT = _FIXTURE_PACKAGE + ".x11_input"
_DRAFT_WITNESS = _FIXTURE_PACKAGE + ".draft_witness"
_CONVERSION_DECLINE = _FIXTURE_PACKAGE + ".conversion_decline"
_CASE_RUNNER = "--ordered-case-runner-fd"
_CASE_EXERCISE = "--ordered-case-exercise-fd"
_ORIGINAL_LIVE_CAPTURE = _FIXTURE_PACKAGE + ".original_live_capture"
_BROWSERS = ("brave", "firefox")
_V2_PROFILES = ("studio-workspace-only-v2", "studio-workspace-only-v2-brave")
_ORIGINAL_CAPTURE_ADMISSION = _FIXTURE_PACKAGE + ".original_capture_admission"
_XORG_CLICK_BROKER = _FIXTURE_PACKAGE + ".xorg_click_broker"
_BROWSER_CASE = _FIXTURE_PACKAGE + ".browser_case"
_BROWSER_REPEAT = _FIXTURE_PACKAGE + ".browser_repeat"
_BROWSER_MANAGER = _FIXTURE_PACKAGE + ".browser_manager"
_OPERATOR_COORDINATION = _FIXTURE_PACKAGE + ".operator_coordination"
_STOCK_HOMES = Path("/var/lib/oc-box-studio-fixture")
_COMPANIONS = (
    "preflight_web_studio_guest_podman.py",
    "test_session_sync_podman.py",
    "studio_external_acceptance_contract.py",
    "check_security_scan.py",
)
_STORE_DONORS = (
    "test_v2_podman.py",
    "native_host_profile.py",
    "test_global_vault_podman.py",
)
_BLOCKERS = (
    "stock-graphical-trusted-input-adapter-unavailable",
    "installed-foreground-caller-unavailable",
    "production-provider-admission-unavailable",
    "terminal-host-lease-and-native-retirement-unavailable",
    "storage-removal-executor-unavailable",
    "live-case-drivers-unavailable",
)
_WORKSPACE_ONLY_COMMON_BLOCKERS = (
    "stock-graphical-trusted-input-adapter-unavailable",
    "installed-foreground-caller-unavailable",
    "production-provider-admission-unavailable",
    "terminal-single-attachment-owner-close-unavailable",
)
_WORKSPACE_ONLY_ARCHIVE_BLOCKERS = (
    "workspace-only-archive-writers-unavailable",
    "live-case-drivers-unavailable",
)
_WORKSPACE_ONLY_BLOCKERS = (
    *_WORKSPACE_ONLY_COMMON_BLOCKERS,
    "stopped-session-restore-writer-unavailable",
    *_WORKSPACE_ONLY_ARCHIVE_BLOCKERS,
)
_WORKSPACE_ONLY_V2_BLOCKERS = (
    *_WORKSPACE_ONLY_COMMON_BLOCKERS,
    "session-merge-no-effect-trials-unavailable",
    "conversion-registry-egress-proof-unavailable",
    *_WORKSPACE_ONLY_ARCHIVE_BLOCKERS,
)
_admitted_handoff = None
_ordered_case_active = None
_admitted_browser_primary = None
_admitted_browser_repeat = None


def _retain_unverified_browser():
    """Keep the live fixture contexts and exact custody for guest disposition."""
    print(
        "Installed Studio exercise INCOMPLETE: browser-custody-retained",
        file=sys.stderr,
    )
    while True:
        try:
            signal.pause()
        except KeyboardInterrupt:
            continue


# The only code run before examining the inherited permission. It is an inline
# stdlib-only program, so there is no mutable child-script path to execute.
_FOREGROUND_BOOTSTRAP = """\
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import re
import socket
import stat
import struct
import sys
from time import monotonic_ns
from types import ModuleType

PIN_SIZE = 196
PLAN_SIZE = struct.calcsize("!BQ32s")
CASE_MAX = 16384
CRED_SIZE = struct.calcsize("=iII")
LOAN_SIZE = struct.calcsize("=4i")

def require(ok):
    if not ok:
        raise ValueError

def command(proc):
    with (proc / "cmdline").open("rb") as stream:
        raw = stream.read(32769)
    require(len(raw) <= 32768 and raw.endswith(b"\\0"))
    return [os.fsdecode(arg) for arg in raw[:-1].split(b"\\0")]

def packet(wire, loans):
    data, controls, flags, _ = wire.recvmsg(
        PIN_SIZE + PLAN_SIZE + CASE_MAX,
        socket.CMSG_SPACE(CRED_SIZE) + socket.CMSG_SPACE(LOAN_SIZE),
        socket.MSG_CMSG_CLOEXEC,
    )
    credentials = []
    rights = 0
    for level, kind, value in controls:
        if (level, kind) != (socket.SOL_SOCKET, socket.SCM_RIGHTS):
            credentials.append((level, kind, value))
            continue
        rights += 1
        loans.extend(fd for (fd,) in struct.iter_unpack("=i", value))
    require(rights <= 1 and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC))
    return data, credentials

def verify_loans(loans, wire, credentials):
    info = os.fstat(wire.fileno())
    seen = {(info.st_dev, info.st_ino)}
    for fd in loans:
        info = os.fstat(fd)
        key = info.st_dev, info.st_ino
        require(fd >= 3 and not os.get_inheritable(fd) and key not in seen
                and stat.S_ISSOCK(info.st_mode))
        seen.add(key)
        with socket.socket(fileno=os.dup(fd)) as loan:
            require(loan.family == socket.AF_UNIX and loan.type == socket.SOCK_SEQPACKET
                    and loan.getsockname() == loan.getpeername() == ""
                    and loan.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) == 1
                    and loan.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, CRED_SIZE)
                        == credentials)

def stamp(info):
    return (info.st_dev, info.st_ino, info.st_uid, info.st_mode, info.st_nlink,
            info.st_size, info.st_ctime_ns, info.st_mtime_ns)

def bootstrap(loans, stack):
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode)
    require(os.getuid() == os.geteuid() and os.getgid() == os.getegid())
    fd = int(sys.argv[1])
    require(3 <= fd and os.get_inheritable(fd))
    os.set_inheritable(fd, False)
    parent = os.getppid()
    require(parent > 1)
    peer = Path("/proc") / str(parent)
    credentials = struct.pack("=iII", parent, os.getuid(), os.getgid())
    with socket.socket(fileno=fd) as wire:
        require(wire.family == socket.AF_UNIX and wire.type == socket.SOCK_SEQPACKET
                and wire.getsockname() == wire.getpeername() == ""
                and wire.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) == 1
                and wire.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, CRED_SIZE)
                    == credentials)
        batch = Path.cwd()
        exercise = batch / "inputs/exercise.py"
        python = batch / "installation/bin/python"
        cmd = command(peer)
        require(len(cmd) > 5 and cmd[1:5] == ["-I", "-S", "-B", str(exercise)]
                and Path(sys.executable) == python and sys.orig_argv[0] == str(python)
                and os.path.samefile(peer / "cwd", batch)
                and os.path.samefile(peer / "exe", "/proc/self/exe")
                and os.path.samefile(python, "/proc/self/exe"))
        wire.settimeout(6)
        require(wire.send(b"OSFR") == 4)
        data, controls = packet(wire, loans)
        require(controls == [(socket.SOL_SOCKET, socket.SCM_CREDENTIALS, credentials)]
                and re.fullmatch(rb"OSF[13A][a-f0-9]{192}", data[:PIN_SIZE]))
        frame, case_plan, archive_browser, archive_wire = None, b"", None, None
        archive_operation = None
        earlier_grant_fd = earlier_container = None
        if data[:4] == b"OSF1":
            require(len(data) == PIN_SIZE and not loans)
        elif data[:4] == b"OSFA":
            scope = data[PIN_SIZE:]
            operations = {b"": "workspace-backup", b"R": "workspace-restore", b"S": "session-backup"}
            require(scope[:1] in (b"B", b"F"))
            archive_browser = "brave" if scope[:1] == b"B" else "firefox"
            if scope[1:2] == b"E":
                require(len(loans) == 1 and re.fullmatch(rb"[a-f0-9]{64}", scope[2:]))
                verify_loans(loans, wire, credentials)
                archive_operation = "earlier-grant"
                earlier_grant_fd = loans.pop()
                earlier_container = scope[2:].decode("ascii")
            else:
                require(not loans and scope[1:] in operations)
                archive_operation = operations[scope[1:]]
        else:
            frame = data[PIN_SIZE:PIN_SIZE + PLAN_SIZE]
            case_plan = data[PIN_SIZE + PLAN_SIZE:]
            require(len(frame) == PLAN_SIZE)
            role, expires, _ = struct.unpack("!BQ32s", frame)
            now = monotonic_ns()
            require(role in (1, 2) and len(loans) == (4 if role == 1 else 3)
                    and now < expires <= now + 600_000_000_000)
            verify_loans(loans, wire, credentials)
        count = len(loans)
        require(packet(wire, loans) == (b"", []) and len(loans) == count
                and os.getppid() == parent)
        if archive_browser is not None:
            archive_wire = stack.enter_context(socket.socket(fileno=os.dup(fd)))
            require(not os.get_inheritable(archive_wire.fileno()))
    exercise_sha, runner_sha, receipt_sha = (
        data[offset:offset + 64].decode("ascii") for offset in (4, 68, 132)
    )
    require(exercise.resolve(strict=True) == exercise)
    with os.fdopen(os.open(exercise, os.O_RDONLY | os.O_NOFOLLOW
                           | os.O_CLOEXEC | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and stat.S_IMODE(info.st_mode) in (0o400, 0o500)
                and info.st_nlink == 1 and 0 < info.st_size <= 1048576)
        code = stream.read(info.st_size + 1)
        require(len(code) == info.st_size
                and stamp(info) == stamp(os.fstat(stream.fileno())) == stamp(exercise.lstat())
                and hashlib.sha256(code).hexdigest() == exercise_sha
                and os.getppid() == parent and command(peer) == cmd)
    module = ModuleType("_installed_studio_child")
    module.__file__ = str(exercise)
    exec(compile(code, str(exercise), "exec"), vars(module))
    if frame:
        module._installed_child(
            parent, cmd, exercise_sha, runner_sha, receipt_sha, frame=frame, loans=loans,
            case_plan=case_plan,
        )
    elif archive_browser is not None:
        module._installed_child(
            parent, cmd, exercise_sha, runner_sha, receipt_sha,
            archive_browser=archive_browser, archive_wire=archive_wire,
            archive_operation=archive_operation,
            **(
                {
                    "earlier_grant_fd": earlier_grant_fd,
                    "earlier_container": earlier_container,
                }
                if earlier_grant_fd is not None
                else {}
            ),
        )
    else:
        module._installed_child(parent, cmd, exercise_sha, runner_sha, receipt_sha)

loans = []
try:
    with ExitStack() as stack:
        bootstrap(loans, stack)
except (Exception, KeyboardInterrupt):
    sys.exit(1)
finally:
    for fd in loans:
        os.close(fd)
"""


class LiveDriversUnavailable(Exception):
    """No reviewed adapter and production case drivers are wired yet."""


def require(condition):
    if not condition:
        raise ValueError("Unverified installed Studio handoff.")


def canonical(path):
    require(path.is_absolute() and path.resolve(strict=True) == path)
    return path


def private(path, *, directory=False, read_only=False):
    info = canonical(path).lstat()
    require(
        info.st_uid == os.getuid()
        and not info.st_mode & 0o7077
        and (not read_only or stat.S_IMODE(info.st_mode) in (0o400, 0o500))
        and (
            stat.S_ISDIR(info.st_mode)
            if directory
            else stat.S_ISREG(info.st_mode) and info.st_nlink == 1
        )
    )
    return info


def host_identity():
    # Do this before reading a receipt or importing code from either checkout.
    require(
        sys.platform == "linux"
        and os.uname().machine == "x86_64"
        and os.getuid() == os.geteuid() != 0
        and os.getgid() == os.getegid()
        and os.environ.get("OC_BOX_CONTAINER") != "1"
        and "container" not in os.environ
        and not any(os.path.lexists(p) for p in ("/.dockerenv", "/run/.containerenv"))
        and sys.flags.isolated
        and sys.flags.no_site
        and sys.dont_write_bytecode
        and os.getsid(0) == os.getpid()
    )


def host_process():
    host_identity()
    null = os.stat("/dev/null")
    require(
        all(
            stat.S_ISCHR(info.st_mode) and info.st_rdev == null.st_rdev
            for info in (os.fstat(fd) for fd in (0, 1, 2))
        )
    )
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)


def process_command(pid, *, maximum=16 * 1024):
    with (Path("/proc") / str(pid) / "cmdline").open("rb") as stream:
        raw = stream.read(maximum + 1)
    require(len(raw) <= maximum and raw.endswith(b"\0"))
    return [os.fsdecode(arg) for arg in raw[:-1].split(b"\0")]


def process_parent(pid):
    with (Path("/proc") / str(pid) / "status").open("rb") as stream:
        raw = stream.read(16 * 1024 + 1)
    match = re.search(rb"^PPid:\t([0-9]{1,10})$", raw, re.MULTILINE)
    require(len(raw) <= 16 * 1024 and match is not None)
    return int(match[1])


def _ordered_prefix(words, marker):
    require(words.count(marker) == 1)
    split = words.index(marker)
    require(
        split > 0
        and split + 2 < len(words)
        and re.fullmatch(r"[1-9][0-9]{0,8}", words[split + 1])
        and int(words[split + 1]) >= 3
    )
    return words[:split]


def _check_ordered_foreground(
    runner, runner_path, runner_pid, runner_sha, exercise_words
):
    """The sealed foreground must stay under the same ordered case."""
    require(
        runner.workspace_only_v2_exercise_bootstrap(exercise_words)
        == (runner_path, runner_sha)
    )
    command = process_command(runner_pid, maximum=32 * 1024)
    require(command[1:5] == ["-I", "-S", "-B", str(runner_path)])
    runner_words = command[5:]
    prefix = _ordered_prefix(runner_words, _CASE_RUNNER)
    exercise_prefix = _ordered_prefix(exercise_words, _CASE_EXERCISE)
    parent_tail = tuple(runner_words[len(prefix) + 2 :])
    child_tail = tuple(exercise_words[len(exercise_prefix) + 2 :])
    if hasattr(runner, "_operator_words"):
        parent_tail, parent_fd, parent_operator = runner._operator_words(parent_tail)
        child_tail, child_fd, child_operator = runner._operator_words(child_tail)
        require(
            (parent_fd is None) == (child_fd is None)
            and parent_operator == child_operator
        )
    # Descriptor numbers can differ per launch. Both private supervisors and
    # the fixed case come from the original authenticated tail.
    parent_tail, _, parent_actor = runner._xorg_actor_words(parent_tail)
    child_tail, _, child_actor = runner._xorg_actor_words(child_tail)
    parent_case, _, parent_supervisor = runner._original_capture_words(parent_tail)
    child_case, _, child_supervisor = runner._original_capture_words(child_tail)
    require(
        parent_case == child_case
        and parent_supervisor == child_supervisor
        and parent_actor == child_actor
    )


def _guest_runner_path(path):
    """Trust only the pinned root-owned guest deployment before loading code."""
    canonical(path)
    require(path.name == Path(_RUNNER).name and path.parent.name == "tools")
    for member in (path, *path.parents):
        info = member.lstat()
        require(
            info.st_uid == 0
            and not info.st_mode & 0o7022
            and (
                stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                if member == path
                else stat.S_ISDIR(info.st_mode)
            )
        )
    return path


def parent_options(runner_path, *, exercise=None, ordered=False):
    """Bind the receipt to the documented live runner, not a standalone CLI."""

    def current():
        return os.getppid() if exercise is None else process_parent(exercise)

    pid = current()
    peer = Path("/proc") / str(pid)
    require(
        peer.stat().st_uid == os.getuid()
        and (peer / "exe").resolve(strict=True)
        == Path(sys.executable).resolve(strict=True)
    )
    command = process_command(pid, maximum=(32 if ordered else 16) * 1024)
    require(command[1:5] == ["-I", "-S", "-B", str(runner_path)] and current() == pid)
    confirms = {"--confirm-disposable-host", "--confirm-frozen-candidate"}
    switches = confirms | {"--allow-operator-original-send"}
    opts = {}
    words = command[5:]
    # This identifies only the option prefix for runner bootstrap. The
    # hash-pinned runner authenticates the private tail and child channel.
    if ordered:
        words = _ordered_prefix(words, _CASE_RUNNER)
    args = iter(words)
    for name in args:
        require(re.fullmatch(r"--[a-z][a-z0-9-]*", name) and name not in opts)
        opts[name] = True if name in switches else next(args)
    require(confirms <= opts.keys())
    return pid, opts


def bootstrap_runner(path, commit, *, expected=None, ordered=False):
    """Load verified Git bytes, with no checkout on sys.path."""
    require(_COMMIT.fullmatch(commit))
    if ordered:
        _guest_runner_path(path)
    data = subprocess.run(
        [
            "/usr/bin/git",
            "--no-replace-objects",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            *(("-c", f"safe.directory={path.parents[1]}") if ordered else ()),
            "-C",
            path.parents[1],
            "show",
            f"{commit}:{_RUNNER}",
        ],
        env={
            "PATH": os.defpath,
            "LC_ALL": "C.UTF-8",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_OPTIONAL_LOCKS": "0",
        },
        cwd="/",
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=15,
        check=True,
    ).stdout
    require(0 < len(data) <= _MIB)
    digest = hashlib.sha256(data).hexdigest()
    require(expected is None or digest == expected)
    if expected is not None or ordered:
        # The foreground child starts no runner code before checking its pin.
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as stream:
            require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode))
            original = stream.read(_MIB + 1)
        require(data == original)
    runner = ModuleType("_installed_studio_runner")
    runner.__file__ = str(path)
    exec(compile(data, str(path), "exec"), runner.__dict__)
    runner.read_pin(path, maximum=_MIB, expected=digest)
    return runner, digest


def disk_mount(path):
    """Require local block-backed fixture storage, not a volatile/overlay path."""

    def unescape(value):
        return re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m[1], 8)]), value)

    with Path("/proc/self/mountinfo").open("rb") as stream:
        data = stream.read(_MIB + 1)
    require(len(data) <= _MIB)
    parts = [
        (line.split(), rest.split())
        for line, rest in (record.split(b" - ", 1) for record in data.splitlines())
    ]
    matches = [
        (len(where.parts), attrs[0], attrs[2], fs[0], unescape(fs[1]))
        for attrs, fs in parts
        if path.is_relative_to(where := Path(os.fsdecode(unescape(attrs[4]))))
    ]
    depth, mount_id, dev, kind, device = max(matches)
    require(
        sum(row[0] == depth for row in matches) == 1
        and kind in (b"btrfs", b"ext4", b"xfs")
        and device.startswith(b"/dev/")
        and stat.S_ISBLK(os.stat(device).st_mode)
    )
    info = path.stat()
    require(dev == f"{os.major(info.st_dev)}:{os.minor(info.st_dev)}".encode())
    return mount_id


def stock_send_environment(runner, batch, *, browser=None):
    """Derive the exact foreground environment for this synthetic login."""
    uid = os.getuid()
    account = pwd.getpwuid(uid)
    home = _STOCK_HOMES / account.pw_name
    runtime = Path(f"/run/user/{uid}")
    require(
        uid == os.geteuid() == account.pw_uid != 0
        and os.getgid() == os.getegid() == account.pw_gid
        and account.pw_name in {f"studio-{name}" for name in _BROWSERS}
        and (browser is None or account.pw_name == f"studio-{browser}")
        and account.pw_dir == str(home)
    )
    parent = canonical(_STOCK_HOMES).lstat()
    require(
        parent.st_uid == 0
        and stat.S_ISDIR(parent.st_mode)
        and not parent.st_mode & 0o022
    )
    private(home, directory=True)
    private(runtime, directory=True)
    bus = (runtime / "bus").lstat()
    require(bus.st_uid == uid and stat.S_ISSOCK(bus.st_mode))
    return {
        **runner._ENV,
        "PATH": "/usr/bin",
        "HOME": str(home),
        "USER": account.pw_name,
        "LOGNAME": account.pw_name,
        "XDG_RUNTIME_DIR": str(runtime),
        "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime}/bus",
        "OC_BOX_STATE_HOME": str(batch / "send-workspace/registry"),
    }


def admit_placement(
    args,
    runner,
    prerequisite,
    history,
    opts,
    *,
    stock_send=False,
    archive_browser=None,
    approval_context=None,
):
    if approval_context is None:
        prerequisite._host_guard()
    else:
        require(not stock_send and archive_browser is None)
        require(approval_context.check_conversion_placement() is True)
    for flag, exit_code in (("--container", 1), ("--vm", 0)):
        probe = subprocess.run(
            ["/usr/bin/systemd-detect-virt", flag, "--quiet"],
            env=runner._ENV,
            cwd="/",
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=10,
        )
        require(probe.returncode == exit_code)
    parent = prerequisite._private_parent(
        history, Path(opts["--work-dir"]), args.source, args.runner
    )
    account = pwd.getpwuid(os.getuid())
    batch = args.batch
    require(
        batch.parent == parent
        and re.fullmatch(r"studio-external-[a-z0-9_]{8}", batch.name)
        and not any(c in str(batch) for c in " \t,:\\\n\r")
        and batch == Path.cwd()
        and not parent.is_relative_to(Path(account.pw_dir).resolve())
        and not any(
            checkout.is_relative_to(parent) or parent.is_relative_to(checkout)
            for checkout in (args.source, args.runner)
        )
    )
    private(batch, directory=True)
    mount = disk_mount(batch)
    home, inputs, dist, install = (
        batch / name for name in ("home", "inputs", "dist", "installation")
    )
    env = {
        **runner._ENV,
        "HOME": str(home),
        "TMPDIR": str(batch),
        "PIP_CONFIG_FILE": "/dev/null",
        "PYTHONDONTWRITEBYTECODE": "1",
        "USER": account.pw_name,
        "LOGNAME": account.pw_name,
    }
    for key in ("CONFIG", "DATA", "CACHE", "STATE"):
        directory = home / key.lower()
        private(directory, directory=True)
        env[f"XDG_{key}_HOME"] = str(directory)
    expected_env = (
        stock_send_environment(runner, batch, browser=archive_browser)
        if stock_send or archive_browser is not None
        else env
    )
    require(os.environ == expected_env)
    for directory in (
        home,
        inputs,
        dist,
        install,
        args.fixture_dir,
        inputs / "provider-fixtures",
    ):
        private(directory, directory=True)
        require(disk_mount(directory) == mount)
    require(
        args.admission == batch / "admission.json"
        and args.fixture_dir == inputs / "live-fixtures"
        and args.oc_box == install / "bin/oc-box"
        and args.opencode_v2 == inputs / "opencode"
        and args.image_archive == inputs / "image.archive"
        and Path(__file__) == inputs / "exercise.py"
    )
    return mount


def admission(args, runner, contract, opts, runner_pins, *, profile=None):
    private(args.admission, read_only=True)
    digest, receipt = runner.checked_json(
        contract, args.admission, maximum=runner._ADMISSION_MAX
    )
    expected_hashes = {
        "exercise_sha256": "--expect-exercise-sha256",
        "manager_oracle_sha256": "--expect-manager-oracle-sha256",
        "image_archive_sha256": "--expect-image-sha256",
        **{
            name + "_sha256": "--expect-" + name.replace("_", "-") + "-sha256"
            for name in ("wheel", "sdist", "test_deps", "security")
        },
    }
    workspace_v2 = profile in contract.WORKSPACE_ONLY_V2_PROFILES
    operator_original = "--allow-operator-original-send" in opts
    require(
        (args.preflight_image_archive is not None) == workspace_v2
        and ("--preflight-image-archive" in opts) == workspace_v2
        and ("--expect-preflight-image-sha256" in opts) == workspace_v2
        and (not operator_original or workspace_v2)
    )
    if workspace_v2:
        require(
            args.preflight_image_archive
            == args.batch / "inputs/preflight-image.archive"
        )
        expected_hashes[contract.PREFLIGHT_IMAGE_PIN] = (
            "--expect-preflight-image-sha256"
        )
    if profile is not None:
        contract.require_workspace_only_handoff(receipt, profile=profile)
        require(
            receipt.get(contract.OPERATOR_ORIGINAL_POLICY, False) is operator_original
        )
    else:
        require(
            type(receipt) is dict
            and receipt.keys() == contract.HANDOFF_FIELDS
            and receipt["format"] == runner._FORMAT
            and receipt["scope"] == "admission-only"
            and receipt["external_acceptance_established"] is False
            and receipt["browser_order"] == list(_BROWSERS)
        )
    require(
        receipt["runner"]
        == {"commit": opts["--expect-runner-commit"], "sha256": runner_pins}
        and all(
            runner._SHA.fullmatch(receipt[key]) and receipt[key] == opts[option]
            for key, option in expected_hashes.items()
        )
        and all(
            runner._SHA.fullmatch(receipt[key])
            for key in (
                "launcher_sha256",
                "retained_wrapper_sha256",
                "native_sha256",
                "podman_executable_sha256",
            )
        )
    )
    return digest, receipt


def installed_site(batch):
    return (
        batch
        / f"installation/lib/python{sys.version_info.major}.{sys.version_info.minor}"
        / "site-packages"
    )


def installed_identity(args, runner, source_git, identity, receipt, contract):
    public = identity["version"].split("+", 1)[0]
    dist = args.batch / "dist"
    wheel = dist / f"oc_box-{public}-py3-none-any.whl"
    sdist = dist / f"oc_box-{public}.tar.gz"
    for path, key, limit in ((wheel, "wheel", 48 * _MIB), (sdist, "sdist", 64 * _MIB)):
        private(path, read_only=True)
        runner.read_pin(path, maximum=limit, expected=receipt[key + "_sha256"])
    package, data = runner.wheel_members(wheel, identity, source_git)
    require(
        package == receipt["installation_package_sha256"]
        and data == receipt["installation_data_sha256"]
        and package.get("web_studio_installed.py") == receipt["retained_wrapper_sha256"]
    )
    runner.read_pin(wheel, maximum=48 * _MIB, expected=receipt["wheel_sha256"])

    venv = args.batch / "installation"
    python = venv / "bin/python"
    private(python.parent, directory=True)
    require(python.resolve(strict=True) == Path(sys.executable).resolve(strict=True))
    cfg = venv / "pyvenv.cfg"
    private(cfg)
    _, raw = runner.read_pin(cfg, maximum=8192, read=True)
    values = [
        value.strip().lower()
        for line in raw.splitlines()
        for key, sep, value in (line.partition(b"="),)
        if sep and key.strip().lower() == b"include-system-site-packages"
    ]
    require(values == [b"false"])
    site = installed_site(args.batch)
    private(site, directory=True)
    for member in site.iterdir():
        require(
            not member.is_symlink()
            and not member.name.startswith(
                ("__editable__", "sitecustomize", "usercustomize")
            )
            and not member.name.endswith(".egg-link")
        )
        if member.name.endswith(".pth"):
            # The standard ensurepip/setuptools shim is not an editable
            # redirect. Refuse all other injected Python startup hooks.
            require(member.name == "distutils-precedence.pth")
            _, shim = runner.read_pin(member, maximum=1024, read=True)
            require(
                shim == b"import os; var = 'SETUPTOOLS_USE_DISTUTILS'; enabled = "
                b"os.environ.get(var, 'local') == 'local'; "
                b"enabled and __import__('_distutils_hack').add_shim();\n"
            )
    require(
        not any(
            p.name.startswith(("oc_box", "sitecustomize", "usercustomize"))
            for p in python.parent.iterdir()
        )
    )
    root = site / "oc_box"
    private(root, directory=True)
    actual = set()
    for member in root.rglob("*"):
        info = member.lstat()
        if stat.S_ISDIR(info.st_mode):
            private(member, directory=True)
            continue
        private(member)
        relative = member.relative_to(root).as_posix()
        require(relative in package)
        runner.read_pin(member, maximum=48 * _MIB, expected=package[relative])
        actual.add(relative)
    require(actual == package.keys())
    for name, sha in data.items():
        path = venv / name
        private(path)
        runner.read_pin(path, maximum=6 * _MIB, expected=sha)
    private(args.oc_box)
    _, launcher = runner.read_pin(
        args.oc_box, maximum=8192, expected=receipt["launcher_sha256"], read=True
    )
    require(
        launcher.startswith(b"#!" + os.fsencode(python) + b"\n")
        and os.access(args.oc_box, os.X_OK)
    )
    if receipt.get("profile") in contract.WORKSPACE_ONLY_V2_PROFILES:
        _, _, dependencies = runner.viewport_dependencies(
            contract, args.batch, receipt["test_deps_sha256"]
        )
        require(dependencies == receipt[contract.VIEWPORT_DEPENDENCY_PINS])
        runner.verify_viewport_install(site, dependencies)
    return site


def pinned_fixture_inputs(args, runner, fixtures, source_git):
    tracked = runner.fixture_sources(source_git)
    require(
        type(fixtures) is dict
        and tracked.keys() == fixtures.keys()
        and {path.name for path in args.fixture_dir.iterdir()} == fixtures.keys()
    )
    for name, digest in fixtures.items():
        require(type(digest) is str and runner._SHA.fullmatch(digest))
        path = args.fixture_dir / name
        private(path, read_only=True)
        runner.read_pin(path, maximum=_MIB, expected=digest)
        runner.source_file(source_git, args.source, tracked[name], expected=digest)


def pinned_inputs(args, runner, prerequisite, opts, receipt, source_git):
    engine = prerequisite._system_podman()
    require(engine == args.podman)
    runner.system_elf(engine, receipt["podman_executable_sha256"])
    private(args.opencode_v2, read_only=True)
    require(prerequisite._native_digest(args.opencode_v2) == receipt["native_sha256"])
    private(args.image_archive, read_only=True)
    runner.read_pin(
        args.image_archive,
        maximum=4096 * _MIB,
        expected=receipt["image_archive_sha256"],
    )
    if args.preflight_image_archive is not None:
        private(args.preflight_image_archive, read_only=True)
        runner.read_pin(
            args.preflight_image_archive,
            maximum=4096 * _MIB,
            expected=receipt["preflight_image_archive_sha256"],
        )
    exercise = Path(__file__)
    private(exercise, read_only=True)
    runner.read_pin(exercise, maximum=_MIB, expected=receipt["exercise_sha256"])
    runner.source_file(
        source_git, args.source, _EXERCISE, expected=receipt["exercise_sha256"]
    )
    pinned_fixture_inputs(args, runner, receipt["exercise_fixtures_sha256"], source_git)
    runner.check_provider_inputs(
        source_git,
        args.source,
        args.batch / "inputs/provider-fixtures",
        receipt["exercise_provider_donors_sha256"],
    )

    active_browsers = (
        ("brave",)
        if receipt.get("profile") == "studio-workspace-only-v2-brave"
        else _BROWSERS
    )
    require(
        type(receipt["browsers"]) is dict
        and receipt["browsers"].keys() == set(active_browsers)
    )
    browser_ids = set()
    for name in active_browsers:
        path = getattr(args, name)
        row = receipt["browsers"][name]
        require(
            Path(opts["--" + name]) == path
            and type(row) is dict
            and row.keys() == {"version", "executable_sha256"}
            and row["executable_sha256"] == opts[f"--expect-{name}-sha256"]
        )
        prefix, suffix = {
            "brave": (
                "Brave Browser",
                r"(?: Chromium: [0-9]+(?:\.[0-9]+){1,4})?(?: unknown)?",
            ),
            "firefox": ("Mozilla Firefox", r"(?:esr)?"),
        }[name]
        require(
            re.fullmatch(rf"{prefix} [0-9]+(?:\.[0-9]+){{1,4}}{suffix}", row["version"])
        )
        runner.system_elf(path, row["executable_sha256"])
        info = path.stat()
        browser_ids.add((info.st_dev, info.st_ino))
    require(len(browser_ids) == len(active_browsers))


class _FixtureImports:
    """Resolve reviewed Python bytes without using a checkout or venv search path."""

    def __init__(self, handoff, stdlib):
        self.handoff = handoff
        self.runner, self.stdlib = handoff.runner, stdlib
        self.standard_paths = (stdlib, canonical(stdlib / "lib-dynload"))
        self._standard_finders = {}
        self.members = {}
        self.providers = frozenset(
            Path(name).stem for name in self.runner._PROVIDER_DONORS
        )
        self.fixtures = set()
        receipt, args = handoff.receipt, handoff.args

        def add(name, path, digest, *, package=False, installed=False):
            require(name not in self.members and self.runner._SHA.fullmatch(digest))
            self.members[name] = (path, digest, package, installed)

        donors = receipt["exercise_provider_donors_sha256"]
        require(donors.keys() == set(self.runner._PROVIDER_DONORS))
        for name, digest in donors.items():
            add(Path(name).stem, args.batch / "inputs/provider-fixtures" / name, digest)
        for name, digest in receipt["exercise_fixtures_sha256"].items():
            source = Path(name)
            if source.suffix != ".py":
                continue
            require(source.stem.isidentifier() and source.stem != "__init__")
            full = _FIXTURE_PACKAGE + "." + source.stem
            add(full, args.fixture_dir / name, digest)
            self.fixtures.add(full)
        root = handoff.site / "oc_box"
        for name, digest in receipt["installation_package_sha256"].items():
            source = Path(name)
            if source.suffix != ".py":
                continue
            parts = source.with_suffix("").parts
            if not all(part.isidentifier() for part in parts):
                continue  # Installed resource, not a Python import name.
            package = parts[-1] == "__init__"
            full = ".".join(("oc_box", *(parts[:-1] if package else parts)))
            add(full, root / source, digest, package=package, installed=True)
        require("oc_box" in self.members and self.members["oc_box"][2])
        self.owned_roots = self.providers | {"oc_box", _FIXTURE_PACKAGE}
        for name, digest in receipt.get("installation_dependencies_sha256", {}).items():
            source = Path(name)
            parts = source.with_suffix("").parts
            package = parts[-1] == "__init__"
            full = ".".join(parts[:-1] if package else parts)
            add(full, handoff.site / source, digest, package=package, installed=True)
            self.owned_roots |= {parts[0]}

    def trusted_stdlib_path(self, value):
        if not isinstance(value, str) or not Path(value).is_absolute():
            return False
        path = Path(value)
        excluded = {"site-packages", "dist-packages"}
        resolved = path.resolve(strict=True)
        return (
            resolved.is_relative_to(self.stdlib)
            and not excluded.intersection(path.parts)
            and not excluded.intersection(resolved.parts)
        )

    def cached_stdlib(self, name, module):
        spec = getattr(module, "__spec__", None)
        if getattr(spec, "origin", None) in (
            "built-in",
            "frozen",
        ) or self.trusted_stdlib_path(getattr(module, "__file__", None)):
            return True
        # Older supported CPython exposes these synthetic children of typing.
        if name in ("typing.io", "typing.re"):
            parent = sys.modules.get("typing")
            return (
                module is not None
                and parent is not None
                and vars(parent).get(name.split(".")[1]) is module
                and self.trusted_stdlib_path(getattr(parent, "__file__", None))
            )
        return False

    def find_spec(self, fullname, path=None, target=None):
        if target is not None:
            raise ImportError("Reload is unavailable in the installed Studio fixture.")
        if fullname == _FIXTURE_PACKAGE:
            return ModuleSpec(fullname, self, is_package=True)
        if entry := self.members.get(fullname):
            file, _, package, _ = entry
            spec = ModuleSpec(fullname, self, origin=str(file), is_package=package)
            spec.has_location = True
            return spec
        if fullname.partition(".")[0] in sys.stdlib_module_names:
            spec = BuiltinImporter.find_spec(fullname) or FrozenImporter.find_spec(
                fullname
            )
            if spec is not None:
                return spec
            for directory in (
                path if path is not None else map(str, self.standard_paths)
            ):
                if not self.trusted_stdlib_path(directory):
                    break
                finder = self._standard_finders.get(directory)
                if finder is None:
                    finder = self._standard_finders[directory] = FileFinder(
                        directory,
                        (ExtensionFileLoader, EXTENSION_SUFFIXES),
                        (SourceFileLoader, SOURCE_SUFFIXES),
                    )
                spec = finder.find_spec(fullname)
                if spec is not None and self.trusted_stdlib_path(spec.origin):
                    return spec
        raise ImportError("Import is not in the installed Studio fixture provenance.")

    def create_module(self, spec):
        return None  # Let Python register the exact identity before execution.

    def exec_module(self, module):
        name = module.__name__
        if name == _FIXTURE_PACKAGE:
            return  # Synthetic package; no __init__ or ordinary filesystem search.
        path, digest, _, installed = self.members[name]
        private(path, read_only=not installed)
        _, code = self.runner.read_pin(path, maximum=_MIB, expected=digest, read=True)
        exec(compile(code, str(path), "exec"), module.__dict__)

    def load(self, name):
        require(sys.meta_path == [self] and name in self.fixtures | self.providers)
        return import_module(name)


@contextmanager
def fixture_modules(handoff):
    """Reserve the sealed import lifetime for an admitted process."""
    require(
        sys.flags.isolated
        and sys.flags.no_site
        and sys.dont_write_bytecode
        and os.getppid() == handoff.parent
        and disk_mount(handoff.args.batch) == handoff.mount
        and handoff.recheck_inputs() == handoff.site
    )
    loader = _FixtureImports(handoff, Path(os.__file__).resolve(strict=True).parent)
    for name, module in tuple(sys.modules.items()):
        root = name.partition(".")[0]
        require(root not in loader.owned_roots | {"tools"})
        if name == "__main__":
            continue
        require(loader.cached_stdlib(name, module))
    previous_path, previous_meta = sys.path[:], sys.meta_path[:]
    sys.path[:] = list(map(str, loader.standard_paths))
    sys.meta_path[:] = [loader]
    try:
        yield loader.load
    finally:
        sys.meta_path[:] = previous_meta
        sys.path[:] = previous_path
        for name in tuple(sys.modules):
            if name.partition(".")[0] in loader.owned_roots:
                del sys.modules[name]


def studio_arguments(workspace, root):
    require(re.fullmatch(r"[a-f0-9]{32}", workspace))
    require(re.fullmatch(r"ses[A-Za-z0-9_-]{1,125}", root))
    return ["web", "--studio", "--workspace", workspace, "--session", root]


class InstalledForeground:
    """Hold the exact direct Popen and its private PTY, even on refusal.

    The gated caller owns the PTY and exclusive waits from spawn through real
    shutdown. The bootstrap permission is consumed before installed code
    loads. Only the archive mode keeps the write-half-closed socket for evidence.
    """

    def __init__(
        self,
        handoff,
        workspace,
        root,
        *,
        controls=None,
        case_plan=b"",
        archive_browser=None,
        archive_operation="workspace-backup",
        earlier_grant_fd=None,
        earlier_container=None,
    ):
        require(
            handoff is not None
            and handoff is _admitted_handoff
            and threading.current_thread() is threading.main_thread()
        )
        primary = _admitted_browser_primary
        if primary is not None and primary[0] is handoff:
            if archive_browser is not None:
                require(controls is None and archive_browser == primary[1])
            else:
                require(
                    controls is not None
                    and controls._browser == primary[1]
                    and (
                        controls._role == "primary"
                        or (
                            controls._role == "repeat"
                            and _admitted_browser_repeat is handoff
                        )
                    )
                )
        else:
            require_live_drivers(handoff)
        require(
            os.getppid() == handoff.parent
            and disk_mount(handoff.args.batch) == handoff.mount
            and handoff.recheck_inputs() == handoff.site
        )
        args = handoff.args
        python = args.oc_box.with_name("python")
        require(os.path.samefile(python, "/proc/self/exe"))
        self._parent = os.getpid()
        self._runner = handoff.parent
        self._permit = b"OSF1" + "".join(
            (
                handoff.receipt["exercise_sha256"],
                handoff.receipt["runner"]["sha256"][_RUNNER],
                handoff.receipt_sha,
            )
        ).encode("ascii")
        require(re.fullmatch(rb"OSF1[a-f0-9]{192}", self._permit))
        arguments = studio_arguments(workspace, root)
        self._controls = controls
        self._case_plan = case_plan
        self._archive_browser = archive_browser
        self._archive_operation = archive_operation
        self._earlier_grant_fd = earlier_grant_fd
        self._archive_module = self._archive_result = None
        self._authorization_spent = False
        require(
            type(case_plan) is bytes
            and (not case_plan or controls is not None)
            and type(archive_operation) is str
            and (
                archive_operation == "workspace-backup"
                or (
                    archive_browser is not None
                    and archive_operation
                    in ("workspace-restore", "session-backup", "earlier-grant")
                )
            )
            and (
                (archive_operation == "earlier-grant")
                == (earlier_container is not None)
            )
            and (earlier_grant_fd is None or archive_operation == "earlier-grant")
        )
        environment = dict(os.environ)
        if archive_browser is not None:
            require(
                type(archive_browser) is str
                and archive_browser in _BROWSERS
                and handoff.profile in _V2_PROFILES
                and controls is None
                and not case_plan
                and environment
                == stock_send_environment(
                    handoff.runner, args.batch, browser=archive_browser
                )
            )
            (loader,) = sys.meta_path
            require(type(loader) is _FixtureImports and loader.handoff is handoff)
            self._archive_module = loader.load(_ARCHIVE_FOREGROUND)
            browser_code = b"B" if archive_browser == "brave" else b"F"
            self._permit = b"OSFA" + self._permit[4:] + browser_code
            if archive_operation == "earlier-grant":
                require(
                    (
                        earlier_grant_fd is None
                        or (type(earlier_grant_fd) is int and earlier_grant_fd >= 3)
                    )
                    and type(earlier_container) is str
                    and re.fullmatch(r"[a-f0-9]{64}", earlier_container)
                )
                self._permit += b"E" + earlier_container.encode("ascii")
            else:
                self._permit += {
                    "workspace-backup": b"",
                    "workspace-restore": b"R",
                    "session-backup": b"S",
                }[archive_operation]
        if controls is not None:
            require(handoff.profile in _V2_PROFILES)
            (loader,) = sys.meta_path
            require(type(loader) is _FixtureImports and loader.handoff is handoff)
            control_module = loader.load(_FOREGROUND_CONTROLS)
            require(type(controls) is control_module.ParentForegroundControls)
            require(len(case_plan) <= control_module._CASE_MAX)
            controls.reserve(
                args.expect_commit,
                handoff.receipt_sha,
                workspace,
                root,
                case_plan=case_plan,
            )
        parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        master = None
        self._process = None
        self._spawn_uncertain = False
        self._permission = parent
        self.master = None
        try:
            with child:
                parent.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
                child.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
                self._command = (
                    str(python),
                    "-I",
                    "-S",
                    "-B",
                    "-c",
                    _FOREGROUND_BOOTSTRAP,
                    str(child.fileno()),
                    *arguments,
                )
                master, slave = pty.openpty()
                self.master = master
                try:
                    os.set_blocking(master, False)
                    if hasattr(termios, "tcsetwinsize"):
                        termios.tcsetwinsize(slave, (40, 120))
                    else:
                        fcntl.ioctl(
                            slave,
                            termios.TIOCSWINSZ,
                            struct.pack("HHHH", 40, 120, 0, 0),
                        )
                    interrupted = False

                    def defer(*_):
                        nonlocal interrupted
                        interrupted = True

                    previous = signal.signal(signal.SIGINT, defer)
                    try:
                        self._spawn_uncertain = True
                        self._process = subprocess.Popen(
                            self._command,
                            # The admitted venv's Python aliases this already running interpreter.
                            executable="/proc/self/exe",
                            cwd=args.batch,
                            env=environment,
                            stdin=slave,
                            stdout=slave,
                            stderr=slave,
                            start_new_session=True,
                            pass_fds=(child.fileno(),),
                        )
                        self._pid = self._process.pid
                        self._spawn_uncertain = False
                    finally:
                        signal.signal(signal.SIGINT, previous)
                    if interrupted:
                        raise KeyboardInterrupt
                finally:
                    os.close(slave)
        except BaseException:
            try:
                parent.close()
            except (Exception, KeyboardInterrupt):
                self._spawn_uncertain = True
                raise
            if (
                master is not None
                and self._process is None
                and not self._spawn_uncertain
            ):
                os.close(master)
                self.master = None
            raise
        self.master = master
        self._permission = parent

    @property
    def process(self):
        return self._process

    def authorize(self, *, earlier_grant_fd=None):
        """Release one attempt; the Popen and PTY stay with the caller."""
        grant_fd = (
            earlier_grant_fd if earlier_grant_fd is not None else self._earlier_grant_fd
        )
        require(
            os.getpid() == self._parent
            and threading.current_thread() is threading.main_thread()
            and not self._authorization_spent
            and self._permission.fileno() >= 3
            and (
                (
                    self._archive_operation == "earlier-grant"
                    and type(grant_fd) is int
                    and grant_fd >= 3
                )
                if grant_fd is not None or self._archive_operation == "earlier-grant"
                else True
            )
        )
        self._authorization_spent = True
        wire = self._permission
        keep = False
        try:
            process = self.process
            require(
                os.getppid() == self._runner
                and type(process) is subprocess.Popen
                and process.pid == self._pid
                and process.returncode is None
            )
            # Popen's exec notification can precede a readable /proc cmdline.
            # Wait for one credentialed ready frame from the same Python child.
            credentials = struct.pack("=iII", process.pid, os.getuid(), os.getgid())
            wire.settimeout(3)
            ready, ancillary, flags, _ = wire.recvmsg(
                4, socket.CMSG_SPACE(len(credentials)), socket.MSG_CMSG_CLOEXEC
            )
            for level, kind, value in ancillary:
                if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
                    for (fd,) in struct.iter_unpack("=i", value):
                        os.close(fd)
            require(
                ready == b"OSFR"
                and ancillary
                == [(socket.SOL_SOCKET, socket.SCM_CREDENTIALS, credentials)]
                and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
                and os.getppid() == self._runner
                and os.waitid(
                    os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT
                )
                is None
                and tuple(process_command(process.pid)) == self._command
                and os.path.samefile(f"/proc/{process.pid}/exe", "/proc/self/exe")
                and os.path.samefile(self._command[0], "/proc/self/exe")
                and os.getsid(process.pid) == process.pid
            )
            wire.settimeout(1)
            if self._archive_module is not None:
                self._archive_result = self._archive_module.ArchiveForegroundResult(
                    process, wire, self._archive_browser, self._archive_operation
                )
            if self._controls is None:
                if grant_fd is not None:
                    ancillary = [
                        (
                            socket.SOL_SOCKET,
                            socket.SCM_RIGHTS,
                            struct.pack("=i", grant_fd),
                        )
                    ]
                    require(
                        wire.sendmsg([self._permit], ancillary) == len(self._permit)
                    )
                else:
                    require(wire.send(self._permit) == len(self._permit))
            else:
                self._controls.grant(
                    wire, process, self._permit[4:], case_plan=self._case_plan
                )
            wire.shutdown(socket.SHUT_WR)
            keep = self._archive_result is not None
        finally:
            if not keep:
                wire.close()

    def refuse(self):
        """Withhold permission. The caller still owns direct-child cleanup."""
        if self._permission is not None:
            self._permission.close()

    def reap_archive(self, *, deadline):
        """Reap the original archive child after a refused result; send no signal."""
        require(self._archive_result is not None)
        return self._archive_result.held.reap(deadline=deadline)


@dataclass(frozen=True, slots=True)
class SendRouting:
    """Scoped stock Xorg routing observation for one Send slot."""

    role: str
    owner_tab_sha256: str
    target_sha256: str


def _routing_digest(*identity):
    serialized = json.dumps(identity, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(serialized.encode("ascii")).hexdigest()


def _bound_manager_tab(loader, browser, tab, manager_url, expected_browser):
    actor = loader.load(_X11_INPUT)
    stock = actor.stock_window
    require(
        type(browser) is actor.stock_browser.StockBrowser
        and type(tab) is stock._ExistingTab
        and browser._binding is tab
        and browser._navigation_started
        and browser._browser == tab._browser == expected_browser
        and tab._armed
        and tab._spent
        and type(tab._child) is stock._Owned
        and type(tab._manager) is stock._WindowBinding
        and tab._manager._child is tab._child
        and type(manager_url) is str
        and manager_url == tab._url == tab._manager._url
        and stock._MANAGER_URL.fullmatch(manager_url)
    )
    pid = browser.check_current()
    require(tab._child.pid == pid)
    return actor, tab._manager, pid


class InstalledSendCase:
    """One staged case; only Brave can hand history to a second foreground.

    The live driver keeps the staged context until both children are done and
    owns each returned PTY and exact child, including refused grants and
    uncertain shutdown. Each route drives only its assigned Send slot. The
    driver provides the independent graphical and terminal evidence.
    ``collect_primary`` and ``collect_repeat`` return only finalized
    native/provider fields by Send slot. Each takes custody of
    the exact reap; no caller may wait on or poll those Popen objects first.
    """

    def __init__(
        self,
        handoff,
        staged,
        *,
        browser,
        container_id,
        artifacts,
        deadline,
        terminal_identity=False,
        deferred_merge=False,
    ):
        require(
            handoff is not None
            and handoff is _admitted_handoff
            and threading.current_thread() is threading.main_thread()
        )
        _require_installed_send_driver(handoff, browser)
        (loader,) = sys.meta_path
        require(
            handoff.profile in _V2_PROFILES
            and type(loader) is _FixtureImports
            and loader.handoff is handoff
            and os.getppid() == handoff.parent
            and re.fullmatch(r"[a-f0-9]{64}", container_id)
        )
        fixture = loader.load(_FOREGROUND_CASE)
        self._control_module = loader.load(_FOREGROUND_CONTROLS)
        self._plan, self._binding = fixture.claim_stage(
            handoff,
            staged,
            browser=browser,
            artifacts=artifacts,
            **({"terminal_identity": True} if terminal_identity else {}),
            **({"deferred_merge": True} if deferred_merge else {}),
        )
        self._handoff, self._staged, self._fixture = handoff, staged, fixture
        self._loader = loader
        self._browser, self._deadline = browser, deadline
        self._workspace = staged._workspace
        self._owner = os.getpid(), threading.current_thread()
        scope = self._control_module.release_scope(
            handoff.args.expect_commit,
            handoff.receipt_sha,
            self._workspace,
            fixture.ROOT,
            hashlib.sha256(container_id.encode("ascii")).hexdigest(),
        )
        self._relay = self._control_module.release.WorkspaceReleaseRelay(
            scope, deadline=deadline
        )
        self._phase = "new"
        self._plans = {}
        self._manager_urls = {}
        self._native_origins = {}
        self._reviewed_panels = set()
        self._primary_chat_tab = None
        self._routing = {}
        self._views = {}
        self._native_results = {}
        self._archive_handoff = False
        self._archive_sequence = None
        self.primary = self.repeat = None
        self.repeat_admission = None

    def _owned(self):
        require(self._owner == (os.getpid(), threading.current_thread()))

    def _advance(self, before, after):
        self._owned()
        require(self._phase == before)
        self._phase = after

    def _spawn(self, role):
        self._fixture.verify_stage(self._staged, self._binding, deadline=self._deadline)
        controls = self._plans[role] = self._control_module.ParentForegroundControls(
            role,
            self._relay,
            browser=self._browser,
            deadline=min(self._deadline, monotonic() + 590),
        )
        # Retain the object before attempting the spawn; a failed constructor
        # does not prove there was no original child or no retained PTY.
        foreground = InstalledForeground.__new__(InstalledForeground)
        foreground._process = foreground._permission = foreground.master = None
        foreground._spawn_uncertain = False
        setattr(self, role, foreground)
        foreground.__init__(
            self._handoff,
            self._workspace,
            self._fixture.ROOT,
            controls=controls,
            case_plan=self._plan,
        )
        return foreground

    def spawn_primary(self):
        self._advance("new", "primary")
        self.primary = self._spawn("primary")
        return self.primary

    def collect_primary(self):
        """Return primary evidence; only Brave can then start a repeat."""
        self._advance("primary", "spent")
        evidence = self._plans["primary"]._collect_result()
        self._native_results["primary"] = json.dumps(evidence, separators=(",", ":"))
        if self._browser == "brave":
            self._phase = "collected"
        return evidence

    def spawn_repeat(self):
        self._advance("collected", "repeat")
        self.repeat = self._spawn("repeat")
        return self.repeat

    def deliver_repeat(self):
        self._owned()
        # The child asks for the history loan only after the original repeat
        # document redeems its approval. Awaiting it before the invitation
        # would block the browser from reaching that document.
        require("repeat" in self._reviewed_panels)
        self._advance("repeat", "spent")
        self.repeat_admission = self._relay.deliver(self._plans["repeat"].held)
        self._phase = "delivered"

    def bind_draft_witness(self, foreground, browser, tab, *, deadline):
        """Bind the two predeclared unsent lines to the admitted original tab."""
        role, plan = self._case_foreground(foreground, deadline, ("primary",))
        require(role in self._reviewed_panels and not self._routing)
        self._bound_tab(browser, tab, self._manager_urls[role], role)
        plan.held._live()
        module = self._loader.load(_DRAFT_WITNESS)
        return module.DraftContinuity(
            tab,
            native_origin=self._native_origins[role],
            root=self._fixture.ROOT,
            seed_title=self._fixture.profile.SEED_TITLE,
            chat="Synthetic Chat draft 47",
            original="Synthetic Original draft 53",
            deadline=deadline,
        )

    def _case_foreground(self, foreground, deadline, phases):
        self._owned()
        require(
            self._handoff is _admitted_handoff
            and sys.meta_path == [self._loader]
            and os.getppid() == self._handoff.parent
            and self._phase in phases
            and type(deadline) in (float, int)
            and deadline <= self._deadline
        )
        role = "primary" if self._phase == "primary" else "repeat"
        current = self.primary if role == "primary" else self.repeat
        plan = self._plans[role]
        require(
            type(foreground) is InstalledForeground
            and foreground is current
            and foreground._controls is plan
            and plan._spent
            and plan._scope is self._relay._scope
            and plan._case_sha256 == hashlib.sha256(self._plan).hexdigest()
            and type(plan.held) is self._control_module.send.HeldSendChild
            and plan.held._process is foreground.process
            and deadline <= plan._expires / self._control_module._SECOND
        )
        return role, plan

    def take_invitation(self, foreground, *, create_terminal, deadline):
        """Make the two reviewed host decisions, then return one manual-open link."""
        role, plan = self._case_foreground(foreground, deadline, ("primary", "repeat"))
        reader = self._loader.load(_FOREGROUND_INVITATION)
        profile = self._fixture.profile
        reader.review_owner(
            foreground.master,
            plan.held,
            workspace=self._workspace,
            project=self._staged._paths[0],
            root=self._fixture.ROOT,
            provider=profile._PROVIDER,
            model=profile._MODEL,
            create_terminal=create_terminal,
            deadline=deadline,
        )
        invitation = reader.take(foreground.master, plan.held, deadline=deadline)
        self._manager_urls[role] = invitation.manager_url
        self._native_origins[role] = invitation.native_origin
        return invitation

    def _bound_tab(self, browser, tab, manager_url, role):
        require(manager_url == self._manager_urls.get(role))
        return _bound_manager_tab(
            self._loader, browser, tab, manager_url, self._browser
        )

    def review_panels(
        self,
        foreground,
        browser,
        tab,
        *,
        enable_workspace,
        deadline,
        enable_settings=False,
    ):
        """Review the live original document; the browser still needs its own click."""
        role, plan = self._case_foreground(foreground, deadline, ("primary", "repeat"))
        _, binding, _ = self._bound_tab(
            browser, tab, self._manager_urls.get(role), role
        )
        binding.recheck(deadline=deadline)
        reader = self._loader.load(_FOREGROUND_INVITATION)
        reader.review_panels(
            foreground.master,
            plan.held,
            workspace=self._workspace,
            project=self._staged._paths[0],
            root=self._fixture.ROOT,
            enable_workspace=enable_workspace,
            deadline=deadline,
            **({"enable_settings": True} if enable_settings else {}),
        )
        binding.recheck(deadline=deadline)
        self._reviewed_panels.add(role)

    def _tab_digest(self, binding, plan, pid):
        anchors = binding._anchors
        return _routing_digest(
            "owner-tab",
            plan._scope._wire(),
            plan.held._pid,
            binding._url,
            self._browser,
            pid,
            anchors.chrome,
            anchors.document,
        )

    def _turn_plan(self, slot):
        wire = self._fixture.wire
        if slot == "primary":
            return len(wire._SEED), wire.legacy.SEND_TEXT, wire.legacy.REPLY_TEXT
        profile = wire.profile(slot)
        require(
            profile.root == self._fixture.ROOT and profile.transcript[-1][0] == "user"
        )
        return len(profile.transcript) - 1, profile.transcript[-1][1], profile.reply

    def _view_scope(self, foreground, browser, tab, slot, deadline):
        role, plan = self._case_foreground(
            foreground, deadline, ("primary", "delivered")
        )
        require(
            type(slot) is str
            and slot in self._control_module._ROLES[role][1]
            and slot in self._routing
        )
        _, binding, pid = self._bound_tab(
            browser, tab, self._manager_urls.get(role), role
        )
        routing = self._routing[slot]
        require(
            routing.role == slot
            and routing.owner_tab_sha256 == self._tab_digest(binding, plan, pid)
        )
        plan.held._live()
        return role, plan, binding, routing

    def observe_chat_turn(self, foreground, browser, tab, *, slot, deadline):
        """Read the visible Chat rows after the driver's separate Refresh gesture."""
        _, _, binding, routing = self._view_scope(
            foreground, browser, tab, slot, deadline
        )
        views = self._views.setdefault(slot, {})
        require("chat" not in views)
        index, prompt, reply = self._turn_plan(slot)
        observed = binding.observe_rendered_turn(
            "chat",
            owner_tab_sha256=routing.owner_tab_sha256,
            root=self._fixture.ROOT,
            seed_title=self._fixture.profile.SEED_TITLE,
            prompt_index=index,
            prompt=prompt,
            reply=reply,
            deadline=deadline,
        )
        self._view_scope(foreground, browser, tab, slot, deadline)
        if observed is not None:
            views["chat"] = observed
        return type(observed) is dict

    def observe_original_pair(
        self,
        foreground,
        browser,
        tab,
        *,
        desktop,
        slot,
        seed_point,
        copy_point,
        deadline,
        operator=None,
        operator_step=None,
    ):
        """Observe the exact completed Send's Original rows once on this owner."""
        role, _, _, routing = self._view_scope(foreground, browser, tab, slot, deadline)
        if _admitted_browser_primary is not None:
            require(operator is not None)
        if operator is not None:
            module = self._loader.load(_OPERATOR_COORDINATION)
            require(
                type(operator) is module.ExerciseOperator
                and operator.crop_role(operator_step) == slot
            )
        views = self._views.setdefault(slot, {})
        require("original_open_code" not in views)
        views["original_open_code"] = None  # Spend the separate capture decision.
        _, prompt, reply = self._turn_plan(slot)
        adapter = self._loader.load(_ORIGINAL_LIVE_CAPTURE)
        result = adapter.observe_original_pair(
            browser,
            tab,
            desktop=desktop,
            native_origin=self._native_origins.get(role),
            root=self._fixture.ROOT,
            owner_tab_sha256=routing.owner_tab_sha256,
            seed_title=self._fixture.profile.SEED_TITLE,
            prompt=prompt,
            reply=reply,
            seed_point=seed_point,
            copy_point=copy_point,
            deadline=deadline,
            operator=operator,
            operator_step=operator_step,
        )
        self._view_scope(foreground, browser, tab, slot, deadline)
        require(type(result) is adapter.pair.VisiblePair)
        views["original_open_code"] = {
            key: getattr(result, key)
            for key in (
                "owner_tab_sha256",
                "root_sha256",
                "prompt_sha256",
                "reply_sha256",
            )
        }
        return True

    def route_chat_send(
        self,
        foreground,
        browser,
        tab,
        *,
        manager_url,
        session,
        window,
        point,
        devices,
        deadline,
    ):
        """Route the approved Chat Send in the current owner's already browsed tab.

        The admitted driver supplies the fragment-free manager URL from the
        exact foreground's invitation and the separately reviewed seat, XID,
        pointer position and XI2 devices. It owns enrollment, approval and the
        draft. This returns routing digests after both witnesses retire; it
        does not attest to DOM handling, the native turn or rendered views.
        """
        return self._route_send(
            foreground,
            browser,
            tab,
            manager_url=manager_url,
            session=session,
            window=window,
            point=point,
            devices=devices,
            deadline=deadline,
            original=False,
        )

    def route_original_send(
        self,
        foreground,
        browser,
        tab,
        *,
        manager_url,
        session,
        window,
        point,
        devices,
        deadline,
    ):
        """Route one witnessed stock Send in the same primary owner and tab."""
        return self._route_send(
            foreground,
            browser,
            tab,
            manager_url=manager_url,
            session=session,
            window=window,
            point=point,
            devices=devices,
            deadline=deadline,
            original=True,
        )

    def _route_send(
        self,
        foreground,
        browser,
        tab,
        *,
        manager_url,
        session,
        window,
        point,
        devices,
        deadline,
        original,
    ):
        role, plan = self._case_foreground(
            foreground, deadline, ("primary", "delivered")
        )
        require(role in self._reviewed_panels)
        send = self._control_module.send
        held = plan.held
        slot = "primary_original_open_code" if original else role
        if original:
            require(
                role == "primary"
                and self._primary_chat_tab is not None
                and plan.attempts[0].readback()
                == send.SendChannelReadback(send.SendPhase.RETIRED, False)
            )
        attempt = plan.attempts[int(original)]
        require(
            type(attempt) is send.ParentSendAttempt
            and attempt._wire.role == send._role(slot)
            and attempt.readback()
            == send.SendChannelReadback(send.SendPhase.NEW, False)
            and devices is not None
        )
        send._deadline(deadline)

        actor, binding, pid = self._bound_tab(browser, tab, manager_url, role)
        stock = actor.stock_window
        owner_tab = self._tab_digest(binding, plan, pid)
        if original:
            require(owner_tab == self._primary_chat_tab)
            native_origin = self._native_origins.get(role)
            root = self._fixture.ROOT
            require(
                hashlib.sha256(root.encode("ascii")).hexdigest()
                == plan._scope.root_sha256
                and stock._original_session_url(manager_url, native_origin, root)
                is not None
            )

        placement = dict(
            session=session,
            window=window,
            point=point,
            devices=devices,
            deadline=deadline,
        )

        try:
            attempt.bind(held, deadline=deadline)
            attempt.wait_ready()
            if original:
                path = tab.qualify_original_send(
                    native_origin=native_origin,
                    root=root,
                    point=point,
                    deadline=deadline,
                )
                control = actor._OriginalSend(tab, native_origin, root, path)
                attempt.start()
                routed = actor.route_original_send(browser, control, **placement)
                control_ref = path[1][-1]
            else:
                control = binding.acquire_send_control(deadline=deadline)
                attempt.start()
                routed = actor.route_chat_send(
                    browser, binding, control, action_role=slot, **placement
                )
                control_ref = control.button
            if not (
                type(routed) is actor.xorg_click_trace.RoutedClick
                and browser._binding is tab
                and tab._manager is binding
                and (routed.target.pid, routed.target.window) == (pid, window)
                and (routed.target.root_x, routed.target.root_y) == point
                and (routed.device, routed.source) == devices
            ):
                raise actor.ClickUnconfirmed("x11-xtest-click-unconfirmed")
            target = _routing_digest(
                "original-send" if original else "chat-send",
                owner_tab,
                control_ref,
                routed.target.resource_base,
                routed.target.window,
                routed.target.root,
                point,
                routed.event_point,
            )
            attempt.finish()
            attempt.wait_retired()
            if slot == "primary":
                self._primary_chat_tab = owner_tab
            routing = SendRouting(slot, owner_tab, target)
            self._routing[slot] = routing
            return routing
        except BaseException:
            attempt.cancel()
            raise

    def collect_repeat(self):
        """Return evidence from the exact repeat after delivering prior history."""
        self._advance("delivered", "spent")
        controls = self._plans["repeat"]
        evidence = controls._collect_result()
        proof, admission = controls.repeat_proof, self.repeat_admission
        require(
            type(admission) is self._control_module.release.RepeatAdmission
            and proof["repeat_reaped_owner_sha256"] == admission.repeat_owner_sha256
            and proof["repeat_verified_prior_stop_receipt_sha256"]
            == admission.primary_stop_receipt_sha256
        )
        self._native_results["repeat"] = json.dumps(evidence, separators=(",", ":"))
        return evidence

    def send_attempts(self):
        """Join only the independently observed and reaped attempts on this case."""
        owners = ("primary", "repeat") if self._browser == "brave" else ("primary",)
        require(self._phase == "spent" and self._native_results.keys() == set(owners))
        return self._send_attempts(owners)

    def primary_send_attempts(self):
        """Join the reaped primary pair before or after the separate Brave repeat."""
        require(
            self._phase
            in (("collected", "spent") if self._browser == "brave" else ("spent",))
            and "primary" in self._native_results
        )
        return self._send_attempts(("primary",))

    def _send_attempts(self, owners):
        self._owned()
        attempts = {}
        for role in owners:
            results = json.loads(self._native_results[role])
            require(tuple(results) == self._control_module._ROLES[role][1])
            for slot, native in results.items():
                require(slot in self._routing and slot in self._views)
                routing = self._routing[slot]
                require(type(routing) is SendRouting and routing.role == slot)
                _, prompt, reply = self._turn_plan(slot)
                expected = {
                    key: hashlib.sha256(text.encode("utf-8")).hexdigest()
                    for key, text in (
                        ("prompt_sha256", prompt),
                        ("reply_sha256", reply),
                    )
                }
                turn = dict(expected, root_sha256=self._relay._scope.root_sha256)
                expected_view = dict(turn, owner_tab_sha256=routing.owner_tab_sha256)
                views = self._views[slot]
                require(
                    views
                    == dict.fromkeys(("chat", "original_open_code"), expected_view)
                    and all(
                        native["native"].get(key) == value
                        for key, value in turn.items()
                    )
                )
                attempts[slot] = {
                    **native,
                    "origin_view": "original_open_code"
                    if slot == "primary_original_open_code"
                    else "chat",
                    "expected": expected,
                    "gesture": {
                        "source": "unattended-stock",
                        "owner_tab_sha256": routing.owner_tab_sha256,
                        "target_sha256": routing.target_sha256,
                    },
                    "checks": {
                        **native["checks"],
                        # The checked native result is exported only by a
                        # subscription armed against a verified before-state.
                        "pre_send_inbox_claim_and_history_unchanged": True,
                        "explicit_origin_send": True,
                    },
                    "views": {name: dict(value) for name, value in views.items()},
                }
        return attempts

    def archive_cases(self, original):
        """Spend the verified final Send outcome to borrow this still-open setup."""
        self._owned()
        roles = {"primary", "repeat"} if self._browser == "brave" else {"primary"}
        require(
            self._phase == "spent"
            and self._native_results.keys() == roles
            and not self._archive_handoff
            and original.staged is self._staged
            and original.workspace_id == self._workspace
            and original.root == self._fixture.ROOT
        )
        for role in roles:
            foreground, held = getattr(self, role), self._plans[role].held
            require(
                held._process is foreground.process
                and held.exit_code == foreground.process.returncode == 0
                and not held.custody_lost
            )
        self._archive_handoff = True
        original.require_stopped(deadline=self._deadline)
        self._archive_sequence = _InstalledArchiveSequence(self, original)
        return self._archive_sequence

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self._owned()
        self._phase = "spent"
        self._archive_handoff = False
        try:
            if self._archive_sequence is not None:
                self._archive_sequence.close()
            for foreground in (self.primary, self.repeat):
                if foreground is not None:
                    foreground.refuse()
            for plan in self._plans.values():
                plan.close()
            self._relay.close()
        except (Exception, KeyboardInterrupt):
            if _admitted_browser_primary is not None:
                _retain_unverified_browser()
            raise


@contextmanager
def prepare_installed_send_case(
    handoff,
    browser,
    *,
    artifacts,
    deadline,
    expected_store_sha256=None,
    cleanup_deadline=None,
    stage_archived_tree=False,
    terminal_identity=False,
    deferred_merge=False,
):
    """Prepare and hold the original stock store and its installed Send case."""
    require(
        handoff is not None
        and handoff is _admitted_handoff
        and handoff.profile in _V2_PROFILES
        and threading.current_thread() is threading.main_thread()
        and threading.active_count() == 1
        and os.getppid() == handoff.parent
    )
    _require_installed_send_driver(handoff, browser)
    if _admitted_browser_primary is not None:
        require(
            type(expected_store_sha256) is str
            and handoff.runner._SHA.fullmatch(expected_store_sha256)
        )
    (loader,) = sys.meta_path
    require(type(loader) is _FixtureImports and loader.handoff is handoff)
    fixture = loader.load(_FOREGROUND_CASE)
    require(
        type(artifacts) is fixture.send.ReviewedArtifacts
        and artifacts.podman == fixture._podman(handoff)
    )
    for path, digest in (artifacts.podman, artifacts.conmon, artifacts.crun):
        require(
            type(path) is str
            and type(digest) is str
            and handoff.runner._SHA.fullmatch(digest)
        )
        handoff.runner.system_elf(Path(path), digest)
    setup = loader.load(_WORKSPACE_SETUP)
    environment = stock_send_environment(
        handoff.runner, handoff.args.batch, browser=browser
    )
    previous = os.environ.copy()
    try:
        os.environ.clear()
        os.environ.update(environment)
        with setup.prepare_send_workspace(
            handoff,
            browser,
            disk_mount=disk_mount,
            deadline=deadline,
            expected_store_sha256=expected_store_sha256,
            cleanup_deadline=cleanup_deadline,
            retain_unverified=(
                _retain_unverified_browser
                if _admitted_browser_primary is not None
                else None
            ),
        ) as original:
            require(original.root == fixture.ROOT)
            original.require_initial(deadline=deadline)
            if stage_archived_tree:
                stage_mod = loader.load(
                    _FIXTURE_PACKAGE + ".manager_archived_tree_stage"
                )
                stage_mod.prepare(
                    handoff,
                    original,
                    approved=True,
                    deadline=min(deadline, monotonic() + 85),
                )
            with InstalledSendCase(
                handoff,
                original.staged,
                browser=browser,
                container_id=original.container_id,
                artifacts=artifacts,
                deadline=deadline,
                terminal_identity=terminal_identity,
                deferred_merge=deferred_merge,
            ) as case:
                yield original, case
        require(os.environ == environment)
    finally:
        os.environ.clear()
        os.environ.update(previous)


class _InstalledWorkspaceArchive:
    """One stock archive owner, separate host approval and original-tab readback.

    Keep the exact PTY and original tab through shutdown and result delivery.
    The portable writer takes its path, approval and masked passphrase on the
    production host prompts. On refusal keep custody and finish the real reap.
    """

    def __init__(self, handoff, original, *, browser, deadline):
        require(handoff is not None and handoff is _admitted_handoff)
        require_live_drivers(handoff)
        (loader,) = sys.meta_path
        require(
            type(loader) is _FixtureImports
            and loader.handoff is handoff
            and handoff.profile in _V2_PROFILES
            and browser in _BROWSERS
            and original.store.browser == browser
            and type(deadline) in (float, int)
            and 0 < deadline - monotonic() <= 600
            and threading.current_thread() is threading.main_thread()
            and os.getppid() == handoff.parent
        )
        self._handoff, self._loader, self._original = handoff, loader, original
        self._browser, self._deadline, self._phase = browser, deadline, "new"
        self._owner = os.getpid()
        self.foreground = None
        self._tab = self._stock_browser = self._witness = self._manager_url = None
        self._history_check = None

    def _owned(self):
        require(
            os.getpid() == self._owner
            and threading.current_thread() is threading.main_thread()
            and os.getppid() == self._handoff.parent
            and self._handoff is _admitted_handoff
            and sys.meta_path == [self._loader]
        )

    def _advance(self, phase):
        self._owned()
        require(self._phase == phase and monotonic() < self._deadline)
        self._phase = "spent"

    def spawn(self):
        self._advance("new")
        original = self._original
        self._before_owner()
        self.foreground = InstalledForeground(
            self._handoff,
            original.workspace_id,
            original.root,
            archive_browser=self._browser,
            archive_operation=self._operation,
        )
        self._phase = "spawned"
        return self.foreground

    def take_invitation(self):
        self._advance("spawned")
        foreground, original = self.foreground, self._original
        reader = self._loader.load(_FOREGROUND_INVITATION)
        profile = self._loader.load(_PROVIDER_PROFILE)
        held = foreground._archive_result.held
        reader.review_owner(
            foreground.master,
            held,
            workspace=original.workspace_id,
            project=self._project,
            root=original.root,
            provider=profile._PROVIDER,
            model=profile._MODEL,
            create_terminal=False,
            deadline=self._deadline,
        )
        invitation = reader.take(foreground.master, held, deadline=self._deadline)
        self._manager_url = invitation.manager_url
        self._phase = "invited"
        return invitation

    def review_panels(self, browser, tab):
        self._advance("invited")
        _, binding, _ = _bound_manager_tab(
            self._loader, browser, tab, self._manager_url, self._browser
        )
        binding.recheck(deadline=self._deadline)
        original, foreground = self._original, self.foreground
        reader = self._loader.load(_FOREGROUND_INVITATION)
        reader.review_panels(
            foreground.master,
            foreground._archive_result.held,
            workspace=original.workspace_id,
            project=self._project,
            root=original.root,
            enable_workspace=True,
            deadline=self._deadline,
        )
        binding.recheck(deadline=self._deadline)
        self._stock_browser, self._tab = browser, tab
        self._phase = "reviewed"

    def wait_ready(self):
        """After Show approved panels, before the stock workspace proposal."""
        self._advance("reviewed")
        self.foreground._archive_result.wait_ready(deadline=self._deadline)
        self._phase = "ready"

    def _request(self, *, session, window, point, xi2_devices, deadline=None):
        """Deliver one traced proposal; the browser must stay on its original card."""
        self._advance("ready")
        self._route_control(
            self._route,
            session=session,
            window=window,
            point=point,
            xi2_devices=xi2_devices,
            deadline=deadline,
        )
        self._phase = "proposed"

    def _route_control(
        self, name, *, session, window, point, xi2_devices, deadline=None
    ):
        actor, _, pid = _bound_manager_tab(
            self._loader,
            self._stock_browser,
            self._tab,
            self._manager_url,
            self._browser,
        )
        route = getattr(actor, name, None)
        if route is None:
            raise LiveDriversUnavailable("stock-workspace-archive-click-unavailable")
        require(xi2_devices is not None)
        if deadline is None:
            deadline = self._deadline
        require(
            type(deadline) in (int, float) and monotonic() < deadline <= self._deadline
        )
        routed = route(
            self._stock_browser,
            self._tab,
            session=session,
            window=window,
            point=point,
            deadline=deadline,
            xi2_devices=xi2_devices,
        )
        require(
            type(routed) is actor.xorg_click_trace.RoutedClick
            and (routed.target.pid, routed.target.window) == (pid, window)
            and (routed.target.root_x, routed.target.root_y) == point
            and (routed.device, routed.source) == xi2_devices
        )

    def arm_delivery(self):
        """Observe the original tab's result wait before any host archive input."""
        self._advance("proposed")
        _bound_manager_tab(
            self._loader,
            self._stock_browser,
            self._tab,
            self._manager_url,
            self._browser,
        )
        witness = self._loader.load(_ARCHIVE_RESULT_WITNESS)
        self._witness = witness.ArchiveResultWitness(
            self._tab,
            self._operation,
            deadline=self._deadline,
            settle_until=min(self._deadline, monotonic() + 8),
        )
        self._phase = "armed"

    def collect_writer(self):
        """Join exact writer/receiver custody and independent resource evidence."""
        self._advance("armed")
        result = self.foreground._archive_result.collect(deadline=self._deadline)
        if self._operation == "session-backup":
            require(type(result) is bytes and len(result) == 32)
        else:
            require(result is True)
        self._verify_resources()
        if self._history_check is not None:
            self._history_check()
        self._phase = "writer"
        return result

    def observe_delivery(self):
        """Prove delivery separately after the writer; never accept a replacement tab."""
        self._advance("writer")
        _bound_manager_tab(
            self._loader,
            self._stock_browser,
            self._tab,
            self._manager_url,
            self._browser,
        )
        return self._witness.observe_completed()

    def close(self):
        self._owned()
        self._phase = "spent"
        if self.foreground is not None:
            self.foreground.refuse()


class _InstalledArchiveSequence:
    """One borrower of a proved Send workspace, before its original setup closes."""

    def __init__(self, send_case, original):
        self._send, self._original = send_case, original
        self._active = False
        self._spent = set()
        self._seed = None
        self._failed = False
        self._history = None
        self._restore_source = None
        self._send_evidence = tuple(
            row["native"]
            for evidence in send_case._native_results.values()
            for row in json.loads(evidence).values()
        )

    def _current(self):
        send = self._send
        send._owned()
        require(
            send._archive_handoff
            and not self._active
            and not self._failed
            and sys.meta_path == [send._loader]
        )
        self._original.require_stopped(deadline=send._deadline)
        if self._history is not None:
            self._verify_history()

    def close(self):
        self._failed = True
        if self._restore_source is not None:
            self._restore_source.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def _verify_history(self):
        seed = self._send._loader.load(_ARCHIVE_SESSION_SEED)
        require(seed.history(self._original, self._send._deadline) == self._history)

    @contextmanager
    def _hold(self, operation):
        self._current()
        require(operation not in self._spent)
        self._spent.add(operation)
        self._active = True
        try:
            yield
        except BaseException:
            self._failed = True
            raise
        finally:
            self._active = False

    def _seed_tree(self):
        if self._seed is None:
            send = self._send
            seed = send._loader.load(_ARCHIVE_SESSION_SEED)
            self._seed = seed.prepare(
                send._handoff,
                self._original,
                deadline=send._deadline,
                send_evidence=self._send_evidence,
            )
            self._history = seed.history(self._original, send._deadline)
        return self._seed

    @contextmanager
    def workspace_backup(self):
        with self._hold("workspace-backup"):
            send = self._send
            self._seed_tree()  # The future restore and session backup use the same original history.
            case = InstalledWorkspaceBackup(
                send._handoff,
                self._original,
                browser=send._browser,
                deadline=min(send._deadline, monotonic() + 590),
            )
            case._borrowed = True
            case._history_check = self._verify_history
            try:
                yield case
                require(case._delivered)
                self._original.require_stopped(deadline=send._deadline)
                if case._restore_source is not None:
                    case._restore_source.release_backup_setup(
                        send._handoff, shared=True
                    )
                    self._restore_source = case._restore_source
            except BaseException:
                if case._restore_source is not None:
                    case._restore_source.close()
                raise
            finally:
                case.close()

    @contextmanager
    def session_backup(self):
        with self._hold("session-backup"):
            send = self._send
            case = InstalledSessionBackup(
                send._handoff,
                self._original,
                browser=send._browser,
                deadline=min(send._deadline, monotonic() + 590),
            )
            case._seed = self._seed_tree()
            case._history_check = self._verify_history
            try:
                yield case
                require(case._delivered)
            finally:
                case.close()

    @contextmanager
    def workspace_restore(self, source):
        with self._hold("workspace-restore"):
            send = self._send
            module = send._loader.load(_ARCHIVE_RESTORE)
            require(
                type(source) is module._RestoreSource
                and source is self._restore_source
                and source._original is self._original
            )
            try:
                restore_deadline = min(send._deadline, monotonic() + 590)
                with module.bind(
                    send._handoff,
                    source,
                    disk_mount=disk_mount,
                    deadline=restore_deadline,
                ) as witness:
                    case = InstalledWorkspaceRestore(
                        send._handoff, witness, deadline=restore_deadline
                    )
                    case._history_check = self._verify_history
                    try:
                        yield case
                        require(case._delivered)
                        self._original.adopt_archive_restore(
                            witness, deadline=send._deadline
                        )
                    finally:
                        case.close()
            finally:
                source.close()


class InstalledWorkspaceBackup(_InstalledWorkspaceArchive):
    _operation = "workspace-backup"
    _route = "route_workspace_backup"

    def __init__(self, handoff, original, *, browser, deadline):
        super().__init__(handoff, original, browser=browser, deadline=deadline)
        require(
            type(original) is self._loader.load(_WORKSPACE_SETUP).PreparedSendWorkspace
        )
        self._restore_source = None
        self._borrowed = False
        self._delivered = False

    @property
    def _project(self):
        return self._original.staged._paths[0]

    def _before_owner(self):
        original = self._original
        if self._borrowed:
            original.require_stopped(deadline=self._deadline)
        else:
            require(original.staged._unused_case)
            original.staged._unused_case = False
            original.require_initial(deadline=self._deadline)

    def _verify_resources(self):
        self._original.require_stopped(deadline=self._deadline)

    def request_backup(self, *, session, window, point, xi2_devices, deadline=None):
        self._request(
            session=session,
            window=window,
            point=point,
            xi2_devices=xi2_devices,
            deadline=deadline,
        )

    def run_portable_backup(self, *, age_sha256):
        """Run the production writer and verify its archive and original-tab delivery."""
        return self._run_portable_backup(age_sha256=age_sha256, retain=False)

    def run_portable_backup_for_restore(self, *, age_sha256):
        """Retain an in-process, one-use restore source after verified backup delivery."""
        return self._run_portable_backup(age_sha256=age_sha256, retain=True)

    def _run_portable_backup(self, *, age_sha256, retain):
        self._advance("armed")
        prompt = self._loader.load(_ARCHIVE_BACKUP_PROMPT)
        artifact = self._loader.load(_ARCHIVE_BACKUP_ARTIFACT)
        original, foreground = self._original, self.foreground
        age = Path("/usr/bin/age")
        runner = self._handoff.runner
        require(runner.system_elf(age, age_sha256) == age_sha256)
        passphrase = bytearray(os.urandom(16).hex(), "ascii")
        try:
            with artifact.destination(self._handoff.args.batch) as output:
                prompt.review_portable_backup(
                    foreground.master,
                    foreground._archive_result.held,
                    workspace=original.workspace_id,
                    project=original.staged._paths[0],
                    root=original.root,
                    output=output.path,
                    passphrase=passphrase,
                    deadline=self._deadline,
                )
                self._phase = "armed"
                self.collect_writer()
                verified = artifact.verify_stopped_archive(
                    original,
                    output,
                    age=age,
                    passphrase=passphrase,
                    deadline=self._deadline,
                )
                require(runner.system_elf(age, age_sha256) == age_sha256)
                require(self.observe_delivery() is True)
                self._delivered = True
                if retain:
                    self._restore_source = self._loader.load(
                        _ARCHIVE_RESTORE
                    ).retain_source(
                        self._handoff, original, verified, passphrase, age_sha256
                    )
                    return self._restore_source
                return True
        finally:
            passphrase[:] = bytes(len(passphrase))
            self._phase = "spent"


@contextmanager
def prepare_installed_workspace_backup(handoff, browser, *, deadline):
    """Prepare one original stock workspace without a Send plan or role loans."""
    require(
        handoff is not None
        and handoff is _admitted_handoff
        and handoff.profile in _V2_PROFILES
        and threading.current_thread() is threading.main_thread()
        and threading.active_count() == 1
        and os.getppid() == handoff.parent
    )
    require_live_drivers(handoff)
    (loader,) = sys.meta_path
    require(type(loader) is _FixtureImports and loader.handoff is handoff)
    environment = stock_send_environment(
        handoff.runner, handoff.args.batch, browser=browser
    )
    previous = os.environ.copy()
    case = None
    try:
        os.environ.clear()
        os.environ.update(environment)
        setup = loader.load(_WORKSPACE_SETUP)
        with setup.prepare_send_workspace(
            handoff, browser, disk_mount=disk_mount, deadline=deadline
        ) as original:
            case = InstalledWorkspaceBackup(
                handoff, original, browser=browser, deadline=deadline
            )
            try:
                yield original, case
            finally:
                case.close()
        require(os.environ == environment)
        if case._restore_source is not None:
            case._restore_source.release_backup_setup(handoff)
    except BaseException:
        if case is not None and case._restore_source is not None:
            case._restore_source.close()
        raise
    finally:
        os.environ.clear()
        os.environ.update(previous)


class InstalledWorkspaceRestore(_InstalledWorkspaceArchive):
    _operation = "workspace-restore"
    _route = "route_workspace_restore"

    def __init__(self, handoff, witness, *, deadline):
        source = witness.source
        super().__init__(
            handoff, source, browser=source.store.browser, deadline=deadline
        )
        require(type(witness) is self._loader.load(_ARCHIVE_RESTORE)._RestoreWitness)
        self._restore = witness
        self._delivered = False

    @property
    def _project(self):
        return self._original.data["project"]

    def _before_owner(self):
        self._restore.before_owner()

    def _verify_resources(self):
        self._restore.verify()

    def request_restore(self, *, session, window, point, xi2_devices, deadline=None):
        self._request(
            session=session,
            window=window,
            point=point,
            xi2_devices=xi2_devices,
            deadline=deadline,
        )

    def run_portable_restore(self):
        """Run only the distinct production workspace restore into the fresh project."""
        self._advance("armed")
        prompt = self._loader.load(_ARCHIVE_RESTORE_PROMPT)
        source, foreground = self._original, self.foreground
        try:
            prompt.review_portable_restore(
                foreground.master,
                foreground._archive_result.held,
                workspace=source.workspace_id,
                project=self._project,
                root=source.root,
                archive=source.archive.path,
                destination=self._restore.destination,
                summary=self._restore.summary(),
                passphrase=source._passphrase,
                recheck=self._restore.check_review,
                deadline=self._deadline,
            )
            self._phase = "armed"
            self.collect_writer()
            self._delivered = self.observe_delivery() is True
            return self._delivered
        finally:
            source.close()
            self._phase = "spent"


@contextmanager
def prepare_installed_workspace_restore(handoff, source, *, deadline):
    """Reopen the exact backup's store only after its setup context has exited."""
    require(
        handoff is not None
        and handoff is _admitted_handoff
        and handoff.profile in _V2_PROFILES
        and threading.current_thread() is threading.main_thread()
        and threading.active_count() == 1
        and os.getppid() == handoff.parent
    )
    require_live_drivers(handoff)
    (loader,) = sys.meta_path
    require(type(loader) is _FixtureImports and loader.handoff is handoff)
    restore = loader.load(_ARCHIVE_RESTORE)
    require(type(source) is restore._RestoreSource)
    environment = stock_send_environment(
        handoff.runner, handoff.args.batch, browser=source.store.browser
    )
    previous = os.environ.copy()
    try:
        os.environ.clear()
        os.environ.update(environment)
        with restore.bind(
            handoff, source, disk_mount=disk_mount, deadline=deadline
        ) as witness:
            case = InstalledWorkspaceRestore(handoff, witness, deadline=deadline)
            try:
                yield case
            finally:
                case.close()
        require(os.environ == environment)
    finally:
        try:
            source.close()
        finally:
            os.environ.clear()
            os.environ.update(previous)


class InstalledSessionBackup(_InstalledWorkspaceArchive):
    """Distinct synthetic session tree; never the selected original Chat root."""

    _operation = "session-backup"

    def __init__(self, handoff, original, *, browser, deadline):
        super().__init__(handoff, original, browser=browser, deadline=deadline)
        require(
            type(original) is self._loader.load(_WORKSPACE_SETUP).PreparedSendWorkspace
        )
        self._seed = self._stopped = None
        self._delivered = False

    @property
    def _project(self):
        return self._original.staged._paths[0]

    def _before_owner(self):
        original = self._original
        if self._seed is not None:
            original.require_stopped(deadline=self._deadline)
            return
        require(original.staged._unused_case)
        original.staged._unused_case = False
        seed = self._loader.load(_ARCHIVE_SESSION_SEED)
        self._seed = seed.prepare(self._handoff, original, deadline=self._deadline)

    def _verify_resources(self):
        self._original.require_stopped(deadline=self._deadline)
        seed = self._loader.load(_ARCHIVE_SESSION_SEED)
        self._stopped = seed.snapshot(self._original, self._deadline)

    def select_tree(self, *, session, window, point, xi2_devices, deadline=None):
        self._advance("ready")
        self._route_control(
            "route_session_backup_select",
            session=session,
            window=window,
            point=point,
            xi2_devices=xi2_devices,
            deadline=deadline,
        )
        self._phase = "selected"

    def request_backup(self, *, session, window, point, xi2_devices, deadline=None):
        self._advance("selected")
        self._route_control(
            "route_session_backup_request",
            session=session,
            window=window,
            point=point,
            xi2_devices=xi2_devices,
            deadline=deadline,
        )
        self._phase = "proposed"

    def run_session_backup(self, *, age_sha256):
        self._advance("armed")
        prompt = self._loader.load(_ARCHIVE_SESSION_PROMPT)
        artifact = self._loader.load(_ARCHIVE_SESSION_ARTIFACT)
        seed = self._loader.load(_ARCHIVE_SESSION_SEED)
        original, foreground = self._original, self.foreground
        age, runner = Path("/usr/bin/age"), self._handoff.runner
        require(runner.system_elf(age, age_sha256) == age_sha256)
        passphrase = bytearray(os.urandom(16).hex(), "ascii")
        try:
            with artifact.destination(self._handoff.args.batch) as output:
                prompt.review_session_backup(
                    foreground.master,
                    foreground._archive_result.held,
                    workspace=original.workspace_id,
                    expected=self._seed,
                    output=output.path,
                    passphrase=passphrase,
                    deadline=self._deadline,
                )
                self._phase = "armed"
                checked = self.collect_writer()
                artifact.verify(
                    output,
                    age=age,
                    passphrase=passphrase,
                    expected=self._seed,
                    workspace=original.workspace_id,
                    checked_digest=checked,
                    deadline=self._deadline,
                )
                require(runner.system_elf(age, age_sha256) == age_sha256)
                original.require_stopped(deadline=self._deadline)
                require(seed.snapshot(original, self._deadline) == self._stopped)
                self._delivered = self.observe_delivery() is True
                return self._delivered
        finally:
            passphrase[:] = bytes(len(passphrase))
            self._phase = "spent"


@contextmanager
def prepare_installed_session_backup(handoff, browser, *, deadline):
    """Fresh stock fixture for the distinct session writer; do not reuse another case."""
    require(
        handoff is not None
        and handoff is _admitted_handoff
        and handoff.profile in _V2_PROFILES
        and threading.current_thread() is threading.main_thread()
        and threading.active_count() == 1
        and os.getppid() == handoff.parent
    )
    require_live_drivers(handoff)
    (loader,) = sys.meta_path
    require(type(loader) is _FixtureImports and loader.handoff is handoff)
    environment = stock_send_environment(
        handoff.runner, handoff.args.batch, browser=browser
    )
    previous = os.environ.copy()
    try:
        os.environ.clear()
        os.environ.update(environment)
        setup = loader.load(_WORKSPACE_SETUP)
        with setup.prepare_send_workspace(
            handoff,
            browser,
            disk_mount=disk_mount,
            deadline=deadline,
        ) as original:
            case = InstalledSessionBackup(
                handoff, original, browser=browser, deadline=deadline
            )
            try:
                yield original, case
            finally:
                case.close()
        require(os.environ == environment)
    finally:
        os.environ.clear()
        os.environ.update(previous)


def _console(launcher, runner, expected, arguments, *, observation=None):
    """Interpret the original console bytes, with their ordinary Python argv."""
    private(launcher)
    _, code = runner.read_pin(launcher, maximum=8192, expected=expected, read=True)
    require(
        code.startswith(b"#!" + os.fsencode(sys.executable) + b"\n")
        and os.access(launcher, os.X_OK)
        and os.ttyname(0).startswith("/dev/pts/")
        and all(
            os.isatty(fd) and os.path.samestat(os.fstat(fd), os.fstat(0))
            for fd in (1, 2)
        )
    )
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)
    require(os.getpid() == os.getsid(0) == os.getpgrp() == os.tcgetpgrp(0))
    console = ModuleType("__main__")
    console.__file__ = str(launcher)
    sys.modules["__main__"] = console
    sys.argv[:] = [str(launcher), *arguments]
    with nullcontext() if observation is None else observation:
        exec(compile(code, str(launcher), "exec"), vars(console))


def _installed_child(
    parent,
    parent_command,
    exercise_sha,
    runner_sha,
    receipt_sha,
    *,
    frame=None,
    loans=None,
    case_plan=b"",
    archive_browser=None,
    archive_wire=None,
    archive_operation=None,
    earlier_grant_fd=None,
    earlier_container=None,
):
    """Rebuild the same sealed import scope after consuming parent permission."""
    host_identity()
    require(
        (archive_browser is None) == (archive_wire is None)
        and (archive_browser is None) == (archive_operation is None)
        and (
            archive_browser is None
            or (frame is None and loans is None and not case_plan)
        )
    )
    require(
        os.getppid() == parent
        and process_command(parent, maximum=32 * 1024) == parent_command
    )
    require(sys.orig_argv[1:6] == ["-I", "-S", "-B", "-c", _FOREGROUND_BOOTSTRAP])
    arguments = sys.argv[2:]
    require(
        len(arguments) == 6
        and arguments == studio_arguments(arguments[3], arguments[5])
    )
    words = parent_command[5:]
    ordered_words = None
    if _CASE_EXERCISE in words:
        require(frame is not None or archive_browser is not None)
        ordered_words = tuple(words)
        words = _ordered_prefix(words, _CASE_EXERCISE)
    args = exercise_parser().parse_args(words)
    require(
        args.batch == Path.cwd()
        and args.batch / "inputs/exercise.py" == Path(__file__)
        and args.oc_box == args.batch / "installation/bin/oc-box"
        and args.oc_box.with_name("python") == Path(sys.executable)
        and os.path.samefile(sys.executable, "/proc/self/exe")
    )
    handoff, _ = admit_exercise(
        args,
        exercise=parent,
        expected=(exercise_sha, runner_sha, receipt_sha),
        stock_send=frame is not None,
        archive_browser=archive_browser,
        ordered_foreground=ordered_words,
    )
    with fixture_modules(handoff) as load:
        require(
            os.getppid() == parent
            and process_parent(parent) == handoff.runner_parent
            and process_command(parent, maximum=32 * 1024) == parent_command
            and os.path.samefile(f"/proc/{parent}/exe", "/proc/self/exe")
            and os.path.samefile(sys.executable, "/proc/self/exe")
        )
        if frame is not None:
            require(handoff.profile in _V2_PROFILES and case_plan)
            control_module = load(_FOREGROUND_CONTROLS)
            with control_module.child_controls(
                frame,
                loans,
                parent=parent,
                commit=args.expect_commit,
                admission=receipt_sha,
                workspace=arguments[3],
                root=arguments[5],
                case_plan=case_plan,
            ) as (controls, result):
                case_module = load(_FOREGROUND_CASE)
                observation = case_module.observe_console(
                    handoff,
                    controls,
                    case_plan,
                    workspace=arguments[3],
                    root=arguments[5],
                    result=result,
                )
                _console(
                    args.oc_box,
                    handoff.runner,
                    handoff.receipt["launcher_sha256"],
                    arguments,
                    observation=observation,
                )
            return
        if archive_browser is not None:
            require(handoff.profile in _V2_PROFILES)
            archive = load(_ARCHIVE_FOREGROUND)
            if archive_operation == "earlier-grant":
                obs = archive.observe_earlier(
                    handoff,
                    archive_wire,
                    archive_browser,
                    grant_fd=earlier_grant_fd,
                    container_id=earlier_container,
                    workspace=arguments[3],
                    root=arguments[5],
                )
            else:
                obs = archive.observe_console(
                    handoff,
                    archive_wire,
                    archive_browser,
                    operation=archive_operation,
                    workspace=arguments[3],
                    root=arguments[5],
                )
            _console(
                args.oc_box,
                handoff.runner,
                handoff.receipt["launcher_sha256"],
                arguments,
                observation=obs,
            )
            return
        _console(
            args.oc_box, handoff.runner, handoff.receipt["launcher_sha256"], arguments
        )


@contextmanager
def store_donor(handoff):
    """Use the original Python fixture helpers with the installed wheel only."""
    runner, args, identity = handoff.runner, handoff.args, handoff.identity
    require(
        not any(
            name == "tools"
            or name.startswith("tools.")
            or name == "oc_box"
            or name.startswith("oc_box.")
            for name in sys.modules
        )
    )
    previous_path = sys.path[:]
    previous_cache = sys.pycache_prefix
    inert = args.batch / "no-donor-import-tree"
    require(not os.path.lexists(inert))
    sys.pycache_prefix = str(inert / "cache")
    sys.path.insert(0, str(handoff.site))  # -S: no .pth, checkout or editable import
    package = ModuleType("tools")
    package.__path__ = []  # Only individually loaded, hash-pinned donor modules.
    sys.modules[package.__name__] = package
    try:
        for name in _STORE_DONORS:
            relative = "tools/" + name
            _, code = runner.read_pin(
                canonical(args.source / relative),
                maximum=_MIB,
                expected=identity["sha256"][relative],
                read=True,
            )
            module = ModuleType("tools." + Path(name).stem)
            module.__file__ = str(inert / relative)
            sys.modules[module.__name__] = module
            try:
                # The donors add their inferred checkout paths at import. Their
                # __file__ here points into a nonexistent, batch-private tree.
                exec(compile(code, relative, "exec"), module.__dict__)
            finally:
                sys.path[:] = [str(handoff.site), *previous_path]
        require(
            module.box.PACKAGE == handoff.site / "oc_box"
            and all(
                canonical(Path(loaded.__file__)).is_relative_to(handoff.site / "oc_box")
                for name, loaded in tuple(sys.modules.items())
                if name == "oc_box" or name.startswith("oc_box.")
            )
        )
        yield module
    finally:
        sys.path[:] = previous_path
        sys.pycache_prefix = previous_cache
        for name in tuple(sys.modules):
            if name in ("oc_box", "tools") or name.startswith(("oc_box.", "tools.")):
                del sys.modules[name]


def require_live_drivers(handoff):
    """Admit only the live ordered studio-workspace-only-v2 worker context."""
    if not (
        handoff is not None
        and handoff is _admitted_handoff
        and handoff is _ordered_case_active
        and getattr(handoff, "profile", None) in _V2_PROFILES
    ):
        raise LiveDriversUnavailable()


def _require_installed_send_driver(handoff, browser):
    primary = _admitted_browser_primary
    if primary is None or primary[0] is not handoff or primary[1] != browser:
        require_live_drivers(handoff)


def prepare_empty_store(handoff):
    """Reserved for a reviewed live case, after its graphical/owner admission.

    Never reuse a retained store. On refusal retain custody, not automatic
    cleanup. This helper does not load an image or launch an owner.
    """
    require_live_drivers(handoff)
    runner, args, prerequisite = handoff.runner, handoff.args, handoff.prerequisite
    prerequisite._host_guard()
    require(os.getppid() == handoff.parent and disk_mount(args.batch) == handoff.mount)
    handoff.recheck_inputs()
    with store_donor(handoff) as donor:
        root = Path(tempfile.mkdtemp(prefix=donor.PREFIX + "studio-", dir=args.batch))
        info = private(root, directory=True)
        require(disk_mount(root) == handoff.mount)
        donor.prepare_root(root, "tumbleweed", profiled=True)
        (root / "runtime").mkdir(mode=0o700)
        donor.prepare_podman_cli(root, args.podman)
        prerequisite._verify_store(donor, root)
        env = donor.isolated_env(
            root, {"XDG_RUNTIME_DIR": str(root / "runtime"), "PATH": os.defpath}
        )
        # `_verify_store` checks native info, including the zero container and
        # image counters. Check external containers and volumes explicitly too.
        commands = (
            ("ps", "--all", "--external", "--no-trunc", "--format", "{{.ID}}"),
            ("volume", "ls", "--format", "{{.Name}}"),
            ("image", "ls", "--all", "--no-trunc", "--format", "{{.ID}}"),
        )
        selector = [args.podman, "--remote=false"]
        for command in commands:
            donor.validate_fixture(root)
            donor.require_runtime_boot(root)
            require(
                not runner.command([*selector, *command], env, root, seconds=30).strip()
            )
        donor.validate_fixture(root)
        donor.require_runtime_boot(root)
        value = json.loads(
            runner.command(
                [*selector, "info", "--format", "json"], env, root, seconds=30
            )
        )
        donor.validate_store_info(root, value, root / "temporary")
        prerequisite._store_empty(value)
        version = value["version"]["Version"]
        require(re.fullmatch(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}", version))
        donor.validate_fixture(root)
        donor.require_runtime_boot(root)
        current = private(root, directory=True)
        require(
            (current.st_dev, current.st_ino) == (info.st_dev, info.st_ino)
            and disk_mount(root) == handoff.mount
        )
        paths = {
            key: value["store"][key] for key in ("graphRoot", "runRoot", "volumePath")
        }
        entries = [root, root / "runtime", *(Path(path) for path in paths.values())]
        stamps = [(entry.stat().st_dev, entry.stat().st_ino) for entry in entries]
        store_sha = hashlib.sha256(
            json.dumps([str(root), paths, stamps, version], sort_keys=True).encode()
            + donor.system_boot_id()
        ).hexdigest()
    return root, version, store_sha


class Parser(argparse.ArgumentParser):
    def error(self, _message):
        self.exit(2, "Installed Studio exercise INCOMPLETE: invalid-options\n")


def exercise_parser():
    parser = Parser(description=__doc__, allow_abbrev=False)
    for name in (
        "source",
        "runner",
        "batch",
        "admission",
        "fixture-dir",
        "oc-box",
        "opencode-v2",
        "image-archive",
        "podman",
        *_BROWSERS,
    ):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--preflight-image-archive", type=Path)
    parser.add_argument("--expect-commit", required=True)
    return parser


def admit_exercise(
    args,
    *,
    exercise=None,
    expected=None,
    stock_send=False,
    archive_browser=None,
    ordered_context=None,
    ordered_foreground=None,
    phase=lambda _: None,
):
    """Reconstruct the original runner-bound handoff without importing a checkout."""
    require(
        (exercise is None) == (expected is None)
        and (not stock_send or exercise is not None)
        and (ordered_context is None or exercise is None)
        and (
            ordered_foreground is None
            or (
                type(ordered_foreground) is tuple
                and exercise is not None
                and (stock_send or archive_browser is not None)
            )
        )
        and (
            archive_browser is None
            or (
                type(archive_browser) is str
                and archive_browser in _BROWSERS
                and exercise is not None
                and not stock_send
            )
        )
    )
    runner_path = canonical(args.runner / _RUNNER)
    ordered = ordered_context is not None or ordered_foreground is not None
    runner_parent, opts = parent_options(
        runner_path, exercise=exercise, ordered=ordered
    )
    if ordered_context is not None:
        require(
            runner_path == ordered_context.runner
            and runner_parent == ordered_context.parent_pid
            and opts == ordered_context.runner_options
            and opts["--expect-runner-commit"] == ordered_context.runner_commit
        )
    parent = runner_parent if exercise is None else exercise
    require(
        os.getppid() == parent
        and args.expect_commit == opts["--expect-commit"]
        and args.source == Path(opts["--source"])
        and not args.source.is_relative_to(args.runner)
        and not args.runner.is_relative_to(args.source)
        and (expected is None or expected[0] == opts["--expect-exercise-sha256"])
    )
    phase("runner-pin")
    commit = opts["--expect-runner-commit"]
    expected_runner = expected[1] if expected is not None else None
    if ordered_context is not None:
        expected_runner = ordered_context.runner_sha256
    runner, runner_sha = bootstrap_runner(
        runner_path, commit, expected=expected_runner, ordered=ordered
    )
    if ordered_foreground is not None:
        _check_ordered_foreground(
            runner, runner_path, runner_parent, runner_sha, ordered_foreground
        )
    git_options = {"trusted_guest_checkout": True} if ordered else {}
    runner_git = runner.clean_git(args.runner, commit, **git_options)
    pins = {_RUNNER: runner_sha}
    helpers = []
    for name in _COMPANIONS:
        if name == "check_security_scan.py":
            pins["tools/" + name] = runner.source_file(
                runner_git, args.runner, "tools/" + name
            )
            continue  # The exercise verifies the pin; it never runs the scanner.
        helper, digest = runner.companion(
            runner_path.with_name(name), runner_git, args.runner
        )
        helpers.append(helper)
        pins["tools/" + name] = digest
    prerequisite, history, contract = helpers
    phase("private-placement")
    approval = (
        ordered_context
        if ordered_context is not None
        and getattr(ordered_context, "_case_name", None) == "conversion-approve"
        else None
    )
    mount = admit_placement(
        args,
        runner,
        prerequisite,
        history,
        opts,
        stock_send=stock_send,
        archive_browser=archive_browser,
        **({} if approval is None else {"approval_context": approval}),
    )
    phase("tracked-acceptance-profile")

    def source_git():
        return runner.clean_git(
            canonical(args.source), args.expect_commit, **git_options
        )

    initial_source = source_git()
    profile = runner.source_profile(initial_source, contract)
    require(
        not (stock_send or archive_browser is not None or ordered)
        or profile in contract.WORKSPACE_ONLY_V2_PROFILES
    )
    phase("admission-pin")
    receipt_sha, receipt = admission(
        args, runner, contract, opts, pins, profile=profile
    )
    require(expected is None or receipt_sha == expected[2])
    if ordered_context is not None:
        require(
            receipt_sha == ordered_context.admission_sha256
            and receipt["launcher_sha256"] == ordered_context.launcher_sha256
        )
    phase("frozen-source-and-wheel")
    identity = runner.source_snapshot(
        history, initial_source, args.source, args.expect_commit
    )
    channel = "devel" if ".dev0+" in identity["version"] else "stable"
    require(
        channel == opts["--expect-channel"]
        and receipt["source"]
        == {
            "commit": args.expect_commit,
            "version": identity["version"],
            "release_channel": channel,
            "dirty": False,
        }
    )
    phase("external-input-pin")

    def recheck_inputs():
        runner.read_pin(
            args.admission, maximum=runner._ADMISSION_MAX, expected=receipt_sha
        )
        current_git = source_git()
        require(
            runner.source_snapshot(
                history, current_git, args.source, args.expect_commit
            )
            == identity
        )
        site = installed_identity(
            args, runner, current_git, identity, receipt, contract
        )
        require(disk_mount(site) == mount)
        pinned_inputs(args, runner, prerequisite, opts, receipt, current_git)
        return site

    site = installed_site(args.batch)
    oracle = None
    # The foreground's fixture_modules entry runs the same recheck before
    # loading any installed runtime. The exercise also verifies its oracle.
    if exercise is None:
        require(recheck_inputs() == site)
        oracle, _ = runner.companion(
            args.source / runner._MANAGER_ORACLE,
            initial_source,
            args.source,
            expected=receipt["manager_oracle_sha256"],
        )
        if profile:
            contract.workspace_only_oracle(oracle, profile)
        else:
            require(callable(oracle.gaps))
    require(os.getppid() == parent)
    return SimpleNamespace(
        args=args,
        runner=runner,
        prerequisite=prerequisite,
        identity=identity,
        receipt=receipt,
        receipt_sha=receipt_sha,
        site=site,
        mount=mount,
        parent=parent,
        runner_parent=runner_parent,
        oracle=oracle,
        profile=profile,
        recheck_inputs=recheck_inputs,
        source_git=source_git,
    ), contract


def run_workspace_only_v2_case(name, *, argv, deadline, context, ordered_runner=None):
    """Authenticated ordered-worker callback; launch no earlier fallback."""
    global _admitted_handoff, _ordered_case_active
    host_process()
    if name == "conversion-approve":
        require(
            ordered_runner is not None
            and type(context) is ordered_runner._CaseExerciseContext
            and context._case_name == name
            and context.check_conversion_placement() is True
        )
    args = exercise_parser().parse_args(argv)
    handoff, contract = admit_exercise(args, ordered_context=context)
    require(
        _admitted_handoff is None
        and handoff.profile in contract.WORKSPACE_ONLY_V2_PROFILES
        and type(deadline) in (int, float)
        and monotonic() < deadline < float("inf")
    )
    _admitted_handoff = handoff
    if (
        ordered_runner is not None
        and type(context) is ordered_runner._CaseExerciseContext
        and context._case_name == name
    ):
        _ordered_case_active = handoff
    try:
        require_live_drivers(handoff)
        if name == "conversion-approve":
            with fixture_modules(handoff) as load:
                approval = load(_FIXTURE_PACKAGE + ".conversion_case")
                (control_fd, approval_fd, sdk_fd), digest, cutoff_ns = (
                    context.take_conversion_placement()
                )
                try:
                    return approval.collect_loan(
                        handoff,
                        contract,
                        disk_mount=disk_mount,
                        deadline=deadline,
                        context=context,
                        control_fd=control_fd,
                        approval_fd=approval_fd,
                        sdk_fd=sdk_fd,
                        placement_digest=digest,
                        cutoff_ns=cutoff_ns,
                    )
                except approval.ApprovalUnreaped:
                    print(
                        "Installed Studio exercise INCOMPLETE: conversion-approval-owner-retained",
                        file=sys.stderr,
                    )
                    while True:
                        try:
                            signal.pause()
                        except KeyboardInterrupt:
                            continue
        if name in _BROWSERS:
            require(
                ordered_runner is not None
                and type(context) is ordered_runner._CaseExerciseContext
                and context._case_name == name
            )
            with fixture_modules(handoff) as load:
                capture = load(_ORIGINAL_CAPTURE_ADMISSION)
                actions = load(_XORG_CLICK_BROKER)
                click_broker = context.take_xorg_actor()
                require(type(click_broker) is actions.ActorActionBroker)
                with (
                    click_broker,
                    capture.receive_desktop(
                        context.take_original_capture(),
                        role=name,
                        boot=context.boot,
                        admission_sha256=context.admission_sha256,
                        source_commit=context.source_commit,
                        source=handoff.args.source / "tools/studio_installed_fixture",
                        deadline=deadline,
                    ) as desktop,
                ):
                    return _run_browser_case(
                        handoff,
                        context,
                        desktop,
                        click_broker,
                        deadline,
                        contract=contract,
                    )
        if name != "conversion-decline":
            raise LiveDriversUnavailable()
        with fixture_modules(handoff) as load:
            decline = load(_CONVERSION_DECLINE)
            try:
                result = decline.run(
                    handoff, disk_mount=disk_mount, deadline=deadline, context=context
                )
            except decline.DeclineUnreaped:
                # The fixture has already made its one cleanup request. Keep
                # the exact owner and PTY in this process for outer guest
                # disposition, rather than reporting a successful child reap.
                print(
                    "Installed Studio exercise INCOMPLETE: decline-owner-retained",
                    file=sys.stderr,
                )
                while True:
                    try:
                        signal.pause()
                    except KeyboardInterrupt:
                        continue
            require(
                type(result) is decline.DeclineObservation
                and result.store_sha256 == context.store_sha256
            )
            observation = {
                "format": contract.WORKSPACE_ONLY_FORMATS[handoff.profile][
                    "observations"
                ],
                "profile": handoff.profile,
                "admission_sha256": handoff.receipt_sha,
                "browser_control": contract._BROWSER_CONTROL,
                "podman_version": result.podman_version,
                "cases": [result.case()],
            }
            data = json.dumps(
                observation, separators=(",", ":"), ensure_ascii=True
            ).encode("ascii")
            return data, result.store_sha256, result.podman_version, None, None
    finally:
        _ordered_case_active = None
        _admitted_handoff = None


def _run_browser_case(handoff, context, desktop, click_broker, deadline, *, contract):
    """Exercise the primary pair; missing later roles still fail adjudication."""
    global _admitted_browser_primary
    (loader,) = sys.meta_path
    name = desktop.role
    require(
        _admitted_browser_primary is None
        and _admitted_handoff is handoff
        and type(loader) is _FixtureImports
        and loader.handoff is handoff
        and name == context._case_name
        and name in _BROWSERS
    )
    operator_module = loader.load(_OPERATOR_COORDINATION)
    browser_case = loader.load(_BROWSER_CASE)
    take_operator = getattr(context, "take_studio_operator", None)
    if take_operator is None:
        raise LiveDriversUnavailable(
            "installed-stock-browser-operator-loan-unavailable"
        )
    oracle, _ = handoff.runner.companion(
        handoff.args.source / handoff.runner._MANAGER_ORACLE,
        handoff.source_git(),
        handoff.args.source,
        expected=handoff.receipt["manager_oracle_sha256"],
    )
    # This accessor, like the Xorg accessor, consumes an exact private runner
    # loan and constructs the sealed fixture module's own ExerciseOperator.
    operator = take_operator()
    scope = operator_module.CaseScope(
        name,
        "primary",
        os.getuid(),
        os.getgid(),
        context.boot,
        context.admission_sha256,
        handoff.receipt["exercise_sha256"],
        context.launcher_sha256,
        context.store_sha256,
        slot="primary-pair",
    )
    require(type(operator) is operator_module.ExerciseOperator)
    with operator:
        require(operator._scope == scope)
        plan = operator.primary_plan
        is_v3 = type(plan) is operator_module.ManagerPrimaryPlanV3
        fixture = loader.load(_FOREGROUND_CASE)
        artifacts = fixture.send.ReviewedArtifacts(
            fixture._podman(handoff),
            ("/usr/bin/conmon", plan.conmon_sha256),
            ("/usr/bin/crun", plan.crun_sha256),
        )
        # Keep the outer browser case inside the 35-minute relay/operator
        # ceiling while capping each individual owner/archive workflow to <=600s.
        cleanup_deadline = deadline
        deadline = min(cleanup_deadline - 12, monotonic() + 30 * 60)
        owner_deadline = lambda: min(deadline, monotonic() + 590)
        require(monotonic() < deadline)
        _admitted_browser_primary = (handoff, name)
        archive_exits = {}
        role_mirrors = {}
        try:
            with (
                ExitStack() as files,
                prepare_installed_send_case(
                    handoff,
                    name,
                    artifacts=artifacts,
                    deadline=deadline,
                    expected_store_sha256=context.store_sha256,
                    cleanup_deadline=cleanup_deadline,
                    stage_archived_tree=is_v3,
                    terminal_identity=is_v3,
                    deferred_merge=is_v3,
                ) as (original, case),
            ):
                require(original.store.store_sha256 == context.store_sha256)
                bm_mod = loader.load(_BROWSER_MANAGER)
                manager = bm_mod.PrimaryManager(
                    files,
                    handoff,
                    original,
                    contract,
                    oracle,
                    case=case,
                    deadline=deadline,
                )
                repeat = None
                try:
                    grant_relay = None
                    repeat_ws = operator_module.RepeatWorkspace(
                        original.workspace_id,
                        original.container_id,
                        case._relay._scope.root_sha256,
                    )
                    if is_v3:
                        grant_mod = loader.load(
                            _FIXTURE_PACKAGE + ".deferred_merge_grant"
                        )
                        grant_relay = files.enter_context(
                            grant_mod.GrantRelay(case._relay._scope, deadline=deadline)
                        )
                        e_broker, e_operator = context.take_studio_earlier(
                            operator, repeat_ws, deadline=deadline
                        )
                        with e_broker, e_operator:
                            browser_case.run_earlier(
                                handoff,
                                original,
                                lambda: InstalledForeground(
                                    handoff,
                                    original.workspace_id,
                                    original.root,
                                    archive_browser=name,
                                    archive_operation="earlier-grant",
                                    earlier_container=original.container_id,
                                ),
                                grant_relay,
                                desktop,
                                e_broker,
                                e_operator,
                                deadline=owner_deadline(),
                                cleanup_deadline=cleanup_deadline,
                            )
                    result = browser_case.run_primary(
                        handoff,
                        original,
                        case,
                        desktop,
                        click_broker,
                        operator,
                        deadline=owner_deadline(),
                        cleanup_deadline=cleanup_deadline,
                        manager=manager,
                        **(
                            {"grant_relay": grant_relay}
                            if grant_relay is not None
                            else {}
                        ),
                    )
                    require(
                        type(result) is browser_case.PrimaryObservation
                        and result.store is original.store
                    )
                    if is_v3:
                        deferred_receipt = case._plans[
                            "primary"
                        ].take_deferred_receipt()
                        manager.join_deferred(deferred_receipt)
                    if not is_v3:
                        manager_result = manager.publish()
                    last_operator = operator
                    post_mirror = None
                    if is_v3:
                        store_mod = loader.load(
                            _FIXTURE_PACKAGE + ".deferred_merge_store"
                        )
                        reg_path = (
                            handoff.args.batch
                            / "send-workspace/registry/workspaces"
                            / original.workspace_id
                            / "workspace.json"
                        )
                        post_mirror = files.enter_context(
                            store_mod.watch_synthetic_mirror(
                                handoff, reg_path, deadline=deadline, existing=True
                            )
                        )
                    if name == "brave":
                        if is_v3:
                            repeat, last_operator = _run_retained_repeat_v3(
                                files,
                                loader,
                                handoff,
                                context,
                                desktop,
                                click_broker,
                                operator,
                                operator_module,
                                scope,
                                plan,
                                original,
                                case,
                                result,
                                deadline,
                                cleanup_deadline,
                                contract,
                            )
                            role_mirrors["repeat"] = post_mirror.sample(deadline)
                        else:
                            repeat = _run_retained_repeat(
                                loader,
                                handoff,
                                context,
                                desktop,
                                click_broker,
                                operator,
                                operator_module,
                                scope,
                                plan,
                                original,
                                case,
                                result,
                                owner_deadline(),
                                cleanup_deadline,
                                contract,
                            )
                    if is_v3:
                        age_sha, _ = handoff.runner.read_pin(
                            Path("/usr/bin/age"), maximum=512 * _MIB
                        )
                        handoff.runner.system_elf(Path("/usr/bin/age"), age_sha)
                        with case.archive_cases(original) as archives:
                            # 1. Workspace portable backup (retained for fresh restore)
                            b_broker, b_operator = context.take_studio_followup(
                                last_operator,
                                repeat_ws,
                                owner_role="backup",
                                slot="backup-workflow",
                                deadline=deadline,
                            )
                            files.enter_context(b_broker)
                            files.enter_context(b_operator)
                            with archives.workspace_backup() as backup_case:
                                restore_source, b_exit = browser_case.run_archive_owner(
                                    handoff,
                                    original,
                                    backup_case,
                                    owner_role="backup",
                                    action_fn=lambda c: (
                                        c.run_portable_backup_for_restore(
                                            age_sha256=age_sha
                                        )
                                    ),
                                    desktop=desktop,
                                    broker=b_broker,
                                    operator=b_operator,
                                    workspace_binding=repeat_ws,
                                    deadline=owner_deadline(),
                                    cleanup_deadline=cleanup_deadline,
                                )
                            archive_exits["backup"] = b_exit
                            role_mirrors["backup"] = post_mirror.sample(deadline)
                            manager.record_archive_workflow(
                                bm_mod.ArchiveWorkflowEvidence(
                                    operation="backup",
                                    workspace_id=original.workspace_id,
                                    container_id=original.container_id,
                                    archive_inspection_verified=True,
                                    host_only_input=True,
                                    reviewed_handoff=True,
                                    drain_and_finalization=True,
                                    verified_writer_result=True,
                                    original_tab_result=True,
                                    result_receiver_retirement=True,
                                    writer_cleanup=True,
                                )
                            )
                            # 2. Fresh workspace restore
                            r_broker, r_operator = context.take_studio_followup(
                                b_operator,
                                repeat_ws,
                                owner_role="restore",
                                slot="restore-workflow",
                                deadline=deadline,
                            )
                            files.enter_context(r_broker)
                            files.enter_context(r_operator)
                            with archives.workspace_restore(
                                restore_source
                            ) as restore_case:
                                _, r_exit = browser_case.run_archive_owner(
                                    handoff,
                                    original,
                                    restore_case,
                                    owner_role="restore",
                                    action_fn=lambda c: c.run_portable_restore(),
                                    desktop=desktop,
                                    broker=r_broker,
                                    operator=r_operator,
                                    workspace_binding=repeat_ws,
                                    deadline=owner_deadline(),
                                    cleanup_deadline=cleanup_deadline,
                                )
                            archive_exits["restore"] = r_exit
                            role_mirrors["restore"] = post_mirror.sample(deadline)
                            manager.record_archive_workflow(
                                bm_mod.ArchiveWorkflowEvidence(
                                    operation="restore",
                                    workspace_id=original.workspace_id,
                                    container_id=original.container_id,
                                    host_only_input=True,
                                    reviewed_handoff=True,
                                    drain_and_finalization=True,
                                    verified_writer_result=True,
                                    original_tab_result=True,
                                    result_receiver_retirement=True,
                                    writer_cleanup=True,
                                    fresh_destination=True,
                                    recovered_workspace_history=True,
                                )
                            )
                            # 3. Session-tree backup
                            s_broker, s_operator = context.take_studio_followup(
                                r_operator,
                                repeat_ws,
                                owner_role="session-backup",
                                slot="session-backup-workflow",
                                deadline=deadline,
                            )
                            files.enter_context(s_broker)
                            files.enter_context(s_operator)
                            with archives.session_backup() as s_case:
                                _, s_exit = browser_case.run_archive_owner(
                                    handoff,
                                    original,
                                    s_case,
                                    owner_role="session-backup",
                                    action_fn=lambda c: c.run_session_backup(
                                        age_sha256=age_sha
                                    ),
                                    desktop=desktop,
                                    broker=s_broker,
                                    operator=s_operator,
                                    workspace_binding=None,
                                    deadline=owner_deadline(),
                                    cleanup_deadline=cleanup_deadline,
                                )
                            archive_exits["session_backup"] = s_exit
                            role_mirrors["session_backup"] = post_mirror.finish(
                                deadline
                            )
                            manager.record_archive_workflow(
                                bm_mod.ArchiveWorkflowEvidence(
                                    operation="session-backup",
                                    workspace_id=original.workspace_id,
                                    container_id=original.container_id,
                                    host_only_input=True,
                                    reviewed_handoff=True,
                                    drain_and_finalization=True,
                                    verified_writer_result=True,
                                    original_tab_result=True,
                                    result_receiver_retirement=True,
                                    writer_cleanup=True,
                                    checked_tree=True,
                                    session_host_only_input=True,
                                )
                            )
                        manager_result = manager.publish()
                except browser_case.BrowserCustodyUnverified:
                    _retain_unverified_browser()
        finally:
            _admitted_browser_primary = None
        return _primary_browser_observation(
            handoff,
            contract,
            name,
            result,
            repeat=repeat,
            manager_result=manager_result,
            archive_exits=archive_exits if is_v3 else None,
            role_mirrors=role_mirrors if is_v3 else None,
        )


def _run_retained_repeat_v3(
    files,
    loader,
    handoff,
    context,
    desktop,
    primary_broker,
    primary_operator,
    module,
    primary_scope,
    plan,
    original,
    case,
    prior,
    deadline,
    cleanup_deadline,
    contract,
):
    global _admitted_browser_repeat
    require(_admitted_browser_repeat is None and primary_broker._closed)
    held = case._plans["primary"].held
    browser_case = loader.load(_BROWSER_CASE)
    require(
        type(prior) is browser_case.PrimaryObservation
        and prior.store is original.store
        and prior.owner_exit == 0
        and case._phase == "collected"
        and case._relay._primary is held
        and held._process is case.primary.process
        and held.exit_code == case.primary.process.returncode == 0
        and not held.custody_lost
        and original.staged is case._staged
        and original.root == case._fixture.ROOT
    )
    browser_case._verify_stopped(original, deadline)
    workspace = module.RepeatWorkspace(
        original.workspace_id, original.container_id, case._relay._scope.root_sha256
    )
    broker, operator = context.take_studio_repeat(
        primary_operator, workspace, deadline=deadline
    )
    actions = loader.load(_XORG_CLICK_BROKER)
    require(
        type(broker) is actions.ActorActionBroker
        and type(operator) is module.ExerciseOperator
    )
    files.enter_context(broker)
    files.enter_context(operator)
    scope = module.CaseScope(
        "brave",
        "repeat",
        primary_scope.uid,
        primary_scope.gid,
        primary_scope.boot,
        primary_scope.admission_sha256,
        primary_scope.exercise_sha256,
        primary_scope.launcher_sha256,
        primary_scope.store_sha256,
        slot="repeat-workflow",
    )
    require(
        broker is not primary_broker
        and broker._case == primary_broker._case
        and operator._scope == scope
    )
    repeat = loader.load(_BROWSER_REPEAT)
    _admitted_browser_repeat = handoff
    try:
        result = repeat.run_repeat(
            handoff,
            original,
            case,
            prior,
            desktop,
            broker,
            operator,
            conmon_sha256=plan.conmon_sha256,
            crun_sha256=plan.crun_sha256,
            contract=contract,
            deadline=min(deadline, monotonic() + 590),
            cleanup_deadline=cleanup_deadline,
            bind_followup=True,
        )
        require(type(result) is repeat.RepeatObservation)
        return result, operator
    finally:
        _admitted_browser_repeat = None


def _run_retained_repeat(
    loader,
    handoff,
    context,
    desktop,
    primary_broker,
    primary_operator,
    module,
    primary_scope,
    plan,
    original,
    case,
    prior,
    deadline,
    cleanup_deadline,
    contract,
):
    global _admitted_browser_repeat
    require(_admitted_browser_repeat is None and primary_broker._closed)
    held = case._plans["primary"].held
    browser_case = loader.load(_BROWSER_CASE)
    require(
        type(prior) is browser_case.PrimaryObservation
        and prior.store is original.store
        and prior.owner_exit == 0
        and case._phase == "collected"
        and case._relay._primary is held
        and held._process is case.primary.process
        and held.exit_code == case.primary.process.returncode == 0
        and not held.custody_lost
        and original.staged is case._staged
        and original.root == case._fixture.ROOT
    )
    browser_case._verify_stopped(original, deadline)
    workspace = module.RepeatWorkspace(
        original.workspace_id, original.container_id, case._relay._scope.root_sha256
    )
    broker, operator = context.take_studio_repeat(
        primary_operator, workspace, deadline=deadline
    )
    actions = loader.load(_XORG_CLICK_BROKER)
    require(
        type(broker) is actions.ActorActionBroker
        and type(operator) is module.ExerciseOperator
    )
    with broker, operator:
        scope = module.CaseScope(
            "brave",
            "repeat",
            primary_scope.uid,
            primary_scope.gid,
            primary_scope.boot,
            primary_scope.admission_sha256,
            primary_scope.exercise_sha256,
            primary_scope.launcher_sha256,
            primary_scope.store_sha256,
            slot="repeat-workflow",
        )
        require(
            broker is not primary_broker
            and broker._case == primary_broker._case
            and operator._scope == scope
        )
        repeat = loader.load(_BROWSER_REPEAT)
        _admitted_browser_repeat = handoff
        try:
            result = repeat.run_repeat(
                handoff,
                original,
                case,
                prior,
                desktop,
                broker,
                operator,
                conmon_sha256=plan.conmon_sha256,
                crun_sha256=plan.crun_sha256,
                contract=contract,
                deadline=deadline,
                cleanup_deadline=cleanup_deadline,
            )
            require(type(result) is repeat.RepeatObservation)
            return result
        finally:
            _admitted_browser_repeat = None


def _primary_browser_observation(
    handoff,
    contract,
    name,
    result,
    *,
    repeat=None,
    manager_result=None,
    archive_exits=None,
    role_mirrors=None,
):
    checks, _, _ = contract.WORKSPACE_ONLY_V2_CASES[name]
    attempts = dict.fromkeys(contract._SEND_ROLES[name])
    require(tuple(result.sends) == ("primary", "primary_original_open_code"))
    attempts.update(result.sends)
    case = {
        "name": name,
        "store_sha256": result.store.store_sha256,
        "checks": {
            **dict.fromkeys(checks),
            "private_empty_local_rootless_overlay_and_boot": True,
            "offline_image_binding": True,
        },
        "owner_exits": {"primary": result.owner_exit},
        "provider_requests": sum(
            row["provider_requests"] for row in result.sends.values()
        ),
        "manager": None,
        "send_attempts": attempts,
        "history": None,
        "deferred_session_merge": None,
    }
    if archive_exits:
        for role in ("backup", "restore", "session_backup"):
            if role in archive_exits:
                case["owner_exits"][role] = archive_exits[role]
    if manager_result is not None:
        case["manager"] = manager_result.manager
        case["deferred_session_merge"] = manager_result.deferred
        history = manager_result.history
        if history is not None:
            mirror_roles = ("before", *contract.WORKSPACE_ONLY_V2_CASES[name][1])
            mirror_map = dict.fromkeys(mirror_roles)
            mirror_map.update(history["host_mirror"])
            if role_mirrors:
                for role, digest in role_mirrors.items():
                    if role in mirror_map:
                        mirror_map[role] = digest
            case["history"] = {
                **dict.fromkeys(
                    contract._PRIMARY_HISTORY
                    | (contract._REPEAT_HISTORY if name == "brave" else set())
                ),
                **history,
                "host_mirror": mirror_map,
            }
        if archive_exits is not None and result.owner_exit == 0:
            loopback_only = socket.if_nameindex() == [(1, "lo")]
            all_archives_ok = (
                archive_exits.get("backup") == 0
                and archive_exits.get("restore") == 0
                and archive_exits.get("session_backup") == 0
            )
            if loopback_only and all_archives_ok:
                case["checks"].update(
                    {
                        "original_resident_and_selected_native_root": True,
                        "studio_no_host_history_import_or_publication": True,
                        "studio_no_host_history_mirror_access": True,
                        "browser_case_loopback_only": True,
                        "terminal_same_native_attachment_through_view_moves": True,
                        "browser_revocation_and_exact_relay_worker_drain": True,
                        "terminal_counted_host_lease_release_at_owner_stop": True,
                        "terminal_original_shell_exit_and_reap": True,
                        "terminal_original_daemon_reaped_after_owner_eof": True,
                        "original_native_reaped_and_same_container_stopped": True,
                        "original_container_stopped_without_force": True,
                        "durable_workspace_release_verified": True,
                        "exact_processes_reaped": True,
                        "final_workspace_lock_released": True,
                        "private_store_custody_confirmed": True,
                    }
                )
    if name == "brave":
        case["repeat_owner"] = None
        if repeat is not None:
            case["owner_exits"]["repeat"] = repeat.owner_exit
            case["repeat_owner"] = repeat.owner
            case["send_attempts"]["repeat"] = repeat.send
            case["provider_requests"] += repeat.send["provider_requests"]
            prior_history = case["history"] or {}
            merged_mirror = {
                **dict.fromkeys(("before", *contract.WORKSPACE_ONLY_V2_CASES[name][1])),
                **(prior_history.get("host_mirror") or {}),
            }
            if role_mirrors and "repeat" in role_mirrors:
                merged_mirror["repeat"] = role_mirrors["repeat"]
            case["history"] = {
                "primary_stopped_turns_sha256": None,
                **prior_history,
                **repeat.history,
                "host_mirror": merged_mirror,
            }
            case["checks"]["repeat_same_resources_new_owner"] = True
            case["checks"]["repeat_final_drained_reaped_stopped_and_unlocked"] = True
    data = json.dumps(
        {
            "format": contract.WORKSPACE_ONLY_V2_LIVE_FORMAT,
            "profile": handoff.profile,
            "admission_sha256": handoff.receipt_sha,
            "browser_control": contract._BROWSER_CONTROL,
            "podman_version": result.store.podman_version,
            "cases": [case],
        },
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")
    return (
        data,
        result.store.store_sha256,
        result.store.podman_version,
        result.store,
        None,
    )


def _ordered_exercise(argv):
    """Identify the root-owned runner, then let it authenticate the full handoff."""
    host_process()
    args = exercise_parser().parse_args(_ordered_prefix(argv, _CASE_EXERCISE))
    runner_path = _guest_runner_path(args.runner / _RUNNER)
    _, options = parent_options(runner_path, ordered=True)
    runner, digest = bootstrap_runner(
        runner_path, options["--expect-runner-commit"], ordered=True
    )
    require(runner.workspace_only_v2_exercise_bootstrap(argv) == (runner_path, digest))

    def collect(name, *, argv, deadline, context):
        require(type(context) is runner._CaseExerciseContext)
        return run_workspace_only_v2_case(
            name, argv=argv, deadline=deadline, context=context, ordered_runner=runner
        )

    return runner.workspace_only_v2_exercise_entry(argv, collect)


def main(argv=None):
    global _admitted_handoff
    argv = list(sys.argv[1:] if argv is None else argv)
    if _CASE_EXERCISE in argv:
        try:
            return _ordered_exercise(argv)
        except (Exception, KeyboardInterrupt):
            print(
                "Installed Studio exercise INCOMPLETE: ordered-case-unverified",
                file=sys.stderr,
            )
            return 1
    args = exercise_parser().parse_args(argv)
    phase = "disposable-runner-child"

    def progress(value):
        nonlocal phase
        phase = value

    try:
        host_process()
        handoff, contract = admit_exercise(args, phase=progress)
        require(_admitted_handoff is None)
        # No reviewed graphical adapter or production case driver has been
        # integrated. Pinning stock browser bytes and having the browser oracle
        # is NOT adapter verification. Never invoke prepare_empty_store here,
        # or use a manual verdict, a smoke DOM, or the preflight as live evidence.
        phase = "live-drivers-unavailable"
        _admitted_handoff = handoff
        try:
            require_live_drivers(handoff)
        except LiveDriversUnavailable:
            report_refusal(handoff, contract, handoff.receipt_sha)
        finally:
            _admitted_handoff = None
    except KeyboardInterrupt:
        phase = "interrupted"
    except Exception:
        pass  # Only the closed phase is emitted; no raw paths or diagnostics.
    print(f"Installed Studio exercise INCOMPLETE: {phase}", file=sys.stderr)
    return 1


def report_refusal(handoff, contract, receipt_sha):
    args, runner = handoff.args, handoff.runner
    profile = handoff.profile
    profile_fields = {"profile": profile} if profile else {}
    blockers = {
        None: _BLOCKERS,
        contract.WORKSPACE_ONLY_PROFILE: _WORKSPACE_ONLY_BLOCKERS,
        contract.WORKSPACE_ONLY_V2_PROFILE: _WORKSPACE_ONLY_V2_BLOCKERS,
        contract.WORKSPACE_ONLY_V2_BRAVE_PROFILE: _WORKSPACE_ONLY_V2_BLOCKERS,
    }[profile]
    runner.read_pin(args.admission, maximum=runner._ADMISSION_MAX, expected=receipt_sha)
    require(os.getppid() == handoff.parent and disk_mount(args.batch) == handoff.mount)
    live = args.batch / contract.LIVE_REPORT
    require(
        not os.path.lexists(live) and not os.path.lexists(args.batch / "result.json")
    )
    runner.new_json(
        args.batch / "exercise-incomplete.json",
        {
            "format": "oc-box-installed-studio-exercise-incomplete-v1",
            **profile_fields,
            "admission_sha256": receipt_sha,
            "blockers": list(blockers),
        },
    )
    runner.new_json(
        live,
        {
            "format": (
                contract.WORKSPACE_ONLY_FORMATS[profile]["observations"]
                if profile
                else contract.LIVE_FORMAT
            ),
            **profile_fields,
            "admission_sha256": receipt_sha,
            # Required schema label, not a claim that browser control was exercised.
            "browser_control": "stock-graphical-trusted-input",
            "podman_version": None,
            "cases": [],
        },
    )


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Run one frozen Studio acceptance batch on a disposable external host.

The installed exercise owns all live observations and process custody. This
runner pins it to the exact candidate and enforces the final verdict. There is
no preflight-only fallback, browser substitute, publication, or outer VM control.
"""

import argparse
import ast
import configparser
from contextlib import ExitStack, contextmanager, nullcontext
import ctypes
from email.parser import BytesParser
import errno
from dataclasses import dataclass
import fcntl
import hashlib
import io
from importlib.util import spec_from_loader
import json
import os
from pathlib import Path, PurePosixPath
import pwd
import re
import resource
import shutil
import select
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
from threading import active_count, current_thread, main_thread
from time import monotonic, monotonic_ns
from types import ModuleType, SimpleNamespace
from typing import NamedTuple
import zipfile


_FORMAT = "oc-box-installed-studio-external-handoff-v3"
_POLICY = ".github/studio-release-policy"
_EXERCISE = "tools/exercise_studio_installed_podman.py"
_FIXTURES = "tools/studio_installed_fixture"
_FIXTURE_LIMIT = 112  # Bound the shared manifest for the combined installed drivers.
_CASE_WORKER = f"{_FIXTURES}/case_worker_coordination.py"
_CAPTURE_MODULE = "original_capture_admission"
_CAPTURE_IMPORTS = (
    "x11_delivery",
    "stock_window",
    "stock_browser",
    "x11_collect",
    "original_visible_pair",
    "original_area_capture",
    "original_pipewire_peer",
    _CAPTURE_MODULE,
)
_BROWSER_SUPERVISOR = "tools/studio_browser_supervision.py"
_BROWSER_IMPORTS = (
    "operator_coordination",
    "operator_terminal",
    "case_worker_coordination",
    "send_coordination",
    "conversion_stage_egress",
    "conversion_registry_fence",
    "conversion_registry_guardian",
    "xorg_click_guest",
    "xorg_click_trace",
    "_xorg_click_kernel",
    "xorg_click_loader",
    "xorg_click_supervisor",
    "xorg_click_broker_wire",
    "session_tree_target",
    "manager_sessions_actions",
    "manager_storage_refresh",
    "terminal_attach_button",
    "terminal_size_controls",
    "xorg_click_scope",
    "xorg_click_broker",
)
_GUEST_DEPLOYMENT = "studio_guest_deployment.py"
_GUEST_STAGE = "--internal-ordered-stage-fd"
_CASE_COLLECTOR = "run_workspace_only_v2_case"
_LOCAL_CASE_RUNNER = "--ordered-case-runner-fd"
_LOCAL_CASE_EXERCISE = "--ordered-case-exercise-fd"
_ORIGINAL_CAPTURE_SLOT = "original-capture-fd-v1"
_XORG_ACTOR_SLOT = "xorg-actor-fd-v1"
_OPERATOR_SLOT = "studio-operator-fd-v1"
_APPROVAL_SLOT = "--internal-studio-conversion-approval-fds"
_APPROVAL_CASE = "conversion-approve"
_APPROVAL_CERTIFICATE = struct.Struct("!4s32s16sQIIII32sI" + "QQ" * 5)
_APPROVAL_HANDOFF_FLAG = "--studio-conversion-approval-fd"
_APPROVAL_HANDOFF_MAGIC = b"SCA2"
_APPROVAL_HANDOFF_FRAME = struct.Struct("!4s32s16s20s20s32s")
_APPROVAL_HANDOFF_SEALS = (
    fcntl.F_SEAL_SEAL | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE
)
_SO_PASSPIDFD = getattr(socket, "SO_PASSPIDFD", 76)  # Linux amd64 UAPI.
_SO_PEERPIDFD = getattr(socket, "SO_PEERPIDFD", 77)  # Linux amd64 UAPI.
_SCM_PIDFD = getattr(socket, "SCM_PIDFD", 4)  # Linux amd64 UAPI.
_EXERCISE_XORG_BROKER = "_installed_studio_fixture.xorg_click_broker"
_EXERCISE_OPERATOR = "_installed_studio_fixture.operator_coordination"
_STOCK_HOMES = Path("/var/lib/oc-box-studio-fixture")
_CONVERSION_STORE = "conversion-store"
_CONVERSION_DIRS = (
    "runtime",
    "data/containers/storage",
    "podman-run",
    "data/containers/storage/volumes",
    "podman-tmp",
)
_CASE_SWITCHES = (
    "--confirm-disposable-host",
    "--confirm-frozen-candidate",
    "--allow-operator-original-send",
)
_PROVIDER_DONORS = (
    "studio_fixture_provider.py",
    "studio_guest_provider_driver.py",
    "studio_guest_provider_producer.py",
    "studio_prepared_provider_policy.py",
)
_MANAGER_ORACLE = "tools/check_studio_manager_browser_acceptance.py"
_RETAINED_WRAPPER = "src/oc_box/web_studio_installed.py"
_PREREQUISITE = "preflight_web_studio_guest_podman.py"
_HISTORY = "test_session_sync_podman.py"
_CONTRACT = "studio_external_acceptance_contract.py"
_SECURITY = "check_security_scan.py"
_SHA = re.compile(r"[a-f0-9]{64}")
_COMMIT = re.compile(r"[a-f0-9]{40}")
_MIB = 1024**2
_IMAGE_MAX = 4096 * _MIB
_ADMISSION_MAX = 128 * 1024
_BROWSERS = ("brave", "firefox")
_SCANS = ("actions.sarif", "javascript.sarif", "python.sarif", "pip-audit.json")
_RUN_SECONDS = 35 * 60
_CANCEL_SECONDS = 240
_ENV = {
    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
    "LC_ALL": "C.UTF-8",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_NO_REPLACE_OBJECTS": "1",
    "GIT_OPTIONAL_LOCKS": "0",
}


class Refused(ValueError):
    """Only fixed phase names are emitted."""


def require(condition):
    if not condition:
        raise Refused()


def _approval_remaining(deadline_ns, *, seconds=None):
    if deadline_ns is None:
        return seconds
    require(type(deadline_ns) is int)
    remaining = deadline_ns - monotonic_ns()
    if remaining <= 0:
        raise Refused("conversion-approval-review-expired")
    remaining /= 1_000_000_000
    return remaining if seconds is None else min(seconds, remaining)


def source_profile(git, contract):
    """Derive the evidence profile from the candidate's tracked policy."""
    entry = git("ls-tree", "HEAD", "--", _POLICY)
    if not entry:
        return None
    revision = "HEAD:" + _POLICY
    policies = {
        b"studio-v1\n": None,
        **{
            (profile + "\n").encode("ascii"): profile
            for profile in contract.WORKSPACE_ONLY_FORMATS
        },
    }
    require(
        entry.startswith(b"100644 blob ")
        and git("cat-file", "-s", revision)
        in {f"{len(policy)}\n".encode("ascii") for policy in policies}
    )
    policy = git("show", revision)
    require(policy in policies)
    return policies[policy]


def source_workspace_only(git, contract):
    """Compatibility entrypoint for an older candidate-pinned exercise."""
    profile = source_profile(git, contract)
    require(profile in (None, contract.WORKSPACE_ONLY_PROFILE))
    return profile is not None


def stamp(row):
    return (
        row.st_dev,
        row.st_ino,
        row.st_uid,
        row.st_mode,
        row.st_nlink,
        row.st_size,
        row.st_mtime_ns,
        row.st_ctime_ns,
    )


def read_pin(
    path, *, maximum, expected=None, copy_to=None, read=False, deadline_ns=None
):
    """Bound and hash regular input bytes, optionally preserving a private copy."""
    if deadline_ns is not None:
        require(copy_to is None)
        return _timed_pin(path, maximum, expected, read, deadline_ns)
    return _read_pin(path, maximum, expected, copy_to, read, None)


def _read_pin(path, maximum, expected, copy_to, read, deadline_ns):
    _approval_remaining(deadline_ns)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        _approval_remaining(deadline_ns)
        info = os.fstat(stream.fileno())
        require(
            stat.S_ISREG(info.st_mode)
            and info.st_nlink == 1
            and not info.st_mode & 0o7022
            and 0 < info.st_size <= maximum
            and stamp(info) == stamp(path.lstat())
        )
        digest = hashlib.sha256()
        if copy_to is None and read and deadline_ns is None:
            value = stream.read(info.st_size + 1)
            require(len(value) == info.st_size)
            digest.update(value)
        else:
            destination = copy_to.open("xb") if copy_to is not None else nullcontext()
            chunks = bytearray() if read and copy_to is None else None
            with destination as target:
                # The copied bytes, not a later reopen of the input, go to tools.
                remaining = info.st_size
                while remaining:
                    _approval_remaining(deadline_ns)
                    chunk = stream.read(min(_MIB, remaining))
                    # O_NONBLOCK does not make page faults or storage reads
                    # preemptible. A late result cannot become a valid pin.
                    _approval_remaining(deadline_ns)
                    require(chunk)
                    remaining -= len(chunk)
                    digest.update(chunk)
                    if target is not None:
                        target.write(chunk)
                    if chunks is not None:
                        chunks.extend(chunk)
                _approval_remaining(deadline_ns)
                require(not stream.read(1))
            if copy_to is not None:
                copy_to.chmod(0o500 if info.st_mode & stat.S_IXUSR else 0o400)
            value = None if chunks is None else bytes(chunks)
        require(stamp(info) == stamp(os.fstat(stream.fileno())) == stamp(path.lstat()))
        require(expected is None or digest.hexdigest() == expected)
        _approval_remaining(deadline_ns)
        return digest.hexdigest(), value


def companion(path, git, runner, *, expected=None, deadline_ns=None):
    budget = {} if deadline_ns is None else {"deadline_ns": deadline_ns}
    digest, data = read_pin(
        path, maximum=2 * _MIB, expected=expected, read=True, **budget
    )
    relative = path.relative_to(runner).as_posix()
    require(data == git("show", f"HEAD:{relative}"))
    module = ModuleType("_studio_external_" + path.stem)
    module.__file__ = str(path)
    exec(compile(data, str(path), "exec"), module.__dict__)
    return module, digest


def command(
    argv, env, cwd, *, seconds=20, maximum=64 * 1024, quiet=False, deadline_ns=None
):
    kwargs = {
        "env": env,
        "cwd": cwd,
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL if quiet else subprocess.PIPE,
        "stderr": subprocess.DEVNULL,
    }
    if deadline_ns is None:
        result = subprocess.run(argv, timeout=seconds, check=False, **kwargs)
        require(result.returncode == 0 and (quiet or len(result.stdout) <= maximum))
        return result.stdout

    def execute(output):
        if quiet:
            output = os.open("/dev/null", os.O_WRONLY | os.O_CLOEXEC)
        with open("/dev/null", "rb", buffering=0) as empty:
            for target in (0, 2):
                os.dup2(empty.fileno(), target)
        os.dup2(output, 1)
        os.chdir(cwd)
        os.execve(argv[0], argv, env)

    _approval_remaining(deadline_ns)
    cutoff = min(deadline_ns, monotonic_ns() + int(seconds * 1_000_000_000))
    result = _approval_process(execute, 0 if quiet else maximum, cutoff)
    return None if quiet else result


def _approval_output(fd, maximum, deadline_ns):
    output = bytearray()
    os.set_blocking(fd, False)
    poller = select.poll()
    poller.register(fd, select.POLLIN)
    while True:
        if not poller.poll(_approval_remaining(deadline_ns) * 1000):
            raise Refused("conversion-approval-review-expired")
        _approval_remaining(deadline_ns)
        try:
            chunk = os.read(fd, min(_MIB, maximum + 1 - len(output)))
        except BlockingIOError:
            continue
        if not chunk:
            return bytes(output)
        output.extend(chunk)
        require(len(output) <= maximum)


def _retire_review_child(pidfd):
    try:
        signal.pidfd_send_signal(pidfd, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except OSError:
        raise Refused("conversion-approval-review-cleanup-unconfirmed") from None
    poller = select.poll()
    poller.register(pidfd, select.POLLIN)
    if not poller.poll(1000):
        # A kernel-blocked task need not honor the signal within our budget.
        raise Refused("conversion-approval-review-cleanup-unconfirmed")


def _timed_pin(path, maximum, expected, read, deadline_ns):
    def verify():
        digest, value = _read_pin(path, maximum, expected, None, read, deadline_ns)
        return digest.encode("ascii") + (value if read else b"")

    result = _approval_read(verify, 64 + maximum if read else 64, deadline_ns)
    require(len(result) >= 64)
    digest = result[:64].decode("ascii")
    require(_SHA.fullmatch(digest) and (expected is None or expected == digest))
    _approval_remaining(deadline_ns)
    return digest, result[64:] if read else None


def _approval_read(verify, maximum, deadline_ns):
    """Keep synchronous regular-file I/O out of the approval review process."""

    def report(fd):
        with os.fdopen(fd, "wb") as writer:
            writer.write(verify())

    return _approval_process(report, maximum, deadline_ns)


def _approval_process(operation, maximum, deadline_ns):
    """Fork a gated, private review child and accept only exact EOF and reap."""
    require(active_count() == 1 and current_thread() is main_thread())
    _approval_remaining(deadline_ns)
    libc = ctypes.CDLL(None, use_errno=True)
    parent = os.getpid()
    interrupted = False

    def interrupt(*_):
        nonlocal interrupted
        interrupted = True

    with ExitStack() as files:
        output, report = os.pipe2(os.O_CLOEXEC)
        files.callback(os.close, output)
        writer = files.enter_context(os.fdopen(report, "wb"))
        gate, release = os.pipe2(os.O_CLOEXEC)
        reader = files.enter_context(os.fdopen(gate, "rb"))
        starter = files.enter_context(os.fdopen(release, "wb", buffering=0))
        previous = signal.signal(signal.SIGINT, interrupt)
        pidfd = None
        try:
            pid = os.fork()
            if pid == 0:
                try:
                    signal.signal(signal.SIGINT, signal.SIG_DFL)
                    require(
                        libc.prctl(1, signal.SIGKILL, 0, 0, 0) == 0
                        and os.getppid() == parent
                    )
                    os.close(output)
                    starter.close()
                    if reader.read(1) != b"G":
                        os._exit(1)
                    reader.close()
                    _approval_remaining(deadline_ns)
                    report_fd = writer.fileno()
                    # This verifier receives no case sockets, result writers,
                    # namespace descriptors or other inherited capabilities.
                    for entry in os.listdir("/proc/self/fd"):
                        fd = int(entry)
                        if fd > 2 and fd != report_fd:
                            try:
                                os.close(fd)
                            except OSError as exc:
                                if exc.errno != errno.EBADF:
                                    raise
                    _approval_remaining(deadline_ns)
                    operation(report_fd)
                except BaseException:
                    os._exit(1)
                os._exit(0)
            writer.close()
            reader.close()
            try:
                pidfd = os.pidfd_open(pid)
            except OSError:
                starter.close()
                _reap_gated_review_child(pid)
                raise Refused("conversion-approval-review-pidfd-unavailable") from None
            files.callback(os.close, pidfd)
        finally:
            if pidfd is None:
                signal.signal(signal.SIGINT, previous)
        reaped = False
        try:
            signal.signal(signal.SIGINT, previous)
            with starter:
                if interrupted:
                    raise KeyboardInterrupt
                _approval_remaining(deadline_ns)
                require(starter.write(b"G") == 1)
            result = _approval_output(output, maximum, deadline_ns)
            poller = select.poll()
            poller.register(pidfd, select.POLLIN)
            if not poller.poll(_approval_remaining(deadline_ns) * 1000):
                raise Refused("conversion-approval-review-expired")
            status = os.waitid(os.P_PIDFD, pidfd, os.WEXITED | os.WNOHANG)
            reaped = status is not None
            require(
                reaped
                and status.si_pid == pid
                and status.si_code == os.CLD_EXITED
                and status.si_status == 0
            )
            _approval_remaining(deadline_ns)
            return result
        finally:
            if not reaped:
                _retire_review_child(pidfd)
                status = os.waitid(os.P_PIDFD, pidfd, os.WEXITED | os.WNOHANG)
                if status is None or status.si_pid != pid:
                    raise Refused("conversion-approval-review-cleanup-unconfirmed")


def _reap_gated_review_child(pid):
    """Reap the direct child without sending a signal before it was admitted."""
    cleanup_until = monotonic_ns() + 1_000_000_000
    while monotonic_ns() < cleanup_until:
        if os.waitpid(pid, os.WNOHANG)[0] == pid:
            return
        select.select([], [], [], 0.005)
    raise Refused("conversion-approval-review-cleanup-unconfirmed")


def clean_git(source, expected, *, trusted_guest_checkout=False, deadline_ns=None):
    _approval_remaining(deadline_ns)
    budget = {} if deadline_ns is None else {"deadline_ns": deadline_ns}
    env = (
        _ENV
        if deadline_ns is None
        else {**_ENV, "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": ""}
    )
    extra = []
    if trusted_guest_checkout:
        _guest_root_path(source, directory=True)
        _guest_root_path(source / ".git", directory=True)
        _guest_root_path(source / ".git/config")
        require(
            not any(
                os.path.lexists(source / path)
                for path in (
                    ".git/config.worktree",
                    ".git/commondir",
                    ".git/info/grafts",
                    ".git/objects/info/alternates",
                    ".git/objects/info/http-alternates",
                )
            )
        )
        extra = ["-c", f"safe.directory={source}"]

    def git(*args):
        return command(
            [
                "/usr/bin/git",
                "--no-replace-objects",
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.hooksPath=/dev/null",
                *extra,
                "-C",
                source,
                *args,
            ],
            env,
            "/",
            maximum=6 * _MIB,
            **budget,
        )

    require(
        _COMMIT.fullmatch(expected)
        and git("rev-parse", "--show-toplevel") == os.fsencode(source) + b"\n"
        and git("rev-parse", "HEAD") == expected.encode() + b"\n"
        and git("rev-parse", "--is-shallow-repository") == b"false\n"
        and not git("status", "--porcelain=v1", "--untracked-files=all")
        # Hidden skip-worktree and assume-unchanged bits would make the
        # source test directory disagree with the claimed clean commit.
        and all(
            record.startswith(b"H ")
            for record in filter(None, git("ls-files", "-v", "-z").split(b"\0"))
        )
    )
    return git


def _reviewed_git_env(source, runner):
    # Replace, rather than extend, ambient Git configuration. Several
    # unchanged build/test commands invoke their own Git on these two clones.
    return {
        "GIT_CONFIG_COUNT": "2",
        "GIT_CONFIG_KEY_0": "safe.directory",
        "GIT_CONFIG_VALUE_0": str(source),
        "GIT_CONFIG_KEY_1": "safe.directory",
        "GIT_CONFIG_VALUE_1": str(runner),
    }


def source_snapshot(history, git, source, expected):
    history.git = lambda root, *argv: git(*argv) if root == source else None
    identity = history.source_snapshot(source, expected)
    require(
        not git(
            "ls-files",
            "-z",
            "--others",
            "--ignored",
            "--exclude-standard",
            "--",
            "tests",
            ".github",
            "docs",
            "completions",
        )
    )
    return identity


def wheel_members(path, identity, git):
    """Match shipped package bytes to the clean source and generated identity."""
    import tomllib  # The external runner requires Python 3.11+.

    data = {
        "share/man/man1/oc-box.1": "docs/oc-box.1",
        "share/info/oc-box.info": "docs/oc-box.info",
        "share/bash-completion/completions/oc-box": "completions/oc-box",
    }
    public = identity["version"].split("+", 1)[0]
    data_prefix = f"oc_box-{public}.data/data/"
    with zipfile.ZipFile(path) as wheel:
        index = wheel.infolist()
        require(0 < len(index) <= 1024 and sum(i.file_size for i in index) <= 48 * _MIB)
        members, metadata_dirs, installed_data = {}, set(), {}
        for item in index:
            name = PurePosixPath(item.filename)
            kind = stat.S_IFMT(item.external_attr >> 16)
            require(
                name.as_posix() == item.filename
                and len(name.parts) >= 2
                and not name.is_absolute()
                and ".." not in name.parts
                and "\\" not in item.filename
                and not item.flag_bits & 1
                and kind in (0, stat.S_IFREG)
                and item.filename not in members
            )
            members[item.filename] = item
            if item.filename.startswith(data_prefix):
                installed_name = item.filename.removeprefix(data_prefix)
                tracked_data = data.get(installed_name)
                require(tracked_data is not None)
                content = wheel.read(item)
                require(content == git("show", f"HEAD:{tracked_data}"))
                installed_data[installed_name] = hashlib.sha256(content).hexdigest()
                continue
            if name.parts[0] != "oc_box":
                require(name.parts[0] == f"oc_box-{public}.dist-info")
                metadata_dirs.add(name.parts[0])
        require(len(metadata_dirs) == 1 and installed_data.keys() == data.keys())
        entry = configparser.ConfigParser(interpolation=None)
        entry.read_string(
            wheel.read(f"oc_box-{public}.dist-info/entry_points.txt").decode()
        )
        require(
            not entry.defaults()
            and entry.sections() == ["console_scripts"]
            and dict(entry["console_scripts"]) == {"oc-box": "oc_box.oc_box:entrypoint"}
        )
        build = json.loads(wheel.read("oc_box/build-info.json"))
        require(
            {
                name: build[name]
                for name in ("commit", "commit_count", "version", "dirty")
            }
            == {
                name: identity[name]
                for name in ("commit", "commit_count", "version", "dirty")
            }
            and build["dirty"] is False
            and type(build["commit_count"]) is int
            and build["distribution_version"] == public
            and json.loads(wheel.read("oc_box/distribution.json"))
            == {"installer": "python-package", "name": "oc-box", "version": public}
        )
        generated = {"oc_box/build-info.json", "oc_box/distribution.json"}
        package = {}
        for name in members:
            if not name.startswith("oc_box/"):
                continue
            digest = hashlib.sha256(wheel.read(name)).hexdigest()
            package[name.removeprefix("oc_box/")] = digest
            if name in generated:
                continue
            tracked = identity["sha256"].get("src/" + name)
            if tracked is None:
                relative = name.removeprefix("oc_box/")
                # Flat release resources shipped beside Python modules.
                require(
                    relative
                    in {
                        "install.sh",
                        "README.md",
                        "CONTRIBUTING.md",
                        "SECURITY.md",
                        "LICENSE",
                        "NOTICE",
                        "completions/oc-box",
                    }
                    or relative.startswith("docs/")
                )
                tracked = hashlib.sha256(git("show", f"HEAD:{relative}")).hexdigest()
            require(digest == tracked)
        assets = tomllib.loads(git("show", "HEAD:pyproject.toml").decode())["tool"][
            "setuptools"
        ]["package-data"]["oc_box"]
        excluded = {"setup.py", "web_tls_cli.py", "web_tls_setup.py"}
        expected_modules = {
            entry.removeprefix("src/oc_box/")
            for entry in identity["sha256"]
            if re.fullmatch(r"src/oc_box/[^/]+\.py", entry)
        } - excluded
        require((expected_modules | set(assets)) <= package.keys())
        return package, installed_data


def system_elf(path, wanted, *, deadline_ns=None):
    """Require a reviewed, system-installed executable, not a lab artifact."""
    if deadline_ns is not None:
        return _approval_read(
            lambda: _system_elf(path, wanted, deadline_ns).encode("ascii"),
            64,
            deadline_ns,
        ).decode("ascii")
    return _system_elf(path, wanted, None)


def _system_elf(path, wanted, deadline_ns):
    require(
        path == path.resolve(strict=True)
        and any(path.is_relative_to(base) for base in ("/usr", "/opt"))
        and _SHA.fullmatch(wanted)
    )
    for selected in (path, *path.parents):
        info = selected.lstat()
        require(info.st_uid == 0 and not info.st_mode & 0o022)
    require(path.is_file() and os.access(path, os.X_OK))
    if deadline_ns is None:
        digest, _ = read_pin(path, maximum=512 * _MIB, expected=wanted)
    else:
        digest, _ = _read_pin(path, 512 * _MIB, wanted, None, False, deadline_ns)
    with path.open("rb") as binary:
        require(binary.read(4) == b"\x7fELF")
    return digest


def version_browser(path, name, env, cwd):
    value = command([path, "--version"], env, cwd).decode("ascii").strip()
    prefix = {"brave": "Brave Browser", "firefox": "Mozilla Firefox"}[name]
    suffix = (
        r"(?:esr)?"
        if name == "firefox"
        else r"(?: (?:Chromium: [0-9]+(?:\.[0-9]+){1,4}|unknown))?"
    )
    require(re.fullmatch(rf"{prefix} [0-9]+(?:\.[0-9]+){{1,4}}{suffix}", value))
    return value


def new_json(path, value):
    with path.open("x", encoding="utf-8") as output:
        json.dump(value, output, sort_keys=True)
        output.write("\n")
        output.flush()
        os.fsync(output.fileno())
    path.chmod(0o400)


def source_file(
    git,
    source,
    relative,
    *,
    maximum=_MIB,
    expected=None,
    copy_to=None,
    deadline_ns=None,
):
    budget = {} if deadline_ns is None else {"deadline_ns": deadline_ns}
    blob = git("show", f"HEAD:{relative}")
    digest = hashlib.sha256(blob).hexdigest()
    require(expected is None or digest == expected)
    read_pin(
        source / relative, maximum=maximum, expected=digest, copy_to=copy_to, **budget
    )
    return digest


def _ordered_exercise_source(path, expected, *, deadline_ns=None):
    budget = {} if deadline_ns is None else {"deadline_ns": deadline_ns}
    _, code = read_pin(path, maximum=_MIB, expected=expected, read=True, **budget)
    require(
        any(
            type(node) is ast.FunctionDef and node.name == _CASE_COLLECTOR
            for node in ast.parse(code).body
        )
    )


def fixture_sources(git):
    """Return only bounded regular, flat members of the exact candidate tree."""
    records = git("ls-tree", "-r", "-z", "HEAD", "--", _FIXTURES).split(b"\0")
    require(records[-1] == b"" and 0 < len(records) - 1 <= _FIXTURE_LIMIT)
    tracked = {}
    for record in records[:-1]:
        header, name = record.split(b"\t", 1)
        mode, kind, _ = header.split()
        relative = name.decode("ascii")
        local = relative.removeprefix(_FIXTURES + "/")
        require(
            local != relative
            and re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,100}", local)
            and local not in tracked
            and local not in _PROVIDER_DONORS
            and mode in (b"100644", b"100755")
            and kind == b"blob"
        )
        tracked[local] = relative
    return tracked


def fixture_inputs(git, source, destination):
    """Copy only reviewed fixture code and resources from the exact candidate."""
    tracked = fixture_sources(git)
    destination.mkdir(mode=0o700)
    return {
        local: source_file(git, source, relative, copy_to=destination / local)
        for local, relative in tracked.items()
    }


def _provider_sources(git):
    paths = {name: "tests/" + name for name in _PROVIDER_DONORS}
    records = git("ls-tree", "-z", "HEAD", "--", *paths.values())
    tracked = set()
    for row in filter(None, records.split(b"\0")):
        header, name = row.split(b"\t", 1)
        mode, kind, _ = header.split()
        relative = name.decode("ascii")
        require(mode == b"100644" and kind == b"blob" and relative not in tracked)
        tracked.add(relative)
    require(tracked == set(paths.values()))
    return paths


def copy_provider_inputs(git, source, destination):
    """Stage only the original, candidate-tracked provider donor bytes."""
    paths = _provider_sources(git)
    destination.mkdir(mode=0o700)
    pins = {}
    for name, relative in paths.items():
        path = source / relative
        require(path.resolve(strict=True) == path)
        pins[name] = source_file(git, source, relative, copy_to=destination / name)
    return pins


def check_provider_inputs(
    git, source, destination, pins, *, owner=None, deadline_ns=None
):
    """Verify an existing private copy and its independent candidate provenance."""
    owner = os.getuid() if owner is None else owner
    budget = {} if deadline_ns is None else {"deadline_ns": deadline_ns}
    paths = _provider_sources(git)
    require(
        type(pins) is dict
        and pins.keys() == paths.keys()
        and destination.resolve(strict=True) == destination
    )
    info = destination.lstat()
    require(
        info.st_uid == owner
        and stat.S_ISDIR(info.st_mode)
        and stat.S_IMODE(info.st_mode) == 0o700
        and {path.name for path in destination.iterdir()} == paths.keys()
    )
    for name, relative in paths.items():
        digest = pins[name]
        path = destination / name
        original = source / relative
        info = path.lstat()
        require(
            type(digest) is str
            and _SHA.fullmatch(digest)
            and stat.S_ISREG(info.st_mode)
            and stat.S_IMODE(info.st_mode) == 0o400
            and info.st_uid == owner
            and original.resolve(strict=True) == original
        )
        source_file(git, source, relative, expected=digest, **budget)
        read_pin(path, maximum=_MIB, expected=digest, **budget)


def checked_json(contract, path, *, maximum=16 * 1024, expected=None, deadline_ns=None):
    budget = {} if deadline_ns is None else {"deadline_ns": deadline_ns}
    digest, data = read_pin(
        path, maximum=maximum, expected=expected, read=True, **budget
    )
    return digest, contract.load_json(data)


def security_checks(
    contract, scanner, directory, expected, scope, copies, *, viewport_versions=None
):
    """Evaluate pinned, separately provenance-reviewed scanner evidence offline."""
    digest, doc = checked_json(contract, directory / "security.json", expected=expected)
    require(
        type(doc) is dict
        and doc.keys() == {"format", "candidate", "reports", "pip_audit_exit"}
        and doc["format"] == "oc-box-studio-security-inputs-v1"
        and doc["candidate"] == scope
        and type(doc["pip_audit_exit"]) is int
        and type(doc["reports"]) is dict
        and doc["reports"].keys() == set(_SCANS)
        and len(set(doc["reports"].values())) == len(_SCANS)
        and all(_SHA.fullmatch(value) for value in doc["reports"].values())
    )
    copies.mkdir(mode=0o700)
    policy = {}
    for name in _SCANS:
        report = copies / name
        read_pin(
            directory / name,
            maximum=scanner.MAX_REPORT_BYTES,
            expected=doc["reports"][name],
            copy_to=report,
        )
        if name.endswith(".sarif"):
            blockers, _ = scanner._summarize_codeql(report)
        elif viewport_versions is not None:
            _, audited = checked_json(
                contract,
                report,
                maximum=scanner.MAX_REPORT_BYTES,
                expected=doc["reports"][name],
            )
            _, blockers = scanner.parse_python(audited, doc["pip_audit_exit"])
            for package, version in viewport_versions.items():
                require(
                    [
                        row["version"]
                        for row in audited["dependencies"]
                        if row["name"].lower() == package
                    ]
                    == [version]
                )
        else:
            _, blockers = scanner.parse_python(
                scanner._read_report(report), doc["pip_audit_exit"]
            )
        policy[name] = "passed" if blockers == 0 else "blocked"
    return {"manifest_sha256": digest, "policy": policy}


def pip_install(python, wheels, env, batch):
    command(
        [
            python,
            "-I",
            "-B",
            "-m",
            "pip",
            "--isolated",
            "install",
            "--no-index",
            "--no-deps",
            "--no-cache-dir",
            "--disable-pip-version-check",
            "--no-compile",
            *wheels,
        ],
        env,
        batch,
        seconds=100,
        quiet=True,
    )


def test_wheel_manifest(contract, path, expected):
    _, manifest = checked_json(contract, path, expected=expected)
    require(
        type(manifest) is dict
        and 4 <= len(manifest) <= 40
        and all(
            re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+-]{1,200}\.whl", name)
            and _SHA.fullmatch(value)
            for name, value in manifest.items()
        )
    )
    return manifest


def stage_test_wheels(contract, batch, directory, expected, *, retain_manifest=False):
    path = directory / "wheels.json"
    if retain_manifest:
        copy = batch / "inputs/test-wheels.json"
        read_pin(path, maximum=16 * 1024, expected=expected, copy_to=copy)
        path = copy
    manifest = test_wheel_manifest(contract, path, expected)
    wheels = batch / "test-wheels"
    wheels.mkdir(mode=0o700)
    for name, value in manifest.items():
        read_pin(
            directory / name, maximum=80 * _MIB, expected=value, copy_to=wheels / name
        )


def viewport_dependencies(contract, batch, expected):
    """Derive the exact pure-Python runtime closure from the approved offline wheels."""
    manifest = test_wheel_manifest(
        contract, batch / "inputs/test-wheels.json", expected
    )
    versions, payloads = {}, {}
    for package in contract.VIEWPORT_DEPENDENCIES:
        matches = [name for name in manifest if name.lower().startswith(package + "-")]
        require(len(matches) == 1)
        name = matches[0]
        version_tag = re.fullmatch(
            rf"{package}-([0-9]+\.[0-9]+\.[0-9]+)-(py3|py2\.py3)-none-any\.whl",
            name,
        )
        require(version_tag is not None)
        version, tag = version_tag.groups()
        versions[package] = version
        _, raw = read_pin(
            batch / "test-wheels" / name,
            maximum=8 * _MIB,
            expected=manifest[name],
            read=True,
        )
        metadata = f"{package}-{version}.dist-info"
        with zipfile.ZipFile(io.BytesIO(raw)) as wheel:
            items = wheel.infolist()
            names = {item.orig_filename for item in items}
            require(
                0 < len(items) <= 128
                and len(names) == len(items)
                and sum(item.file_size for item in items) <= 8 * _MIB
                and {f"{metadata}/{leaf}" for leaf in ("WHEEL", "METADATA", "RECORD")}
                <= names
            )
            for item in items:
                path = PurePosixPath(item.orig_filename)
                require(
                    path.as_posix() == item.orig_filename == item.filename
                    and len(path.parts) >= 2
                    and path.parts[0] in (package, metadata)
                    and ".." not in path.parts
                    and "\\" not in item.filename
                    and not item.flag_bits & 1
                    and stat.S_IFMT(item.external_attr >> 16) in (0, stat.S_IFREG)
                    and item.file_size <= _MIB
                )
                if path.parts[0] == metadata:
                    continue
                if path.name == "py.typed" or path.suffix == ".pyi":
                    continue  # These markers/stubs are not runtime imports.
                require(
                    len(item.filename) <= 200
                    and contract._VIEWPORT_PYTHON_MEMBER.fullmatch(item.filename)
                    and item.file_size > 0
                    and all(
                        f"{parent}/__init__.py" in names
                        for parent in path.parents
                        if parent.parts
                    )
                )
                payloads[item.filename] = wheel.read(item)
            wheel_headers = BytesParser().parsebytes(wheel.read(f"{metadata}/WHEEL"))
            tags = [f"{part}-none-any" for part in tag.split(".")]
            require(
                wheel_headers.get_all("Wheel-Version") == ["1.0"]
                and wheel_headers.get_all("Root-Is-Purelib") == ["true"]
                and sorted(wheel_headers.get_all("Tag", [])) == tags
            )
            headers = BytesParser().parsebytes(wheel.read(f"{metadata}/METADATA"))
            # Some universal wcwidth wheels declare the pre-Python-3.2
            # backport. The installed v2 fixture cannot run on that Python.
            requirements = (
                (["wcwidth"],)
                if package == "pyte"
                else (
                    [],
                    ['backports.functools-lru-cache >=1.2.1 ; python_version < "3.2"'],
                )
            )
            require(
                headers.get_all("Name") == [package]
                and headers.get_all("Version") == [version]
                and headers.get_all("Requires-Dist", []) in requirements
                and f"{package}/__init__.py" in payloads
            )
    pins = {name: hashlib.sha256(data).hexdigest() for name, data in payloads.items()}
    return versions, payloads, pins


def source_test_python(
    contract,
    interpreter,
    env,
    batch,
    directory,
    expected,
    *,
    staged=False,
    app_wheel=None,
):
    if not staged:
        stage_test_wheels(contract, batch, directory, expected)
    test_venv = batch / "source-checks"
    command(
        [interpreter, "-I", "-B", "-m", "venv", test_venv],
        env,
        batch,
        seconds=100,
        quiet=True,
    )
    python = test_venv / "bin/python"
    wheels = sorted((batch / "test-wheels").iterdir())
    if app_wheel is not None:
        # Discovery uses checkout sources, but clean Python subprocesses
        # also need the exact noneditable package in this test environment.
        wheels.append(app_wheel)
    pip_install(python, wheels, env, batch)
    command(
        [python, "-I", "-B", "-m", "pip", "--isolated", "check"], env, batch, quiet=True
    )
    return python


@contextmanager
def source_probe_environment(env, *, workspace_v2):
    if not workspace_v2:
        yield env
        return
    # Keep both the synthetic Unix addresses and full flat-install review
    # within their fixed bounds, independent of the disk-backed batch path.
    with tempfile.TemporaryDirectory(prefix="", dir="/tmp") as scratch:
        yield {**env, "TMPDIR": scratch}


_UNIT = """
import importlib.util
import json
import os
import sys
import unittest

root = sys.argv[1]
sys.path[:0] = [root + "/src", root]
for name in ("cryptography", "pyte", "textual", "PIL"):
    spec = importlib.util.find_spec(name)
    if not spec or not spec.origin or not spec.origin.startswith(sys.prefix + "/"):
        raise SystemExit(1)
# Run all discovered cases without serializing tracebacks or test output.
with open(os.devnull, "w") as private:
    preserved = os.dup(1)
    os.dup2(private.fileno(), 1)
    case = unittest.defaultTestLoader.discover(root + "/tests")
    result = unittest.TextTestRunner(stream=private).run(case)
    record = {"ran": result.testsRun, "skipped": len(result.skipped)}
    if not result.wasSuccessful() or record["ran"] == record["skipped"]:
        raise SystemExit(1)
    os.write(preserved, json.dumps(record).encode())
    os.close(preserved)
"""

_NATIVE_TESTS = {
    "native-studio-resident": "tests/smoke_web_studio_guest_stock_supervisor.py",
    "native-studio-transcript": "tests/smoke_web_studio_guest_read.py",
    "native-studio-history": "tests/smoke_web_studio_guest_live_history.py",
    "native-stopped-history": "tests/smoke_history_source_v24.py",
}


def run_script(
    python, source, script, pycache, env, *args, seconds=120, source_imports=False
):
    # -I drops the script path. Restore just its tracked directory for
    # sibling imports and, for v2 native smoke checks, the tracked package.
    imports = "str(pathlib.Path(script).parent)"
    if source_imports:
        imports = f"{str(source / 'src')!r},{imports}"
    code = (
        "import pathlib,runpy,sys;"
        "script=sys.argv[1];sys.argv=sys.argv[1:];"
        f"sys.path[:0]=[{imports}];"
        "runpy.run_path(script,run_name='__main__')"
    )
    command(
        [
            python,
            "-I",
            "-B",
            "-X",
            f"pycache_prefix={pycache}",
            "-c",
            code,
            source / script,
            *args,
        ],
        env,
        source,
        seconds=seconds,
        quiet=True,
    )


def exercise_once(interpreter, argv, env, batch):
    """Supervise one exact child. Never kill its owner or manufacture cleanup."""
    child = subprocess.Popen(
        [interpreter, "-I", "-S", "-B", *argv],
        env=env,
        cwd=batch,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    try:
        return child.wait(timeout=_RUN_SECONDS), False
    except (subprocess.TimeoutExpired, KeyboardInterrupt):
        # Send one request to the exact direct child, not its process group.
        # The exercise still owns its PTY and all admitted operations.
        child.send_signal(signal.SIGINT)
        try:
            return child.wait(timeout=_CANCEL_SECONDS), True
        except (subprocess.TimeoutExpired, KeyboardInterrupt):
            return None, True


class GuestCase(NamedTuple):
    name: str
    uid: int
    gid: int
    runner_argv: tuple[str, ...]
    exercise_argv: tuple[str, ...]
    admission_sha256: str
    launcher_sha256: str
    store_sha256: str


class GuestCaseBatch(NamedTuple):
    """Prepared deployments held by the live privileged guest supervisor.

    The supervisor supplies the original command options and the independently
    verified installations. A case has the same options and artifact paths,
    except for the private work parent in its own account. A legacy
    non-root runner invocation is not a deployment.
    """

    runner: Path
    worker_sha256: str
    interpreter_sha256: str
    runner_argv: tuple[str, ...]
    cases: tuple[GuestCase, ...]
    recheck: object
    boot: bytes


@dataclass(frozen=True, repr=False, slots=True)
class ConversionApprovalInput:
    """Private embedding only; the digest comes from the guest authority."""

    record_fd: int
    expected_sha256: str
    namespace_fds: tuple
    sdk_fd: int


class XorgActorControl(NamedTuple):
    """The root monitor's actor-side socket prepared for one browser case."""

    control: socket.socket
    supervisor_pid: int


def _check_xorg_actor_endpoints(endpoints, *, browsers=_BROWSERS):
    if endpoints is None:
        return
    require(type(endpoints) is dict and endpoints.keys() == set(browsers))
    identities = set()
    for endpoint in endpoints.values():
        require(
            type(endpoint) is XorgActorControl
            and type(endpoint.control) is socket.socket
        )
        info = os.fstat(endpoint.control.fileno())
        identities.add((info.st_dev, info.st_ino))
    require(len(identities) == len(browsers))


@dataclass(frozen=True, repr=False, slots=True)
class _CaseExerciseContext:
    runner: Path
    runner_sha256: str
    runner_commit: str
    parent_pid: int
    runner_argv: tuple
    runner_options: dict
    admission_sha256: str
    launcher_sha256: str
    boot: bytes
    store_root: Path | None
    store_sha256: str
    source_commit: str
    _capture_loan: object
    _case_name: str
    _descriptor_cleanup: ExitStack
    _actor_loan: object = None
    _operator_loan: object = None
    _source_inputs: object = None
    _case_binding: object = None
    _deadline: float = 0
    _approval_loan: object = None

    def check_conversion_placement(self):
        require(
            self._case_name == _APPROVAL_CASE
            and self._approval_loan is not None
            and self._approval_loan.role == "exercise"
            and os.getppid() == self.parent_pid
        )
        return self._approval_loan.check()

    def take_conversion_placement(self):
        require(self.check_conversion_placement() is True)
        return self._approval_loan.take_exercise()

    def take_original_capture(self):
        """Take the root receiver exactly once; the caller must consume it."""
        return self._take_browser_socket(self._capture_loan)

    def take_xorg_actor(self):
        """Construct the sealed fixture's actor broker from the exact case loan."""
        try:
            with ExitStack() as files:
                wire = self._take_browser_socket(self._actor_loan, cleanup=files)
                action = self._adopt_xorg_actor(
                    wire, self._actor_loan._supervisor, files
                )
                self._descriptor_cleanup.enter_context(files.pop_all())
                return action
        except (AttributeError, OSError, ValueError, struct.error):
            raise Refused("case-xorg-actor-loan-unverified") from None

    def take_studio_operator(self, *, owner_role="primary", slot="primary-pair"):
        """Consume the original supervisor's private initial workflow endpoint."""
        try:
            loan, case, inputs = (
                self._operator_loan,
                self._case_binding,
                self._source_inputs,
            )
            module = sys.modules.get(_EXERCISE_OPERATOR)
            require(
                type(module) is ModuleType
                and loan is not None
                and case is not None
                and inputs is not None
                and (owner_role, slot)
                in (("primary", "primary-pair"), ("earlier", "earlier-workflow"))
                and case.name == self._case_name
                and case.admission_sha256 == self.admission_sha256
                and case.launcher_sha256 == self.launcher_sha256
                and case.store_sha256 == self.store_sha256
                and os.getppid() == self.parent_pid
            )
            scope = module.CaseScope(
                case.name,
                owner_role,
                case.uid,
                case.gid,
                self.boot,
                case.admission_sha256,
                inputs.exercise_sha256,
                case.launcher_sha256,
                case.store_sha256,
                slot=slot,
            )
            channel = module.ExerciseOperator(
                loan._take(case.name), scope, deadline=self._deadline
            )
            return self._descriptor_cleanup.enter_context(channel)
        except (AttributeError, OSError, ValueError, struct.error):
            raise Refused("case-studio-operator-loan-unverified") from None

    def take_studio_earlier(self, primary, workspace, *, deadline):
        """Take pre-primary retired-earlier-owner sockets for ManagerPrimaryPlanV3."""
        try:
            module = sys.modules.get(_EXERCISE_OPERATOR)
            case = self._case_binding
            require(
                type(module) is ModuleType
                and type(primary) is module.ExerciseOperator
                and case.name == self._case_name
                and self._case_name in _BROWSERS
                and primary._scope.slot == "primary-pair"
                and primary._scope.admission_sha256
                == case.admission_sha256
                == self.admission_sha256
                and primary._scope.store_sha256
                == self.store_sha256
                == case.store_sha256
                and primary._scope.exercise_sha256
                == self._source_inputs.exercise_sha256
                and primary._scope.launcher_sha256
                == case.launcher_sha256
                == self.launcher_sha256
                and primary._scope.boot == self.boot
                and (primary._scope.uid, primary._scope.gid) == (case.uid, case.gid)
                and primary._supervisor == self._operator_loan._supervisor
                and self._operator_loan._fd is None
                and os.getppid() == self.parent_pid
                and monotonic() < deadline <= self._deadline
            )
            owner = primary._supervisor
            files = self._descriptor_cleanup.enter_context(ExitStack())
            try:
                actor_wire, operator_wire = primary.take_earlier_sockets(
                    workspace, deadline=deadline, into=files
                )
                stamp = lambda wire: os.fstat(wire.fileno())
                require(
                    not os.path.samestat(stamp(actor_wire), stamp(operator_wire))
                    and all(
                        wire.family == socket.AF_UNIX
                        and wire.type == socket.SOCK_SEQPACKET
                        and not wire.get_inheritable()
                        and wire.getsockname() == wire.getpeername() == ""
                        and wire.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                        == struct.pack("=iII", owner, 0, 0)
                        for wire in (actor_wire, operator_wire)
                    )
                )
                actor = self._adopt_xorg_actor(
                    actor_wire,
                    owner,
                    files,
                    owner_role="earlier",
                    defer_interrupt=module._defer_sigint,
                )
                scope = module.CaseScope(
                    case.name,
                    "earlier",
                    case.uid,
                    case.gid,
                    self.boot,
                    self.admission_sha256,
                    self._source_inputs.exercise_sha256,
                    self.launcher_sha256,
                    self.store_sha256,
                    slot="earlier-workflow",
                )
                operator = module.ExerciseOperator.borrow(
                    operator_wire,
                    scope,
                    deadline=deadline,
                    into=files,
                )
                return actor, operator
            except BaseException:
                with module._defer_sigint():
                    files.close()
                raise
        except (AttributeError, OSError, ValueError, struct.error):
            raise Refused("case-studio-repeat-loan-unverified") from None

    def take_studio_followup(self, prior, workspace, *, owner_role, slot, deadline):
        """Take fresh chained workflow sockets after the prior owner's verified stop."""
        try:
            module = sys.modules.get(_EXERCISE_OPERATOR)
            case = self._case_binding
            require(
                type(module) is ModuleType
                and type(prior) is module.ExerciseOperator
                and case.name == self._case_name
                and self._case_name in _BROWSERS
                and (owner_role != "repeat" or self._case_name == "brave")
                and prior._scope.admission_sha256
                == case.admission_sha256
                == self.admission_sha256
                and prior._scope.store_sha256 == self.store_sha256 == case.store_sha256
                and prior._scope.exercise_sha256 == self._source_inputs.exercise_sha256
                and prior._scope.launcher_sha256
                == case.launcher_sha256
                == self.launcher_sha256
                and prior._scope.boot == self.boot
                and (prior._scope.uid, prior._scope.gid) == (case.uid, case.gid)
                and prior._supervisor == self._operator_loan._supervisor
                and self._operator_loan._fd is None
                and os.getppid() == self.parent_pid
                and monotonic() < deadline <= self._deadline
            )
            owner = prior._supervisor
            files = self._descriptor_cleanup.enter_context(ExitStack())
            try:
                actor_wire, operator_wire = prior.take_repeat_sockets(
                    workspace, deadline=deadline, into=files
                )
                stamp = lambda wire: os.fstat(wire.fileno())
                require(
                    not os.path.samestat(stamp(actor_wire), stamp(operator_wire))
                    and all(
                        wire.family == socket.AF_UNIX
                        and wire.type == socket.SOCK_SEQPACKET
                        and not wire.get_inheritable()
                        and wire.getsockname() == wire.getpeername() == ""
                        and wire.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                        == struct.pack("=iII", owner, 0, 0)
                        for wire in (actor_wire, operator_wire)
                    )
                )
                actor = self._adopt_xorg_actor(
                    actor_wire,
                    owner,
                    files,
                    owner_role=owner_role,
                    defer_interrupt=module._defer_sigint,
                )
                scope = module.CaseScope(
                    case.name,
                    owner_role,
                    case.uid,
                    case.gid,
                    self.boot,
                    self.admission_sha256,
                    self._source_inputs.exercise_sha256,
                    self.launcher_sha256,
                    self.store_sha256,
                    slot=slot,
                )
                operator = module.ExerciseOperator.borrow(
                    operator_wire,
                    scope,
                    deadline=deadline,
                    into=files,
                )
                return actor, operator
            except BaseException:
                with module._defer_sigint():
                    files.close()
                raise
        except (AttributeError, OSError, ValueError, struct.error):
            raise Refused("case-studio-repeat-loan-unverified") from None

    def take_studio_repeat(self, primary, workspace, *, deadline):
        """Take fresh Brave repeat sockets after the original owner's verified stop."""
        try:
            module = sys.modules.get(_EXERCISE_OPERATOR)
            case = self._case_binding
            require(
                type(module) is ModuleType
                and type(primary) is module.ExerciseOperator
                and self._case_name == "brave"
                and case.name == self._case_name
                and primary._scope.slot == "primary-pair"
                and primary._scope.admission_sha256
                == case.admission_sha256
                == self.admission_sha256
                and primary._scope.store_sha256
                == self.store_sha256
                == case.store_sha256
                and primary._scope.exercise_sha256
                == self._source_inputs.exercise_sha256
                and primary._scope.launcher_sha256
                == case.launcher_sha256
                == self.launcher_sha256
                and primary._scope.boot == self.boot
                and (primary._scope.uid, primary._scope.gid) == (case.uid, case.gid)
                and primary._supervisor == self._operator_loan._supervisor
                and self._operator_loan._fd is None
                and os.getppid() == self.parent_pid
                and monotonic() < deadline <= self._deadline
            )
            owner = primary._supervisor
            # Register the same stack with the case before receive. It is
            # closed locally on refusal and stays active on success.
            files = self._descriptor_cleanup.enter_context(ExitStack())
            try:
                actor_wire, operator_wire = primary.take_repeat_sockets(
                    workspace, deadline=deadline, into=files
                )
                stamp = lambda wire: os.fstat(wire.fileno())
                require(
                    not os.path.samestat(stamp(actor_wire), stamp(operator_wire))
                    and all(
                        wire.family == socket.AF_UNIX
                        and wire.type == socket.SOCK_SEQPACKET
                        and not wire.get_inheritable()
                        and wire.getsockname() == wire.getpeername() == ""
                        and wire.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                        == struct.pack("=iII", owner, 0, 0)
                        for wire in (actor_wire, operator_wire)
                    )
                )
                actor = self._adopt_xorg_actor(
                    actor_wire,
                    owner,
                    files,
                    owner_role="repeat",
                    defer_interrupt=module._defer_sigint,
                )
                scope = module.CaseScope(
                    case.name,
                    "repeat",
                    case.uid,
                    case.gid,
                    self.boot,
                    self.admission_sha256,
                    self._source_inputs.exercise_sha256,
                    self.launcher_sha256,
                    self.store_sha256,
                    slot="repeat-workflow",
                )
                operator = module.ExerciseOperator.borrow(
                    operator_wire,
                    scope,
                    deadline=deadline,
                    into=files,
                )
                return actor, operator
            except BaseException:
                with module._defer_sigint():
                    files.close()
                raise
        except (AttributeError, OSError, ValueError, struct.error):
            raise Refused("case-studio-repeat-loan-unverified") from None

    def _adopt_xorg_actor(
        self, wire, pid, files, *, owner_role="primary", defer_interrupt=nullcontext
    ):
        require(self._source_inputs is not None and self._case_binding is not None)
        broker = sys.modules.get(_EXERCISE_XORG_BROKER)
        require(type(broker) is ModuleType)
        inputs = broker.BatchInputs(
            **{
                key: getattr(self._source_inputs, key)
                for key in broker.BatchInputs.__dataclass_fields__
            }
        )
        case = broker.CaseBinding(
            **{
                key: getattr(self._case_binding, key)
                for key in broker.CaseBinding.__dataclass_fields__
            }
        )
        require(
            case.name == self._case_name
            and case.admission_sha256 == self.admission_sha256
        )
        with defer_interrupt():
            (pidfd,) = struct.unpack(
                "=i",
                wire.getsockopt(
                    socket.SOL_SOCKET, _SO_PEERPIDFD, struct.calcsize("=i")
                ),
            )
            files.callback(os.close, pidfd)
        watch = select.poll()
        watch.register(pidfd, select.POLLIN)
        with open(f"/proc/self/fdinfo/{pidfd}", "rb") as info:
            raw = info.read(513)
        require(
            pidfd >= 3
            and not os.get_inheritable(pidfd)
            and not watch.poll(0)
            and len(raw) <= 512
            and raw.splitlines().count(f"Pid:\t{pid}".encode()) == 1
            and raw.splitlines().count(f"NSpid:\t{pid}".encode()) == 1
        )
        action = broker.ActorActionBroker(
            wire,
            inputs=inputs,
            case=case,
            boot=self.boot,
            supervisor_pid=pid,
            supervisor_pidfd=pidfd,
            deadline=int(self._deadline * 1e9),
            owner_role=owner_role,
        )
        files.callback(action.close)
        return action

    def _take_browser_socket(self, loan, *, cleanup=None):
        require(
            loan is not None
            and self._case_name in _BROWSERS
            and os.getppid() == self.parent_pid
        )
        fd = loan._take(self._case_name)
        try:
            wire = socket.socket(fileno=fd)
        except BaseException:
            os.close(fd)
            raise
        return (self._descriptor_cleanup if cleanup is None else cleanup).enter_context(
            wire
        )


def _guest_root_path(path, *, directory=False):
    require(path.is_absolute() and path.resolve(strict=True) == path)
    for part in (path, *path.parents):
        info = part.lstat()
        require(
            info.st_uid == 0
            and not info.st_mode & 0o7022
            and (
                stat.S_ISDIR(info.st_mode)
                if part != path or directory
                else stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            )
        )
    return path


def _require_guest(*, supervisor, approval=None):
    require(
        sys.platform == "linux"
        and os.uname().machine == "x86_64"
        and sys.flags.isolated
        and sys.flags.no_site
        and sys.dont_write_bytecode
        and os.getuid() == os.geteuid()
        and os.getgid() == os.getegid()
        and (os.getuid() == 0) is supervisor
        and not (supervisor and os.getgid() != 0)
        and os.environ.get("OC_BOX_CONTAINER") != "1"
        and "container" not in os.environ
        and not any(os.path.lexists(p) for p in ("/.dockerenv", "/run/.containerenv"))
    )
    if approval is None:
        require([name for _, name in socket.if_nameindex()] == ["lo"])
    else:
        require(not supervisor and approval.check() is True)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        flags = fcntl.ioctl(probe, 0x8913, struct.pack("16s24x", b"lo"))
        require(struct.unpack_from("H", flags, 16)[0] & 1)
    for mode, expected in (("--container", 1), ("--vm", 0)):
        status = subprocess.run(
            ["/usr/bin/systemd-detect-virt", mode, "--quiet"],
            cwd="/",
            env=_ENV,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
            check=False,
        )
        require(status.returncode == expected)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def _case_options(argv, *, switches=()):
    require(len(argv) <= 96 and all(type(arg) is str for arg in argv))
    options = {}
    args = iter(argv)
    for key in args:
        require(re.fullmatch(r"--[a-z][a-z0-9-]*", key) and key not in options)
        options[key] = True if key in switches else next(args)
    return options


def _stock_case_identity(coordination, case, boot):
    """Independently bind the stock account, current boot and six directories."""
    if case.name not in _BROWSERS:
        return None
    account = pwd.getpwnam("studio-" + case.name)
    home = _STOCK_HOMES / account.pw_name
    runtime = Path("/run/user") / str(case.uid)
    graph = home / ".local/share/containers/storage"
    require(
        (account.pw_uid, account.pw_gid, account.pw_dir)
        == (case.uid, case.gid, str(home))
    )
    _guest_root_path(_STOCK_HOMES, directory=True)
    return _case_store_identity(
        coordination,
        case,
        boot,
        (
            home,
            runtime,
            graph,
            runtime / "containers",
            graph / "volumes",
            runtime / "libpod/tmp",
        ),
        runtime / "libpod/tmp/alive",
        b"studio-stock-store-v1\0",
    )


def _case_mount(path):
    fd = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        with open(f"/proc/self/fdinfo/{fd}", "rb") as stream:
            data = stream.read(4097)
        matches = re.findall(rb"^mnt_id:\s*([1-9][0-9]{0,19})$", data, re.MULTILINE)
        require(len(data) <= 4096 and len(matches) == 1)
        info = os.fstat(fd)
        require(os.path.samestat(info, path.lstat()))
        return info, int(matches[0])
    finally:
        os.close(fd)


def _case_store_identity(
    coordination,
    case,
    boot,
    paths,
    marker,
    domain,
    *,
    initializing=False,
    deadline_ns=None,
):
    budget = {} if deadline_ns is None else {"deadline_ns": deadline_ns}
    directories = []
    for path in paths:
        _approval_remaining(deadline_ns)
        info, mount = _case_mount(path)
        require(
            path.resolve(strict=True) == path
            and stat.S_ISDIR(info.st_mode)
            and info.st_uid == case.uid
            and not info.st_mode & 0o7022
        )
        if domain == b"studio-conversion-store-v2\0":
            require(not info.st_mode & 0o7077)
        directories.append((str(path), (info.st_dev, info.st_ino, mount)))
    if domain == b"studio-stock-store-v1\0":
        stamps = [stamp for _, stamp in directories]
        require(stamps[0][::2] == stamps[2][::2] == stamps[4][::2])
        require(stamps[1][::2] == stamps[3][::2] == stamps[5][::2])
    else:
        require(len({(stamp[0], stamp[2]) for _, stamp in directories}) == 1)
    if initializing:
        require(not os.path.lexists(marker))
    else:
        info, mount = _case_mount(marker)
        require(info.st_uid == case.uid and mount == directories[-1][1][2])
        _, value = read_pin(marker, maximum=64, read=True, **budget)
        require(value == boot)
    coordination._require_current_boot(boot)
    identity = coordination._StockIdentity(
        boot, tuple(sorted(stamp[:2] for _, stamp in directories))
    )
    hashed = (
        [(path, stamp[:2]) for path, stamp in directories]
        if domain == b"studio-conversion-store-v2\0"
        else directories
    )
    digest = hashlib.sha256(
        domain + boot + json.dumps(hashed, separators=(",", ":")).encode("ascii")
    ).hexdigest()
    _approval_remaining(deadline_ns)
    return identity, digest


def _conversion_case_identity(
    coordination,
    case,
    boot,
    root,
    *,
    initializing=False,
    deadline_ns=None,
):
    require(case.name in ("conversion-decline", "conversion-approve"))
    require(deadline_ns is None or case.name == _APPROVAL_CASE)
    _approval_remaining(deadline_ns)
    require(root.is_absolute() and root.name == _CONVERSION_STORE)
    require(root.resolve(strict=True) == root and root.is_dir())
    if initializing:
        expected = {Path(relative) for relative in _CONVERSION_DIRS}
        expected.update(parent for path in tuple(expected) for parent in path.parents)
        expected.remove(Path("."))
        for path in root.rglob("*"):
            _approval_remaining(deadline_ns)
            relative = path.relative_to(root)
            require(relative in expected)
            expected.remove(relative)
        require(not expected)
    paths = (root, *(root / path for path in _CONVERSION_DIRS))
    return _case_store_identity(
        coordination,
        case,
        boot,
        paths,
        root / "podman-tmp/alive",
        b"studio-conversion-store-v2\0",
        initializing=initializing,
        **({} if deadline_ns is None else {"deadline_ns": deadline_ns}),
    )


def _check_guest_case(
    case, runner, expected_runner_sha256, worker_sha256, contract, *, deadline_ns=None
):
    """Reopen only the original reviewed options and canonical private copies."""
    require(deadline_ns is None or case.name == _APPROVAL_CASE)
    budget = {} if deadline_ns is None else {"deadline_ns": deadline_ns}
    _approval_remaining(deadline_ns)
    options = _case_options(case.runner_argv, switches=_CASE_SWITCHES)
    args = _case_options(case.exercise_argv[1:])
    require(
        all(options.get(switch) is True for switch in _CASE_SWITCHES[:2])
        and args.keys()
        == {
            "--source",
            "--expect-commit",
            "--runner",
            "--batch",
            "--admission",
            "--fixture-dir",
            "--oc-box",
            "--opencode-v2",
            "--image-archive",
            "--preflight-image-archive",
            "--podman",
            "--brave",
            "--firefox",
        }
    )
    source, batch, launcher, receipt = (
        Path(args[key]) for key in ("--source", "--batch", "--oc-box", "--admission")
    )
    inputs, dist = batch / "inputs", batch / "dist"
    require(
        Path(args["--runner"]) == runner
        and Path(options["--source"]) == source
        and options["--expect-commit"] == args["--expect-commit"]
        and batch.parent == Path(options["--work-dir"])
        and re.fullmatch(r"studio-external-[a-z0-9_]{8}", batch.name)
        and not any(c in str(batch) for c in " \t,:\\\n\r")
        and not any(
            checkout.is_relative_to(batch.parent)
            or batch.parent.is_relative_to(checkout)
            for checkout in (runner, source)
        )
        and runner != source
        and not runner.is_relative_to(source)
        and not source.is_relative_to(runner)
        and receipt == batch / "admission.json"
        and launcher == batch / "installation/bin/oc-box"
        and Path(case.exercise_argv[0]) == inputs / "exercise.py"
        and Path(args["--fixture-dir"]) == inputs / "live-fixtures"
        and Path(args["--opencode-v2"]) == inputs / "opencode"
        and Path(args["--image-archive"]) == inputs / "image.archive"
        and Path(args["--preflight-image-archive"])
        == inputs / "preflight-image.archive"
        and all(args["--" + name] == options["--" + name] for name in _BROWSERS)
    )

    for path in (
        batch.parent,
        batch,
        inputs,
        dist,
        launcher.parent,
        batch / "home",
        inputs / "live-fixtures",
        inputs / "provider-fixtures",
    ):
        _approval_remaining(deadline_ns)
        info = path.lstat()
        require(
            path.resolve(strict=True) == path
            and stat.S_ISDIR(info.st_mode)
            and info.st_uid == case.uid
            and not info.st_mode & 0o7077
        )
    _, handoff = read_pin(
        receipt,
        maximum=_ADMISSION_MAX,
        expected=case.admission_sha256,
        read=True,
        **budget,
    )
    require(receipt.lstat().st_uid == case.uid)
    admission = contract.load_json(handoff)
    profile = (
        admission.get("profile", contract.WORKSPACE_ONLY_V2_PROFILE)
        if type(admission) is dict
        else None
    )
    require(profile in contract.WORKSPACE_ONLY_V2_PROFILES)
    active_browsers = contract.profile_browsers(profile)
    contract.require_workspace_only_handoff(admission, profile=profile)
    require(
        admission["source"]["commit"] == args["--expect-commit"]
        and admission["source"]["release_channel"] == options["--expect-channel"]
        and admission["runner"]["commit"] == options["--expect-runner-commit"]
        and admission["runner"]["sha256"]["tools/run_studio_external_acceptance.py"]
        == expected_runner_sha256
        and admission["launcher_sha256"] == case.launcher_sha256
        and admission.get(contract.OPERATOR_ORIGINAL_POLICY, False)
        is options.get("--allow-operator-original-send", False)
    )
    runner_git = clean_git(
        runner, options["--expect-runner-commit"], trusted_guest_checkout=True, **budget
    )
    source_file(
        runner_git,
        runner,
        "tools/run_studio_external_acceptance.py",
        expected=expected_runner_sha256,
        **budget,
    )
    source_file(runner_git, runner, _CASE_WORKER, expected=worker_sha256, **budget)
    source_git = clean_git(
        source, args["--expect-commit"], trusted_guest_checkout=True, **budget
    )
    require(source_profile(source_git, contract) == profile)
    for pin, option in (
        ("exercise_sha256", "exercise"),
        ("manager_oracle_sha256", "manager-oracle"),
        ("image_archive_sha256", "image"),
        ("preflight_image_archive_sha256", "preflight-image"),
        ("wheel_sha256", "wheel"),
        ("sdist_sha256", "sdist"),
        ("test_deps_sha256", "test-deps"),
        ("security_sha256", "security"),
    ):
        require(admission[pin] == options["--expect-" + option + "-sha256"])
    public = admission["source"]["version"].split("+", 1)[0]
    wheel = dist / f"oc_box-{public}-py3-none-any.whl"
    sdist = dist / f"oc_box-{public}.tar.gz"
    for path, digest, maximum in (
        (launcher, case.launcher_sha256, 8192),
        (receipt, case.admission_sha256, _ADMISSION_MAX),
        (wheel, admission["wheel_sha256"], 48 * _MIB),
        (sdist, admission["sdist_sha256"], 64 * _MIB),
        (Path(args["--opencode-v2"]), admission["native_sha256"], 512 * _MIB),
        (Path(args["--image-archive"]), admission["image_archive_sha256"], _IMAGE_MAX),
        (
            Path(args["--preflight-image-archive"]),
            admission["preflight_image_archive_sha256"],
            _IMAGE_MAX,
        ),
    ):
        _approval_remaining(deadline_ns)
        require(path.lstat().st_uid == case.uid and not path.lstat().st_mode & 0o077)
        read_pin(path, maximum=maximum, expected=digest, **budget)
    # Original external paths remain part of the launch; never switch to
    # an environment-selected or newly supplied archive/artifact.
    for option, pin, maximum in (
        ("wheel", "wheel_sha256", 48 * _MIB),
        ("sdist", "sdist_sha256", 64 * _MIB),
        ("opencode-v2", "native_sha256", 512 * _MIB),
        ("image-archive", "image_archive_sha256", _IMAGE_MAX),
        ("preflight-image-archive", "preflight_image_archive_sha256", _IMAGE_MAX),
    ):
        path = Path(options["--" + option])
        _approval_remaining(deadline_ns)
        require(path.is_absolute() and path.resolve(strict=True) == path)
        read_pin(path, maximum=maximum, expected=admission[pin], **budget)
    for name in active_browsers:
        pin = admission["browsers"][name]["executable_sha256"]
        require(pin == options[f"--expect-{name}-sha256"])
        system_elf(Path(args["--" + name]), pin, **budget)
    require(Path(args["--podman"]) == Path("/usr/bin/podman"))
    system_elf(Path(args["--podman"]), admission["podman_executable_sha256"], **budget)
    source_file(
        source_git, source, _EXERCISE, expected=admission["exercise_sha256"], **budget
    )
    _ordered_exercise_source(
        Path(case.exercise_argv[0]), admission["exercise_sha256"], **budget
    )
    _approval_remaining(deadline_ns)
    return handoff, admission, batch


def _case_environment(case, batch):
    account = pwd.getpwuid(case.uid)
    require(account.pw_gid == case.gid)
    home = batch / "home"
    return {
        **_ENV,
        "HOME": str(home),
        "TMPDIR": str(batch),
        "PIP_CONFIG_FILE": "/dev/null",
        "PYTHONDONTWRITEBYTECODE": "1",
        "USER": account.pw_name,
        "LOGNAME": account.pw_name,
        **{
            f"XDG_{key}_HOME": str(home / key.lower())
            for key in ("CONFIG", "DATA", "CACHE", "STATE")
        },
    }


def _case_interpreter(expected, *, deadline_ns=None):
    budget = {} if deadline_ns is None else {"deadline_ns": deadline_ns}
    path = _guest_root_path(Path(sys.executable).resolve(strict=True))
    require(Path("/proc/self/exe").resolve(strict=True) == path)
    system_elf(path, expected, **budget)
    return path


@contextmanager
def _capture_modules(source, commit, pins, *, browser=False):
    """Load only the candidate-pinned capture package in the root supervisor."""
    git = clean_git(source, commit, trusted_guest_checkout=True)
    package = "_studio_ordered_capture_fixture"
    imports = _CAPTURE_IMPORTS + (_BROWSER_IMPORTS if browser else ())
    names = (package, *(package + "." + name for name in imports))
    require(not any(name in sys.modules for name in names))
    parent = ModuleType(package)
    parent.__package__ = package
    parent.__path__ = []
    sys.modules[package] = parent
    try:
        for name, qualified in zip(imports, names[1:], strict=True):
            leaf = name + ".py"
            relative = f"{_FIXTURES}/{leaf}"
            path = _guest_root_path(source / relative)
            _, data = read_pin(path, maximum=_MIB, expected=pins[leaf], read=True)
            require(data == git("show", f"HEAD:{relative}"))
            module = ModuleType(qualified)
            module.__file__ = str(path)
            module.__package__ = package
            sys.modules[qualified] = module
            exec(compile(data, str(path), "exec"), module.__dict__)
            setattr(parent, name, module)
        yield parent if browser else sys.modules[package + "." + _CAPTURE_MODULE]
    finally:
        for name in reversed(names):
            sys.modules.pop(name, None)


@contextmanager
def _approval_modules(source, commit, pins, *, deadline_ns):
    """Load approval code from exact root Git bytes, with no checkout on sys.path."""
    fixture = "_studio_ordered_conversion_fixture"
    roots = {"oc_box": "src/oc_box", fixture: _FIXTURES}
    donors = {Path(leaf).stem: leaf for leaf in _PROVIDER_DONORS}
    require(
        not any(
            name == package or name.startswith(package + ".")
            for name in sys.modules
            for package in (*roots, *donors)
        )
    )
    git = clean_git(
        source, commit, trusted_guest_checkout=True, deadline_ns=deadline_ns
    )

    class Loader:
        def __init__(self):
            self.loaded = []

        def find_spec(self, name, _path=None, _target=None):
            if name in donors:
                return spec_from_loader(name, self, is_package=False)
            root, _, child = name.partition(".")
            if root not in roots:
                return None
            require(not child or re.fullmatch(r"[_a-zA-Z0-9]+", child))
            return spec_from_loader(name, self, is_package=not child)

        def create_module(self, _spec):
            return None

        def exec_module(self, module):
            name = module.__name__
            self.loaded.append(name)
            require(len(self.loaded) <= 256)
            if name in donors:
                leaf = donors[name]
                relative = "tests/" + leaf
                expected = None
            else:
                root, _, member = name.partition(".")
                if root == fixture and not member:
                    return
                leaf = (member or "__init__") + ".py"
                relative = roots[root] + "/" + leaf
                expected = pins[leaf] if root == fixture else None
            path = _guest_root_path(source / relative)
            _, code = read_pin(
                path,
                maximum=_MIB,
                expected=expected,
                read=True,
                deadline_ns=deadline_ns,
            )
            require(code == git("show", "HEAD:" + relative))
            module.__file__ = str(path)
            exec(compile(code, str(path), "exec"), module.__dict__)

    loader = Loader()
    sys.meta_path.insert(0, loader)
    try:
        yield __import__(fixture + ".conversion_deployment", fromlist=("_",))
    finally:
        sys.meta_path.remove(loader)
        for name in reversed(loader.loaded):
            sys.modules.pop(name, None)


def _dispatch_conversion_approval(
    invocation,
    case,
    batch,
    deadline,
    *,
    deployment,
    bound,
    interpreter,
    worker,
    runner_path,
    runner_sha,
    worker_sha,
    receive,
    recheck,
):
    require(case.name == _APPROVAL_CASE)
    binding = deployment.supervisor.CaseIdentity(
        bound.topology.boot,
        case.admission_sha256,
        case.launcher_sha256,
        case.store_sha256,
        case.uid,
        case.gid,
        bound.measurements.warm_sdk,
    )
    common = (
        *_case_child_words(
            case,
            deadline,
            invocation.boot,
            worker_sha,
            runner_sha,
            invocation.interpreter_sha256,
        ),
        "--",
        *case.runner_argv,
        "--",
        *case.exercise_argv,
    )
    plan = deployment.carrier.OrderedPlan(
        interpreter,
        worker,
        runner_path,
        runner_sha,
        case.runner_argv,
        case.exercise_argv,
        common,
        batch,
        _case_environment(case, batch),
    )

    def reviewed_guest(*, deadline_ns):
        require(type(deadline_ns) is int and deadline_ns == bound.deadline_ns)
        _approval_remaining(deadline_ns)
        recheck(deadline_ns=deadline_ns, initializing=not exchanged)
        _approval_remaining(deadline_ns)
        return True

    exchanged = False

    def dispatch(spawn, cutoff_ns):
        nonlocal exchanged
        require(type(cutoff_ns) is int and cutoff_ns == bound.deadline_ns)
        _approval_remaining(cutoff_ns)
        result = receive(spawn, cutoff_ns)
        exchanged = True
        return result

    return deployment.run(
        batch=batch,
        identity=binding,
        approved=bound,
        reviewed_guest=reviewed_guest,
        plan=plan,
        dispatch=dispatch,
        deadline_ns=bound.deadline_ns,
    )


def _approval_matches_case(bound, case, admission):
    reviewed = bound.inputs
    require(
        case.name == _APPROVAL_CASE
        and (case.uid, case.gid) == (reviewed.uid, reviewed.gid)
        and reviewed.artifact_digests
        == (
            admission["image_archive_sha256"],
            admission["preflight_image_archive_sha256"],
            admission["native_sha256"],
        )
    )


def _run_workspace_only_v2_cases(
    invocation,
    admission,
    deadline,
    *,
    oracle=None,
    capture_dir=None,
    capture_sessions=None,
    xorg_actor_endpoints=None,
    browser_review=None,
    approval_review=None,
):
    """Run the live ordered worker exchange in the privileged guest supervisor."""
    require(type(invocation) is GuestCaseBatch)
    _require_guest(supervisor=True)
    interpreter = _case_interpreter(invocation.interpreter_sha256)
    runner = invocation.runner
    runner_path = _guest_root_path(runner / "tools/run_studio_external_acceptance.py")
    require(runner_path == Path(__file__).resolve(strict=True))
    worker = _guest_root_path(runner / _CASE_WORKER)
    runner_git = clean_git(
        runner, admission["runner"]["commit"], trusted_guest_checkout=True
    )
    coordination, worker_sha = companion(
        worker, runner_git, runner, expected=invocation.worker_sha256
    )
    contract, _ = companion(
        _guest_root_path(runner / "tools" / _CONTRACT),
        runner_git,
        runner,
        expected=admission["runner"]["sha256"]["tools/" + _CONTRACT],
    )
    runner_sha = source_file(
        runner_git, runner, runner_path.relative_to(runner).as_posix()
    )
    require(
        admission["runner"]["sha256"][runner_path.relative_to(runner).as_posix()]
        == runner_sha
    )
    boot = invocation.boot
    coordination._require_current_boot(boot)
    profile = admission.get("profile") if type(admission) is dict else None
    require(profile in contract.WORKSPACE_ONLY_V2_PROFILES)
    active_browsers = contract.profile_browsers(profile)
    require(
        type(capture_sessions) is dict
        and capture_sessions.keys() == set(active_browsers)
        and all(
            type(session) is str and re.fullmatch(r"[A-Za-z0-9]{1,32}", session)
            for session in capture_sessions.values()
        )
        and isinstance(capture_dir, Path)
    )
    _guest_root_path(capture_dir, directory=True)
    _check_xorg_actor_endpoints(xorg_actor_endpoints, browsers=active_browsers)
    common = {
        key: value for key, value in admission.items() if key != "launcher_sha256"
    }
    require(
        type(invocation.cases) is tuple
        and all(type(case) is GuestCase for case in invocation.cases)
    )
    launch_options = _case_options(invocation.runner_argv, switches=_CASE_SWITCHES)
    require(launch_options.pop("--work-dir"))
    if browser_review is not None:
        require(xorg_actor_endpoints is None)
        source = _guest_root_path(Path(launch_options["--source"]), directory=True)
        pins = admission["exercise_fixtures_sha256"]
        browser_supervisor, _ = companion(
            _guest_root_path(runner / _BROWSER_SUPERVISOR), runner_git, runner
        )
        plan_record, object_path = browser_review
        with _capture_modules(
            source, admission["source"]["commit"], pins, browser=True
        ) as modules:
            modules.stock_browser.verify_reviewed_inputs(
                {
                    name: (
                        Path(launch_options["--" + name]),
                        admission["browsers"][name]["executable_sha256"],
                    )
                    for name in active_browsers
                },
                deadline=min(deadline, monotonic() + 20),
            )
            plans, object_bytes = browser_supervisor.review(
                sys.modules[__name__], modules, plan_record, object_path
            )
    for case in invocation.cases:
        options = _case_options(case.runner_argv, switches=_CASE_SWITCHES)
        require(options.pop("--work-dir") and options == launch_options)
    bindings = tuple(
        coordination.CaseBinding(
            case.name,
            case.uid,
            case.gid,
            case.admission_sha256,
            case.launcher_sha256,
            case.store_sha256,
        )
        for case in invocation.cases
    )
    inputs = coordination.BatchInputs(
        admission["source"]["commit"],
        admission["runner"]["commit"],
        worker_sha,
        **{key: admission[key] for key in contract._WORKER_COMMON_PINS},
    )
    coordinator = coordination.OrderedCaseWorkers(
        inputs, bindings, boot=boot, deadline=deadline
    )

    def recheck(case, *, initializing, deadline_ns=None):
        require(deadline_ns is None or case.name == _APPROVAL_CASE)
        budget = {} if deadline_ns is None else {"deadline_ns": deadline_ns}
        coordination._remaining(deadline)
        coordination._require_current_boot(boot)
        _approval_remaining(deadline_ns)
        invocation.recheck(case, **budget)
        handoff, value, batch = _check_guest_case(
            case, runner, runner_sha, worker_sha, contract, **budget
        )
        require(
            {key: item for key, item in value.items() if key != "launcher_sha256"}
            == common
        )
        if case.name in _BROWSERS:
            stock, digest = _stock_case_identity(coordination, case, boot)
        else:
            stock, digest = _conversion_case_identity(
                coordination,
                case,
                boot,
                batch / _CONVERSION_STORE,
                initializing=initializing,
                **budget,
            )
        require(digest == case.store_sha256)
        coordination._remaining(deadline)
        if deadline_ns is not None:
            require(monotonic_ns() < deadline_ns)
        return handoff, batch, stock

    # Pin all four installations and both independent stock stores before
    # dispatching Brave. An unavailable later case cannot authorize live work.
    initial = tuple(recheck(case, initializing=True) for case in invocation.cases)
    if type(approval_review) is not ConversionApprovalInput:
        raise Refused("conversion-approval-deployment-unavailable")

    @contextmanager
    def approved_inputs():
        cutoff_ns = min(int(deadline * 1_000_000_000), monotonic_ns() + 720_000_000_000)
        with (
            _approval_modules(
                Path(launch_options["--source"]),
                inputs.source_commit,
                admission["exercise_fixtures_sha256"],
                deadline_ns=cutoff_ns,
            ) as deployment,
            deployment.sealed_inputs(
                approval_review.record_fd,
                expected_sha256=approval_review.expected_sha256,
                boot=bytes.fromhex(boot[:-1].decode("ascii").replace("-", "")),
                source_commit=inputs.source_commit,
                runner_commit=inputs.runner_commit,
                namespace_fds=approval_review.namespace_fds,
                sdk_fd=approval_review.sdk_fd,
                interpreter_sha256=invocation.interpreter_sha256,
                deadline_ns=cutoff_ns,
            ) as bound,
        ):
            yield deployment, bound

    # Validate the sealed identities before any case can start, including Brave.
    with approved_inputs() as (_, bound):
        _approval_matches_case(bound, invocation.cases[-1], admission)
    batches = [batch for _, batch, _ in initial]
    require(
        not any(
            path.is_relative_to(prior) or prior.is_relative_to(path)
            for index, path in enumerate(batches)
            for prior in batches[:index]
        )
    )
    require(
        not any(
            set(stock.directories).intersection(prior.directories)
            for index, (_, _, stock) in enumerate(initial)
            for _, _, prior in initial[:index]
        )
    )
    for case, binding, checked in zip(invocation.cases, bindings, initial, strict=True):
        require(recheck(case, initializing=True) == checked)
        handoff, batch, stock = checked

        if case.name == _APPROVAL_CASE:

            def recheck_approval(*, deadline_ns, initializing):
                require(
                    recheck(case, initializing=initializing, deadline_ns=deadline_ns)
                    == checked
                )

            with approved_inputs() as (deployment, bound):
                coordinator.accept_next(
                    None,
                    snapshot_required=True,
                    expected_stock=stock,
                    expected_store_sha256=case.store_sha256,
                    admission_bytes=handoff,
                    approval_completion=deployment.CompletedApproval,
                    approval_dispatch=lambda receive: _dispatch_conversion_approval(
                        invocation,
                        case,
                        batch,
                        deadline,
                        deployment=deployment,
                        bound=bound,
                        interpreter=interpreter,
                        worker=worker,
                        runner_path=runner_path,
                        runner_sha=runner_sha,
                        worker_sha=worker_sha,
                        receive=receive,
                        recheck=recheck_approval,
                    ),
                )
            contract.require_workspace_only_v2_worker_prefix(
                coordinator,
                oracle,
                coordination=coordination,
                batch_admission=admission,
            )
            continue

        def argv(_binding, fd, cutoff):
            return [
                interpreter,
                "-I",
                "-S",
                "-B",
                worker,
                str(fd),
                runner_path,
                runner_sha,
                *_case_child_words(
                    case,
                    cutoff,
                    boot,
                    worker_sha,
                    runner_sha,
                    invocation.interpreter_sha256,
                ),
                "--",
                *case.runner_argv,
                "--",
                *case.exercise_argv,
            ]

        with ExitStack() as stack:
            capture = actor = operator = serve = None
            if case.name in _BROWSERS:
                source = _guest_root_path(
                    Path(launch_options["--source"]), directory=True
                )
                pins = admission["exercise_fixtures_sha256"]
                loaded = stack.enter_context(
                    _capture_modules(
                        source,
                        inputs.source_commit,
                        pins,
                        browser=browser_review is not None,
                    )
                )
                desktop = (
                    loaded.original_capture_admission
                    if browser_review is not None
                    else loaded
                )
                build = stack.enter_context(
                    desktop.build_worker(
                        source / _FIXTURES,
                        capture_dir / ("original-capture-" + case.name),
                        {leaf: pins[leaf] for leaf in desktop._FILES},
                        role=case.name,
                        boot=boot,
                        admission_sha256=case.admission_sha256,
                        deadline=min(deadline, monotonic() + 120),
                    )
                )
                session = capture_sessions[case.name]
                command(
                    ["/usr/bin/loginctl", "activate", session],
                    _ENV,
                    "/",
                    seconds=10,
                    quiet=True,
                )
                display = desktop.reviewed_display(
                    role=case.name,
                    uid=case.uid,
                    gid=case.gid,
                    boot=boot,
                    session=session,
                    deadline=min(deadline, monotonic() + 10),
                )
                receiver = stack.enter_context(
                    desktop.queue_desktop(
                        build,
                        role=case.name,
                        uid=case.uid,
                        gid=case.gid,
                        boot=boot,
                        admission_sha256=case.admission_sha256,
                        source_commit=inputs.source_commit,
                        session=session,
                        display=display,
                        deadline=min(deadline, monotonic() + 30),
                    )
                )
                capture = stack.enter_context(
                    coordination.OriginalCaptureLoan(
                        receiver.fileno(), case.name, os.getpid()
                    )
                )
                receiver.detach()
                if browser_review is not None:
                    case_plans, case_object_bytes = browser_supervisor.review(
                        sys.modules[__name__], loaded, plan_record, object_path
                    )
                    require(case_object_bytes == object_bytes)
                    words = tuple(
                        _case_child_words(
                            case,
                            deadline,
                            boot,
                            worker_sha,
                            runner_sha,
                            invocation.interpreter_sha256,
                        )
                    ) + ("--", *case.runner_argv, "--", *case.exercise_argv)
                    endpoint, operator_wire, serve = stack.enter_context(
                        browser_supervisor.primary(
                            sys.modules[__name__],
                            loaded,
                            inputs,
                            case,
                            binding,
                            boot,
                            plan=case_plans[case.name],
                            repeat_plan=case_plans["brave_repeat"]
                            if case.name == "brave"
                            else None,
                            archive_plans=case_plans.get(case.name + "_archives"),
                            contract=contract,
                            batch=batch,
                            object_bytes=case_object_bytes,
                            interpreter=interpreter,
                            interpreter_sha=invocation.interpreter_sha256,
                            runner_path=runner_path,
                            words=words,
                            source=source,
                            pins=pins,
                            session=session,
                            display=display,
                            browser=Path(launch_options["--" + case.name]),
                            browser_sha=admission["browsers"][case.name][
                                "executable_sha256"
                            ],
                            deadline=deadline,
                        )
                    )
                    actor = stack.enter_context(
                        coordination.XorgActorLoan(
                            endpoint.fileno(), case.name, os.getpid()
                        )
                    )
                    endpoint.detach()
                    operator = stack.enter_context(
                        coordination.StudioOperatorLoan(
                            operator_wire.fileno(), case.name, os.getpid()
                        )
                    )
                    operator_wire.detach()
                elif xorg_actor_endpoints is not None:
                    endpoint = xorg_actor_endpoints[case.name]
                    actor = stack.enter_context(
                        coordination.XorgActorLoan(
                            endpoint.control.fileno(),
                            case.name,
                            endpoint.supervisor_pid,
                        )
                    )
                    endpoint.control.detach()
            child = stack.enter_context(
                coordination.DirectCaseChild(
                    argv,
                    cwd=batch,
                    env=_case_environment(case, batch),
                    credentials={
                        "user": case.uid,
                        "group": case.gid,
                        "extra_groups": (),
                    },
                    original_capture=capture,
                    xorg_actor=actor,
                    studio_operator=operator,
                )
            )

            def spawn(*args):
                process = child.spawn(*args)
                if serve is not None:
                    serve(process)
                return process

            coordinator.accept_next(
                spawn,
                snapshot_required=True,
                expected_stock=stock,
                expected_store_sha256=case.store_sha256,
                admission_bytes=handoff,
            )
        require(recheck(case, initializing=False) == checked)
        contract.require_workspace_only_v2_worker_prefix(
            coordinator,
            oracle,
            coordination=coordination,
            batch_admission=admission,
        )
    return coordinator, coordination


def _case_child_words(case, deadline, boot, worker_sha, runner_sha, interpreter_sha):
    return (
        case.name,
        str(case.uid),
        str(case.gid),
        repr(deadline),
        boot[:-1].decode("ascii"),
        worker_sha,
        runner_sha,
        interpreter_sha,
        case.admission_sha256,
        case.launcher_sha256,
        case.store_sha256,
    )


def _case_child_arguments(argv):
    split = argv.index("--")
    require(split == 11 and argv.count("--") == 2)
    second = argv.index("--", split + 1)
    runner_argv = tuple(argv[split + 1 : second])
    exercise_argv = tuple(argv[second + 1 :])
    (
        name,
        uid,
        gid,
        deadline,
        boot,
        worker,
        runner,
        python,
        admission,
        launcher,
        store,
    ) = argv[:split]
    require(
        all(
            _SHA.fullmatch(pin)
            for pin in (worker, runner, python, admission, launcher, store)
        )
    )
    return SimpleNamespace(
        case=GuestCase(
            name,
            int(uid),
            int(gid),
            runner_argv,
            exercise_argv,
            admission,
            launcher,
            store,
        ),
        deadline=float(deadline),
        boot=boot.encode("ascii") + b"\n",
        worker_sha=worker,
        runner_sha=runner,
        interpreter_sha=python,
    )


def _case_child_modules(context, *, deadline_ns=None):
    budget = {} if deadline_ns is None else {"deadline_ns": deadline_ns}
    runner_path = _guest_root_path(Path(__file__))
    runner = runner_path.parents[1]
    read_pin(runner_path, maximum=_MIB, expected=context.runner_sha, **budget)
    case = context.case
    options = _case_options(case.runner_argv, switches=_CASE_SWITCHES)
    git = clean_git(
        runner, options["--expect-runner-commit"], trusted_guest_checkout=True, **budget
    )
    source_file(
        git,
        runner,
        runner_path.relative_to(runner).as_posix(),
        expected=context.runner_sha,
        **budget,
    )
    coordination, _ = companion(
        _guest_root_path(runner / _CASE_WORKER),
        git,
        runner,
        expected=context.worker_sha,
        **budget,
    )
    contract, _ = companion(
        _guest_root_path(runner_path.with_name(_CONTRACT)), git, runner, **budget
    )
    return coordination, contract, runner, runner_path


def _operator_words(words):
    if _OPERATOR_SLOT not in words:
        return words, None, None
    require(
        len(words) >= 22
        and words[0] in _BROWSERS
        and words[-6] == _XORG_ACTOR_SLOT
        and words[-3] == _OPERATOR_SLOT
        and words.count(_OPERATOR_SLOT) == 1
        and all(re.fullmatch(r"[1-9][0-9]{0,9}", word) for word in words[-2:])
    )
    fd, supervisor = map(int, words[-2:])
    require(3 <= fd < 2**31 and 1 < supervisor < 2**31)
    return words[:-3], fd, supervisor


def _xorg_actor_words(words):
    if _XORG_ACTOR_SLOT not in words:
        return words, None, None
    require(
        len(words) >= 19
        and words[-6] == _ORIGINAL_CAPTURE_SLOT
        and words[0] in _BROWSERS
        and words[-3] == _XORG_ACTOR_SLOT
        and words.count(_XORG_ACTOR_SLOT) == 1
        and all(re.fullmatch(r"[1-9][0-9]{0,9}", word) for word in words[-2:])
    )
    fd, supervisor = map(int, words[-2:])
    require(3 <= fd < 2**31 and 1 < supervisor < 2**31)
    return words[:-3], fd, supervisor


def _original_capture_words(words):
    require(
        words and words[0] in (*_BROWSERS, "conversion-decline", "conversion-approve")
    )
    if words[0] not in _BROWSERS:
        require(_ORIGINAL_CAPTURE_SLOT not in words)
        return words, None, None
    require(
        len(words) >= 16
        and words[-3] == _ORIGINAL_CAPTURE_SLOT
        and words.count(_ORIGINAL_CAPTURE_SLOT) == 1
        and all(re.fullmatch(r"[1-9][0-9]{0,9}", word) for word in words[-2:])
    )
    capture_fd, supervisor = map(int, words[-2:])
    require(3 <= capture_fd < 2**31 and 1 < supervisor < 2**31)
    return words[:-3], capture_fd, supervisor


@contextmanager
def _original_capture_loan(wire, coordination, case, supervisor):
    fd = wire.fileno() if wire is not None else None
    require((case.name in _BROWSERS) == (fd is not None))
    if fd is None:
        require(supervisor is None)
        yield None
        return
    loan = coordination.OriginalCaptureLoan(fd, case.name, supervisor)
    wire.detach()
    with loan:
        yield loan


@contextmanager
def _xorg_actor_loan(wire, coordination, case, supervisor):
    if wire is None:
        require(supervisor is None)
        yield None
        return
    require(case.name in _BROWSERS)
    loan = coordination.XorgActorLoan(wire.fileno(), case.name, supervisor)
    wire.detach()
    with loan:
        yield loan


@contextmanager
def _studio_operator_loan(wire, coordination, case, supervisor):
    if wire is None:
        require(supervisor is None)
        yield None
        return
    loan = coordination.StudioOperatorLoan(wire.fileno(), case.name, supervisor)
    wire.detach()
    with loan:
        yield loan


def _approval_words(words):
    """Strip the last exec slot for bootstrap; this does not admit a loan."""
    if _APPROVAL_SLOT not in words:
        return words, None
    require(
        len(words) >= 16
        and words[0] == _APPROVAL_CASE
        and words[-5] == _APPROVAL_SLOT
        and words.count(_APPROVAL_SLOT) == 1
        and all(re.fullmatch(r"[1-9][0-9]{0,9}", word) for word in words[-4:])
    )
    descriptors = tuple(map(int, words[-4:]))
    require(
        len(set(descriptors)) == 4
        and min(descriptors) >= 3
        and max(descriptors) < 2**31
    )
    return words[:-5], descriptors


def _approval_bootstrap_cutoff(fd, boot):
    """Read an immutable time cap before loading the code that authenticates it."""
    row = os.fstat(fd)
    seals = (
        fcntl.F_SEAL_SEAL | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE
    )
    require(
        stat.S_ISREG(row.st_mode)
        and row.st_uid == 0
        and row.st_size == _APPROVAL_CERTIFICATE.size
        and fcntl.fcntl(fd, fcntl.F_GET_SEALS) == seals
    )
    magic, _, observed_boot, cutoff_ns, *_ = _APPROVAL_CERTIFICATE.unpack(
        os.pread(fd, _APPROVAL_CERTIFICATE.size, 0)
    )
    require(
        magic == b"CAP2"
        and observed_boot == bytes.fromhex(boot[:-1].decode("ascii").replace("-", ""))
        and cutoff_ns - monotonic_ns() <= 720_000_000_000
    )
    _approval_remaining(cutoff_ns)
    return cutoff_ns


@contextmanager
def _approval_child(words, fd, role, inherited=None):
    clean, descriptors = _approval_words(words)
    require(clean and (clean[0] == _APPROVAL_CASE) is (descriptors is not None))
    if descriptors is None:
        require(inherited is None)
        yield clean, None
        return
    with ExitStack() as custody:
        require(fd not in descriptors)
        if inherited is None:
            require(role != "worker")
            for item in descriptors:
                custody.callback(os.close, item)
                require(os.get_inheritable(item))
                os.set_inheritable(item, False)
        else:
            pinned, files = inherited
            custody.enter_context(files.pop_all())
            require(
                role == "worker"
                and descriptors == pinned
                and all(not os.get_inheritable(item) for item in descriptors)
            )
        context = _case_child_arguments(clean)
        cutoff_ns = _approval_bootstrap_cutoff(descriptors[-1], context.boot)
        checkout = _guest_root_path(Path(__file__)).parents[1]
        options = _case_options(context.case.runner_argv, switches=_CASE_SWITCHES)
        git = clean_git(
            checkout,
            options["--expect-runner-commit"],
            trusted_guest_checkout=True,
            deadline_ns=cutoff_ns,
        )
        module, _ = companion(
            _guest_root_path(checkout / _FIXTURES / "conversion_placement.py"),
            git,
            checkout,
            deadline_ns=cutoff_ns,
        )
        require(module.split_words(words) == (clean, descriptors))
        require(role in module.ROLES)
        custody.pop_all()  # Loan.adopt now owns the loans, including failure.
        with module.Loan.adopt(
            clean, descriptors, role=role, upstream_fd=fd, already_cloexec=True
        ) as loan:
            require(
                loan.cutoff == cutoff_ns
                and loan.cutoff / 1_000_000_000 == context.deadline
            )
            yield clean, loan


def _workspace_only_v2_child(
    coordination,
    role,
    fd,
    argv,
    *,
    collect=None,
    capture_fd=None,
    capture_supervisor=None,
    actor_fd=None,
    actor_supervisor=None,
    operator_fd=None,
    operator_supervisor=None,
    approval_exec=None,
):
    with (
        _approval_child(argv, fd, role, approval_exec) as (argv, approval),
        ExitStack() as capture_cleanup,
        ExitStack() as inherited,
    ):
        pending = [
            value for value in (capture_fd, actor_fd, operator_fd) if value is not None
        ]
        try:
            wires = []
            for value in (capture_fd, actor_fd, operator_fd):
                wire = None
                if value is not None:
                    wire = inherited.enter_context(socket.socket(fileno=value))
                    pending.remove(value)
                wires.append(wire)
        finally:
            for value in pending:
                os.close(value)
        capture_wire, actor_wire, operator_wire = wires
        if approval is not None:
            require(all(value is None for value in wires))
        return _workspace_only_v2_child_checked(
            coordination,
            role,
            fd,
            argv,
            collect,
            capture_cleanup,
            capture_wire,
            capture_supervisor,
            actor_wire,
            actor_supervisor,
            operator_wire,
            operator_supervisor,
            approval,
        )


def _workspace_only_v2_child_checked(
    coordination,
    role,
    fd,
    argv,
    collect,
    capture_cleanup,
    capture_wire,
    capture_supervisor,
    actor_wire,
    actor_supervisor,
    operator_wire,
    operator_supervisor,
    approval=None,
):
    """Own the private upstream channel and the next exact direct-child wait."""
    context = _case_child_arguments(argv)
    case, boot, deadline = context.case, context.boot, context.deadline
    budget = {} if approval is None else {"deadline_ns": approval.cutoff}
    _require_guest(supervisor=False, approval=approval)
    os.umask(0o077)
    own = os.getuid(), os.getgid()
    null = os.stat("/dev/null")
    require(
        own == (case.uid, case.gid)
        and not os.getgroups()
        and os.getsid(0) == os.getpid()
        and all(
            stat.S_ISCHR(info.st_mode) and info.st_rdev == null.st_rdev
            for info in (os.fstat(stream) for stream in (0, 1, 2))
        )
    )
    interpreter = _case_interpreter(context.interpreter_sha, **budget)
    loaded, contract, runner, runner_path = _case_child_modules(context, **budget)
    if coordination is None:
        coordination = loaded
    binding = coordination.CaseBinding(
        case.name,
        case.uid,
        case.gid,
        case.admission_sha256,
        case.launcher_sha256,
        case.store_sha256,
    )

    def inputs_from(value):
        return coordination.BatchInputs(
            value["source"]["commit"],
            value["runner"]["commit"],
            context.worker_sha,
            **{key: value[key] for key in contract._WORKER_COMMON_PINS},
        )

    batch = Path.cwd()
    _, admitted = checked_json(
        contract,
        batch / "admission.json",
        maximum=_ADMISSION_MAX,
        expected=case.admission_sha256,
        **budget,
    )
    inputs = inputs_from(admitted)
    supervisor_uid, supervisor_gid = (0, 0) if role == "worker" else own
    require(role != "worker" or capture_supervisor in (None, os.getppid()))
    require(operator_supervisor in (None, capture_supervisor))
    with (
        coordination._WorkerChannel(
            fd,
            inputs,
            binding,
            boot,
            supervisor_uid=supervisor_uid,
            supervisor_gid=supervisor_gid,
            deadline=deadline,
            already_cloexec=True,
        ) as channel,
        _original_capture_loan(
            capture_wire, coordination, case, capture_supervisor
        ) as capture,
        _xorg_actor_loan(
            actor_wire, coordination, case, actor_supervisor
        ) as xorg_actor,
        _studio_operator_loan(
            operator_wire, coordination, case, operator_supervisor
        ) as studio_operator,
    ):

        def recheck(*, initializing):
            coordination._remaining(deadline)
            raw, value, checked_batch = _check_guest_case(
                case, runner, context.runner_sha, context.worker_sha, contract, **budget
            )
            require(
                batch == checked_batch and os.environ == _case_environment(case, batch)
            )
            if case.name in _BROWSERS:
                store, digest = _stock_case_identity(coordination, case, boot)
            else:
                store, digest = _conversion_case_identity(
                    coordination,
                    case,
                    boot,
                    batch / _CONVERSION_STORE,
                    initializing=initializing,
                    **budget,
                )
            require(digest == case.store_sha256)
            return raw, value, store

        initial = recheck(initializing=True)
        if role == "exercise":
            require(callable(collect))
            parent = os.getppid()
            with open(f"/proc/{parent}/cmdline", "rb") as stream:
                raw = stream.read(32769)
            require(len(raw) <= 32768 and raw.endswith(b"\0"))
            command_line = tuple(os.fsdecode(word) for word in raw[:-1].split(b"\0"))
            runner_command = (
                str(interpreter),
                "-I",
                "-S",
                "-B",
                str(runner_path),
                *case.runner_argv,
                _LOCAL_CASE_RUNNER,
            )
            parent_words, parent_approval = _approval_words(
                command_line[len(runner_command) + 1 :]
            )
            require(parent_approval == (None if approval is None else approval._fds))
            parent_words, parent_operator_fd, parent_operator = _operator_words(
                parent_words
            )
            parent_words, parent_actor_fd, parent_actor = _xorg_actor_words(
                parent_words
            )
            parent_words, _, parent_supervisor = _original_capture_words(parent_words)
            require(
                command_line[: len(runner_command)] == runner_command
                and parent_words == tuple(argv)
                and parent_supervisor == capture_supervisor
                and parent_actor == actor_supervisor
                and (parent_actor_fd is None) == (xorg_actor is None)
                and parent_operator == operator_supervisor
                and (parent_operator_fd is None) == (studio_operator is None)
                and os.getppid() == parent
            )
            store_root = None if case.name in _BROWSERS else batch / _CONVERSION_STORE
            data, store, version, proof, operator = collect(
                case.name,
                argv=case.exercise_argv[1:],
                deadline=deadline,
                context=_CaseExerciseContext(
                    runner=runner_path,
                    runner_sha256=context.runner_sha,
                    runner_commit=admitted["runner"]["commit"],
                    parent_pid=parent,
                    runner_argv=case.runner_argv,
                    runner_options=_case_options(
                        case.runner_argv, switches=_CASE_SWITCHES
                    ),
                    admission_sha256=case.admission_sha256,
                    launcher_sha256=case.launcher_sha256,
                    boot=boot,
                    store_root=store_root,
                    store_sha256=case.store_sha256,
                    source_commit=inputs.source_commit,
                    _capture_loan=capture,
                    _case_name=case.name,
                    _descriptor_cleanup=capture_cleanup,
                    _actor_loan=xorg_actor,
                    _operator_loan=studio_operator,
                    _source_inputs=inputs,
                    _case_binding=binding,
                    _deadline=deadline,
                    _approval_loan=approval,
                ),
            )
            stock = initial[2]
            require(store == case.store_sha256)
            if case.name in _BROWSERS:
                require(
                    proof is not None
                    and proof._uid == case.uid
                    and proof._boot == boot
                    and proof.browser == case.name
                    and proof.store_sha256 == store
                    and proof.podman_version == version
                    and tuple(sorted(proof._directories)) == stock.directories
                )
            else:
                require(proof is None)
            require(type(data) is bytes)
            result = coordination._Observation(
                hashlib.sha256(data).hexdigest(),
                store,
                version,
                0,
                0,
                False,
                stock,
                operator,
            )
        else:
            require(role in ("worker", "runner") and collect is None)

            def argv_for_child(_binding, loan, _deadline):
                if role == "worker":
                    script = (runner_path, *case.runner_argv, _LOCAL_CASE_RUNNER)
                else:
                    script = (*case.exercise_argv, _LOCAL_CASE_EXERCISE)
                return [interpreter, "-I", "-S", "-B", *script, str(loan), *argv]

            with coordination.DirectCaseChild(
                argv_for_child,
                cwd=batch,
                env=_case_environment(case, batch),
                original_capture=capture,
                xorg_actor=xorg_actor,
                studio_operator=studio_operator,
                approval_loan=approval,
            ) as child:
                result, data = coordination._exchange(
                    inputs, binding, boot, deadline, child.spawn, snapshot_required=True
                )
            require(result.stock == initial[2])
        checked = recheck(initializing=False)
        require(checked == initial)
        # The runner's successful exercise wait and the worker's successful
        # runner wait are separate kernel observations. A result packet sent
        # before either exit, without EOF, or by a descendant is insufficient.
        channel._forward(inputs_from(checked[1]), binding, result, data)
    return 0


def _case_child_entry(role, before, after, *, collect=None):
    require(after)
    fd = int(after[0])
    require(fd >= 3 and os.get_inheritable(fd))
    os.set_inheritable(fd, False)
    words, operator_fd, operator_supervisor = _operator_words(after[1:])
    words, actor_fd, actor_supervisor = _xorg_actor_words(words)
    words, capture_fd, supervisor = _original_capture_words(words)
    if capture_fd is not None:
        require(
            capture_fd != fd
            and os.get_inheritable(capture_fd)
            and not os.path.samestat(os.fstat(capture_fd), os.fstat(fd))
        )
        os.set_inheritable(capture_fd, False)
    actor_adopted = False
    operator_adopted = False
    try:
        if actor_fd is not None:
            require(
                capture_fd is not None
                and actor_fd not in (fd, capture_fd)
                and os.get_inheritable(actor_fd)
                and all(
                    not os.path.samestat(os.fstat(actor_fd), os.fstat(other))
                    for other in (fd, capture_fd)
                )
            )
            os.set_inheritable(actor_fd, False)
            actor_adopted = True
        if operator_fd is not None:
            distinct = (fd, capture_fd, actor_fd)
            require(
                actor_fd is not None
                and operator_supervisor == supervisor
                and operator_fd not in distinct
                and os.get_inheritable(operator_fd)
                and all(
                    not os.path.samestat(os.fstat(operator_fd), os.fstat(other))
                    for other in distinct
                )
            )
            os.set_inheritable(operator_fd, False)
            operator_adopted = True
        context = _case_child_arguments(_approval_words(words)[0])
        expected = (
            context.case.runner_argv
            if role == "runner"
            else context.case.exercise_argv[1:]
        )
        require(tuple(before) == expected)
    except BaseException:
        if operator_adopted:
            os.close(operator_fd)
        if actor_adopted:
            os.close(actor_fd)
        if capture_fd is not None:
            os.close(capture_fd)
        raise
    return _workspace_only_v2_child(
        None,
        role,
        fd,
        words,
        collect=collect,
        capture_fd=capture_fd,
        capture_supervisor=supervisor,
        actor_fd=actor_fd,
        actor_supervisor=actor_supervisor,
        operator_fd=operator_fd,
        operator_supervisor=operator_supervisor,
    )


def workspace_only_v2_exercise_entry(argv, collect):
    """Exercise-only adapter; `collect` returns closed bytes and actual store proof.

    The callback is the candidate-tracked `run_workspace_only_v2_case`.
    Returning without verified local cleanup must refuse. The transport
    measures the exercise exit separately and loans no result fd to drivers.
    """
    require(type(argv) in (tuple, list) and argv.count(_LOCAL_CASE_EXERCISE) == 1)
    split = argv.index(_LOCAL_CASE_EXERCISE)
    return _case_child_entry(
        "exercise",
        argv[:split],
        argv[split + 1 :],
        collect=collect,
    )


def workspace_only_v2_exercise_bootstrap(argv):
    """Check the child argv and return the runner path and binding digest.

    This read-only helper carries no admission. The adapter authenticates the
    exact parent, current boot, source and scoped case before any callback.
    """
    require(type(argv) in (list, tuple) and argv.count(_LOCAL_CASE_EXERCISE) == 1)
    split = argv.index(_LOCAL_CASE_EXERCISE)
    options = _case_options(argv[:split])
    words, _, _ = _operator_words(argv[split + 2 :])
    words, _, _ = _xorg_actor_words(words)
    words, _, _ = _original_capture_words(words)
    words, _ = _approval_words(words)
    context = _case_child_arguments(words)
    require(tuple(argv[:split]) == context.case.exercise_argv[1:])
    return _guest_root_path(
        Path(options["--runner"]) / "tools/run_studio_external_acceptance.py"
    ), context.runner_sha


def viewport_import_origin(origin, venv):
    # Tumbleweed puts venv/lib64 on sys.path before venv/lib. Admit only
    # the standard venv's exact relative alias to the checked install tree.
    alias = venv / "lib64"
    if origin.is_relative_to(alias):
        require(alias.is_symlink() and alias.readlink() == Path("lib"))
        return venv / "lib" / origin.relative_to(alias)
    return origin


def installed_package_root(python, env, root, *, viewport=False):
    code = "import importlib.util; print(importlib.util.find_spec('oc_box').origin)"
    origin = Path(command([python, "-I", "-B", "-c", code], env, root).decode().strip())
    venv = python.parent.parent
    if viewport:
        origin = viewport_import_origin(origin, venv)
        site = venv / f"lib/python{sys.version_info.major}.{sys.version_info.minor}"
        require(origin == site / "site-packages/oc_box/__init__.py")
    target = origin.parent
    require(origin.name == "__init__.py" and target.resolve(strict=True) == target)
    require(target.is_relative_to(venv) and "site-packages" in target.parts)
    return target


def install_viewport_dependencies(site, payloads):
    """Copy only runtime source files, without installing hooks or metadata."""
    roots = {name.split("/", 1)[0] for name in payloads}
    require(all(not os.path.lexists(site / name) for name in roots))
    for relative, content in payloads.items():
        path = site / relative
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(content)
        path.chmod(0o400)


def verify_viewport_install(site, expected, *, owner=None, deadline_ns=None):
    """Verify the complete package trees at the product's exact install origin."""
    budget = {} if deadline_ns is None else {"deadline_ns": deadline_ns}
    owner = os.getuid() if owner is None else owner
    require(site.resolve(strict=True) == site)
    roots = {name.split("/", 1)[0] for name in expected}
    directories = {str(Path(name).parent) for name in expected}
    actual = set()
    for root in roots:
        _approval_remaining(deadline_ns)
        path = site / root
        info = path.lstat()
        require(
            stat.S_ISDIR(info.st_mode)
            and info.st_uid == owner
            and not info.st_mode & 0o7077
        )
        for path in path.rglob("*"):
            _approval_remaining(deadline_ns)
            relative = path.relative_to(site).as_posix()
            info = path.lstat()
            require(info.st_uid == owner and not info.st_mode & 0o7077)
            if stat.S_ISDIR(info.st_mode):
                require(relative in directories)
                continue
            require(relative in expected)
            read_pin(path, maximum=_MIB, expected=expected[relative], **budget)
            actual.add(relative)
    require(actual == expected.keys())


def verify_install(
    python, launcher, package, data, expected_version, env, root, *, dependencies=None
):
    target = installed_package_root(
        python, env, root, viewport=dependencies is not None
    )
    actual = {}
    for path in target.rglob("*"):
        require(not path.is_symlink())
        if path.is_file():
            relative = path.relative_to(target).as_posix()
            digest, _ = read_pin(path, maximum=48 * _MIB)
            actual[relative] = digest
    require(actual == package)
    for relative, expected in data.items():
        read_pin(python.parent.parent / relative, maximum=6 * _MIB, expected=expected)
    if dependencies is not None:
        site = target.parent
        verify_viewport_install(site, dependencies)
        roots = sorted({name.split("/", 1)[0] for name in dependencies})
        code = (
            "import importlib.util, json, sys;"
            "print(json.dumps([importlib.util.find_spec(n).origin for n in sys.argv[1:]]))"
        )
        origins = json.loads(
            command([python, "-I", "-B", "-c", code, *roots], env, root)
        )
        require(
            [
                viewport_import_origin(Path(origin), python.parent.parent)
                for origin in origins
            ]
            == [site / name / "__init__.py" for name in roots]
        )
    digest, _ = read_pin(launcher, maximum=8 * 1024)
    require(
        command([launcher, "--version"], env, root).decode()
        == f"oc-box {expected_version}\n"
    )
    return digest


class Parser(argparse.ArgumentParser):
    def error(self, _message):
        self.exit(2, "Studio installed batch refused: invalid-options\n")


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if _GUEST_STAGE in argv:
        try:
            require(argv.count(_GUEST_STAGE) == 1)
            split = argv.index(_GUEST_STAGE)
            return _guest_deployment_entry(argv[:split], stage=argv[split + 1 :])
        except (Exception, KeyboardInterrupt):
            return 1
    if _LOCAL_CASE_RUNNER in argv:
        try:
            require(argv.count(_LOCAL_CASE_RUNNER) == 1)
            split = argv.index(_LOCAL_CASE_RUNNER)
            return _case_child_entry("runner", argv[:split], argv[split + 1 :])
        except (Exception, KeyboardInterrupt):
            return 1
    parser = _batch_parser()
    args = parser.parse_args(argv)
    guest_pins = (
        args.expect_worker_sha256,
        args.expect_guest_python_sha256,
        args.expect_guest_podman_sha256,
        args.expect_guest_boot_id,
        args.expect_guest_disk_uuid,
    )
    browser_review = (
        args.studio_browser_plan,
        args.expect_studio_browser_plan_sha256,
        args.studio_xorg_object,
    )
    if args.ordered_disposable_guest:
        if not all(guest_pins):
            parser.error("missing guest pins")
        if not all(browser_review):
            parser.error("missing reviewed browser plan and Xorg object")
        return _guest_deployment_entry(argv, args=args)
    if any(
        pin is not None
        for pin in (*guest_pins, *browser_review, args.studio_conversion_approval_fd)
    ):
        parser.error("guest pins require the ordered guest entry")
    return _main_batch(args, argv)


def _batch_parser():
    parser = Parser(description=__doc__, allow_abbrev=False)
    for name in (
        "source",
        "work-dir",
        "wheel",
        "sdist",
        "opencode-v2",
        "image-archive",
        "test-deps-dir",
        "security-dir",
        *_BROWSERS,
    ):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in (
        "commit",
        "runner-commit",
        "wheel-sha256",
        "sdist-sha256",
        "exercise-sha256",
        "manager-oracle-sha256",
        "image-sha256",
        "test-deps-sha256",
        "security-sha256",
        *(name + "-sha256" for name in _BROWSERS),
    ):
        parser.add_argument("--expect-" + name, required=True)
    parser.add_argument("--preflight-image-archive", type=Path)
    parser.add_argument("--expect-preflight-image-sha256")
    parser.add_argument("--studio-browser-plan", type=Path)
    parser.add_argument("--expect-studio-browser-plan-sha256")
    parser.add_argument("--studio-xorg-object", type=Path)
    parser.add_argument(
        _APPROVAL_HANDOFF_FLAG,
        dest="studio_conversion_approval_fd",
    )
    parser.add_argument(
        "--ordered-disposable-guest",
        action="store_true",
        help="run the workspace-only v2 batch as the original guest's privileged supervisor",
    )
    for name in (
        "worker-sha256",
        "guest-python-sha256",
        "guest-podman-sha256",
        "guest-boot-id",
        "guest-disk-uuid",
    ):
        parser.add_argument("--expect-" + name)
    parser.add_argument(
        "--allow-operator-original-send",
        action="store_true",
        help="permit the workspace-only v2 Original Send gesture witness",
    )
    parser.add_argument("--expect-channel", required=True, choices=("stable", "devel"))
    for name in ("disposable-host", "frozen-candidate"):
        parser.add_argument("--confirm-" + name, action="store_true", required=True)
    return parser


def _handoff_argv_binding(argv):
    return hashlib.sha256(
        b"oc-box/studio-conversion-authority-v2/handoff\0"
        + b"\0".join(os.fsencode(word) for word in argv)
    ).digest()


def _handoff_strict_json(raw):
    def pairs(items):
        data = {}
        for key, value in items:
            require(key not in data)
            data[key] = value
        return data

    def bad_constant(_value):
        raise Refused()

    return json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=pairs,
        parse_constant=bad_constant,
    )


def _handoff_mount_id(fd):
    with open(f"/proc/self/fdinfo/{fd}", "rb") as stream:
        raw = stream.read(4097)
    matches = re.findall(rb"^mnt_id:\s*([1-9][0-9]{0,19})$", raw, re.MULTILINE)
    require(len(raw) <= 4096 and len(matches) == 1)
    return matches[0]


def _handoff_boot_bytes(expected_boot_uuid):
    require(
        type(expected_boot_uuid) is str
        and re.fullmatch(
            r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", expected_boot_uuid
        )
        is not None
    )
    expected_raw = expected_boot_uuid.encode("ascii") + b"\n"
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    with ExitStack() as files:
        proc = os.open("/proc", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
        files.callback(os.close, proc)
        fd = os.open("sys/kernel/random/boot_id", flags, dir_fd=proc)
        stream = files.enter_context(os.fdopen(fd, "rb"))
        info = os.fstat(fd)
        raw = stream.read(65)
        require(
            stat.S_ISREG(info.st_mode)
            and info.st_uid == 0
            and not info.st_mode & 0o022
            and info.st_dev == os.fstat(proc).st_dev
            and _handoff_mount_id(fd) == _handoff_mount_id(proc)
            and raw == expected_raw
        )
    return bytes.fromhex(expected_boot_uuid.replace("-", ""))


def _handoff_pid_live(pidfd, pid):
    poller = select.poll()
    poller.register(pidfd, select.POLLIN)
    with open(f"/proc/self/fdinfo/{pidfd}", "rb") as stream:
        raw = stream.read(4097)
    require(
        len(raw) <= 4096
        and [row for row in raw.splitlines() if row.startswith(b"Pid:")]
        == [f"Pid:\t{pid}".encode("ascii")]
        and not poller.poll(0)
    )


def _handoff_root_status(pid):
    with open(f"/proc/{pid}/status", "rb") as stream:
        raw = stream.read(16385)
    require(len(raw) <= 16384)
    fields = {}
    for line in raw.splitlines():
        name, _, data = line.partition(b":")
        if name in (b"Uid", b"Gid"):
            require(name not in fields)
            fields[name] = tuple(map(int, data.split()))
    require(
        fields.keys() == {b"Uid", b"Gid"}
        and fields[b"Uid"] == (0, 0, 0, 0)
        and fields[b"Gid"] == (0, 0, 0, 0)
    )


def _receive_conversion_approval_handoff(files, fd_text, *, argv, args):
    """Receive and authenticate the root authority's descriptor-only handoff."""
    require(
        os.getuid() == os.geteuid() == 0
        and os.getgid() == os.getegid() == 0
        and type(fd_text) is str
        and re.fullmatch(r"[1-9][0-9]{0,9}", fd_text) is not None
        and args is not None
    )
    fd = int(fd_text)
    require(3 <= fd < 2**31 and os.get_inheritable(fd))
    os.set_inheritable(fd, False)
    with ExitStack() as local_files, ExitStack() as rights_files:
        wire = local_files.enter_context(socket.socket(fileno=fd))
        require(
            wire.family == socket.AF_UNIX
            and wire.type == socket.SOCK_SEQPACKET
            and wire.getsockname() == ""
            and wire.getpeername() == ""
            and wire.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) == 1
            and wire.getsockopt(socket.SOL_SOCKET, _SO_PASSPIDFD) == 1
        )
        parent = os.getppid()
        require(parent > 1)
        expected_cred = struct.pack("=iII", parent, 0, 0)
        require(
            wire.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, len(expected_cred))
            == expected_cred
        )
        (peer_pidfd,) = struct.unpack(
            "=i", wire.getsockopt(socket.SOL_SOCKET, _SO_PEERPIDFD, 4)
        )
        local_files.callback(os.close, peer_pidfd)
        os.set_inheritable(peer_pidfd, False)
        _handoff_pid_live(peer_pidfd, parent)
        _handoff_root_status(parent)
        wire.setblocking(False)
        ancillary_size = (
            socket.CMSG_SPACE(len(expected_cred))
            + socket.CMSG_SPACE(4)
            + socket.CMSG_SPACE(7 * 4)
            + 64
        )
        packet, ancillary, flags, _ = wire.recvmsg(
            _APPROVAL_HANDOFF_FRAME.size + 1,
            ancillary_size,
            socket.MSG_DONTWAIT | socket.MSG_CMSG_CLOEXEC,
        )
        credentials = []
        pidfds = []
        rights = []
        unexpected = False
        for level, kind, value in ancillary:
            if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
                require(len(value) % 4 == 0)
                for (rfd,) in struct.iter_unpack("=i", value):
                    rights_files.callback(os.close, rfd)
                    os.set_inheritable(rfd, False)
                    rights.append(rfd)
            elif (level, kind) == (socket.SOL_SOCKET, _SCM_PIDFD):
                require(len(value) == 4)
                (pfd,) = struct.unpack("=i", value)
                local_files.callback(os.close, pfd)
                os.set_inheritable(pfd, False)
                pidfds.append(pfd)
            elif (level, kind) == (socket.SOL_SOCKET, socket.SCM_CREDENTIALS):
                credentials.append(value)
            else:
                unexpected = True
        require(
            len(packet) == _APPROVAL_HANDOFF_FRAME.size
            and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
            and not unexpected
            and credentials == [expected_cred]
            and len(pidfds) == 1
            and len(rights) == 7
        )
        _handoff_pid_live(pidfds[0], parent)
        require(os.path.samestat(os.fstat(pidfds[0]), os.fstat(peer_pidfd)))
        _handoff_root_status(parent)
        eof_data, eof_anc, eof_flags, _ = wire.recvmsg(
            1, 256, socket.MSG_DONTWAIT | socket.MSG_CMSG_CLOEXEC
        )
        for level, kind, value in eof_anc:
            if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
                for (extra_fd,) in struct.iter_unpack("=i", value):
                    local_files.callback(os.close, extra_fd)
            elif (level, kind) == (socket.SOL_SOCKET, _SCM_PIDFD) and len(value) == 4:
                (extra_pfd,) = struct.unpack("=i", value)
                local_files.callback(os.close, extra_pfd)
        require(
            eof_data == b""
            and not eof_anc
            and not eof_flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
            and os.getppid() == parent
        )
        _handoff_pid_live(peer_pidfd, parent)
        magic, digest_bytes, boot_bytes, source_bytes, runner_bytes, argv_hash = (
            _APPROVAL_HANDOFF_FRAME.unpack(packet)
        )
        require(
            magic == _APPROVAL_HANDOFF_MAGIC
            and boot_bytes == _handoff_boot_bytes(args.expect_guest_boot_id)
            and source_bytes.hex() == args.expect_commit
            and runner_bytes.hex() == args.expect_runner_commit
            and argv_hash == _handoff_argv_binding(argv)
        )
        record_fd, sdk_fd, *namespace_fds = rights
        require(
            all(
                type(item) is int and item >= 3 and not os.get_inheritable(item)
                for item in rights
            )
            and len(set(rights)) == 7
            and len({(os.fstat(item).st_dev, os.fstat(item).st_ino) for item in rights})
            == 7
        )
        rec_info = os.fstat(record_fd)
        require(
            stat.S_ISREG(rec_info.st_mode)
            and rec_info.st_uid == 0
            and not rec_info.st_mode & 0o7022
            and 0 < rec_info.st_size <= 4096
            and fcntl.fcntl(record_fd, fcntl.F_GET_SEALS) == _APPROVAL_HANDOFF_SEALS
        )
        raw = os.pread(record_fd, rec_info.st_size, 0)
        expected_sha256 = digest_bytes.hex()
        require(
            len(raw) == rec_info.st_size
            and hashlib.sha256(raw).hexdigest() == expected_sha256
        )
        record = _handoff_strict_json(raw)
        require(
            type(record) is dict
            and record.get("format") == "studio-conversion-deployment-v2"
            and record.get("case") == _APPROVAL_CASE
            and record.get("boot") == boot_bytes.hex()
            and record.get("source") == args.expect_commit
            and record.get("runner") == args.expect_runner_commit
            and record.get("namespaces")
            == [
                [os.fstat(item).st_dev, os.fstat(item).st_ino] for item in namespace_fds
            ]
        )
        sdk_info = os.fstat(sdk_fd)
        require(
            stat.S_ISREG(sdk_info.st_mode)
            and sdk_info.st_uid == 0
            and not sdk_info.st_mode & 0o7022
            and 0 < sdk_info.st_size <= 256 * _MIB
            and fcntl.fcntl(sdk_fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY
            and fcntl.fcntl(sdk_fd, fcntl.F_GET_SEALS) == _APPROVAL_HANDOFF_SEALS
        )
        files.enter_context(rights_files.pop_all())
        return ConversionApprovalInput(
            record_fd, expected_sha256, tuple(namespace_fds), sdk_fd
        )


def _guest_deployment_entry(argv, *, args=None, stage=None):
    try:
        with ExitStack() as approval_files:
            approval_review = None
            if stage is not None:
                require(len(stage) == 4)
                fd = int(stage[0])
                require(fd >= 3 and os.get_inheritable(fd))
                os.set_inheritable(fd, False)
                _require_guest(supervisor=False)
            else:
                _require_guest(supervisor=True)
            here = _guest_root_path(Path(__file__).resolve(strict=True))
            options = _case_options(
                argv, switches=_CASE_SWITCHES + ("--ordered-disposable-guest",)
            )
            if stage is None:
                handoff_fd = (
                    None if args is None else args.studio_conversion_approval_fd
                )
                require(args is not None or _APPROVAL_HANDOFF_FLAG not in argv)
                if handoff_fd is not None:
                    approval_review = _receive_conversion_approval_handoff(
                        approval_files, handoff_fd, argv=argv, args=args
                    )
            else:
                require(_APPROVAL_HANDOFF_FLAG not in options)
            checkout = here.parents[1]
            git = clean_git(
                checkout, options["--expect-runner-commit"], trusted_guest_checkout=True
            )
            source_file(git, checkout, here.relative_to(checkout).as_posix())
            deployment, _ = companion(
                _guest_root_path(here.with_name(_GUEST_DEPLOYMENT)),
                git,
                checkout,
            )
            runner = sys.modules[__name__]
            if stage is not None:
                stage_args = _batch_parser().parse_args(argv)
                require(stage_args.studio_conversion_approval_fd is None)
                return deployment.stage(runner, stage_args, argv, fd, *stage[1:])
            return deployment.supervise(
                runner, argv, args, approval_review=approval_review
            )
    except (Exception, KeyboardInterrupt):
        if stage is None:
            print(
                "Studio installed batch INCOMPLETE: guest-deployment-admission",
                file=sys.stderr,
            )
        return 1


def _main_batch(args, argv, *, preparation=None):
    phase = "external-host"
    batch = None
    result = None

    def progress(current):
        nonlocal phase
        phase = current

    try:
        # Do not sanitize away container markers before applying the existing guard.
        require(
            sys.platform == "linux"
            and os.uname().machine == "x86_64"
            and os.getuid() == os.geteuid() != 0
            and os.getgid() == os.getegid()
            and os.environ.get("OC_BOX_CONTAINER") != "1"
            and "container" not in os.environ
            and not any(
                os.path.lexists(p) for p in ("/.dockerenv", "/run/.containerenv")
            )
        )
        phase = "isolated-python"
        require(
            sys.version_info >= (3, 11)
            and sys.flags.isolated
            and sys.flags.no_site
            and sys.dont_write_bytecode
        )
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        phase = "runner-pin"
        here = Path(__file__).resolve(strict=True)
        runner = here.parents[1]
        trusted = preparation is not None
        runner_git = clean_git(
            runner, args.expect_runner_commit, trusted_guest_checkout=trusted
        )
        prerequisite, prerequisite_sha = companion(
            here.with_name(_PREREQUISITE),
            runner_git,
            runner,
        )
        phase = "external-host"
        prerequisite._host_guard()
        phase = "source-and-runner-pin"
        history, history_sha = companion(here.with_name(_HISTORY), runner_git, runner)
        contract, contract_sha = companion(
            here.with_name(_CONTRACT), runner_git, runner
        )
        scanner, scanner_sha = companion(here.with_name(_SECURITY), runner_git, runner)
        source = history.safe_path(args.source)
        require(not source.is_relative_to(runner) and not runner.is_relative_to(source))
        source_git = clean_git(
            source, args.expect_commit, trusted_guest_checkout=trusted
        )
        # Use the same sanitized, replacement-disabled Git for all source
        # identity checks, including the loaded history helper.
        identity = source_snapshot(history, source_git, source, args.expect_commit)
        phase = "tracked-acceptance-profile"
        profile = source_profile(source_git, contract)
        workspace_v2 = profile in contract.WORKSPACE_ONLY_V2_PROFILES
        active_browsers = contract.profile_browsers(profile)
        require(preparation is None or workspace_v2)
        require(not args.allow_operator_original_send or workspace_v2)
        image_pins = {"image_archive": args.expect_image_sha256}
        require(
            (args.preflight_image_archive is not None) == workspace_v2
            and (args.expect_preflight_image_sha256 is not None) == workspace_v2
        )
        if workspace_v2:
            require(args.expect_preflight_image_sha256 != args.expect_image_sha256)
            image_pins["preflight_image_archive"] = args.expect_preflight_image_sha256
        profile_fields = {"profile": profile} if profile else {}
        formats = contract.WORKSPACE_ONLY_FORMATS.get(profile)
        runner_pins = {}
        for path, digest in (
            (here, read_pin(here, maximum=_MIB)[0]),
            (here.with_name(_PREREQUISITE), prerequisite_sha),
            (here.with_name(_HISTORY), history_sha),
            (here.with_name(_CONTRACT), contract_sha),
            (here.with_name(_SECURITY), scanner_sha),
        ):
            relative = path.relative_to(runner).as_posix()
            require(
                hashlib.sha256(runner_git("show", f"HEAD:{relative}")).hexdigest()
                == digest
            )
            runner_pins[relative] = digest
        phase = "installed-exercise-unavailable"
        exercise = history.safe_path(source / _EXERCISE)
        require(exercise.is_file() and _SHA.fullmatch(args.expect_exercise_sha256))
        exercise_sha = source_file(
            source_git, source, _EXERCISE, expected=args.expect_exercise_sha256
        )
        wrapper_sha = source_file(source_git, source, _RETAINED_WRAPPER)
        phase = "manager-oracle-pin"
        oracle, oracle_sha = companion(
            source / _MANAGER_ORACLE,
            source_git,
            source,
            expected=args.expect_manager_oracle_sha256,
        )
        if profile:
            _, manager_checks = contract.workspace_only_oracle(oracle, profile)
        phase = "private-placement"
        parent = prerequisite._private_parent(history, args.work_dir, source, runner)
        account = pwd.getpwuid(os.getuid())
        require(not parent.is_relative_to(Path(account.pw_dir).resolve()))
        require(
            not any(checkout.is_relative_to(parent) for checkout in (source, runner))
        )
        paths = {
            name: history.safe_path(getattr(args, name))
            for name in (
                "wheel",
                "sdist",
                "opencode_v2",
                *image_pins,
                "test_deps_dir",
                "security_dir",
                *_BROWSERS,
            )
        }
        executable_ids = {
            (info.st_dev, info.st_ino)
            for info in (paths[name].stat() for name in _BROWSERS)
        }
        require(
            all(
                (path.is_dir() if name.endswith("_dir") else path.is_file())
                and not path.is_relative_to(source)
                and not path.is_relative_to(runner)
                for name, path in paths.items()
            )
            and len(executable_ids) == len(_BROWSERS)
            and all(
                _SHA.fullmatch(value)
                for value in (
                    args.expect_wheel_sha256,
                    args.expect_sdist_sha256,
                    *image_pins.values(),
                    args.expect_test_deps_sha256,
                    args.expect_security_sha256,
                )
            )
            and paths["wheel"].name
            == f"oc_box-{identity['version'].split('+', 1)[0]}-py3-none-any.whl"
            and paths["sdist"].name
            == f"oc_box-{identity['version'].split('+', 1)[0]}.tar.gz"
        )
        phase = "system-podman-and-browsers"
        podman = prerequisite._system_podman()
        if preparation is not None:
            require(podman == Path("/usr/bin/podman"))
            system_elf(podman, args.expect_guest_podman_sha256)
        podman_sha, _ = read_pin(podman, maximum=512 * _MIB)
        executable_shas = {
            name: system_elf(paths[name], getattr(args, "expect_" + name + "_sha256"))
            for name in active_browsers
        }
        phase = "native-input"
        native_sha = prerequisite._native_digest(paths["opencode_v2"])
        phase = "private-inputs"
        os.umask(0o077)
        if preparation is None:
            batch = Path(tempfile.mkdtemp(prefix="studio-external-", dir=parent))
        else:
            batch = preparation.batch
            require(
                batch.parent == parent
                and batch == Path.cwd()
                and not list(batch.iterdir())
            )
        result = {
            "format": formats["result"] if formats else contract.FINAL_FORMAT,
            **profile_fields,
            "verdict": "INCOMPLETE",
            "external_acceptance_established": False,
            "source": {
                "commit": args.expect_commit,
                "version": identity["version"],
                "release_channel": args.expect_channel,
                "dirty": False,
            },
            "runner": {"commit": args.expect_runner_commit, "sha256": runner_pins},
            "checks": {},
        }
        home, inputs, dist = (batch / name for name in ("home", "inputs", "dist"))
        for directory in (home, inputs, dist):
            directory.mkdir(mode=0o700)
        env = {
            **_ENV,
            "HOME": str(home),
            "TMPDIR": str(batch),
            "PIP_CONFIG_FILE": "/dev/null",
            "PYTHONDONTWRITEBYTECODE": "1",
            "USER": account.pw_name,
            "LOGNAME": account.pw_name,
        }
        for key in ("CONFIG", "DATA", "CACHE", "STATE"):
            directory = home / key.lower()
            directory.mkdir(mode=0o700)
            env[f"XDG_{key}_HOME"] = str(directory)
        if preparation is not None:
            env.update(_reviewed_git_env(source, runner))
        copies = {
            "exercise": inputs / "exercise.py",
            "wheel": dist / paths["wheel"].name,
            "sdist": dist / paths["sdist"].name,
            "opencode_v2": inputs / "opencode",
            "image_archive": inputs / "image.archive",
        }
        if workspace_v2:
            copies["preflight_image_archive"] = inputs / "preflight-image.archive"
        for key, path, limit, digest in (
            ("exercise", exercise, _MIB, exercise_sha),
            ("wheel", paths["wheel"], 48 * _MIB, args.expect_wheel_sha256),
            ("sdist", paths["sdist"], 64 * _MIB, args.expect_sdist_sha256),
            ("opencode_v2", paths["opencode_v2"], 512 * _MIB, native_sha),
            *(
                (key, paths[key], _IMAGE_MAX, digest)
                for key, digest in image_pins.items()
            ),
        ):
            read_pin(path, maximum=limit, expected=digest, copy_to=copies[key])
        fixture_dir = inputs / "live-fixtures"
        fixture_pins = fixture_inputs(source_git, source, fixture_dir)
        provider_dir = inputs / "provider-fixtures"
        provider_pins = copy_provider_inputs(source_git, source, provider_dir)
        interpreter = Path(sys.executable).resolve(strict=True)
        full_checks = preparation is None or preparation.full_checks
        pycache = batch / "unused-bytecode-prefix"
        scope = {
            "commit": identity["commit"],
            "release_channel": args.expect_channel,
            "wheel_sha256": args.expect_wheel_sha256,
            "sdist_sha256": args.expect_sdist_sha256,
        }
        result["artifacts"] = scope
        if full_checks:
            phase = "source-channel-and-build-only-package-checks"
            _source_package_checks(
                contract,
                source,
                source_git,
                interpreter,
                env,
                batch,
                dist,
                pycache,
                identity,
                profile,
                args,
                copies,
                result["checks"],
                progress,
            )

        viewport_versions = dependency_payloads = dependency_pins = None
        if workspace_v2:
            phase = "viewport-dependency-inputs"
            stage_test_wheels(
                contract,
                batch,
                paths["test_deps_dir"],
                args.expect_test_deps_sha256,
                retain_manifest=True,
            )
            viewport_versions, dependency_payloads, dependency_pins = (
                viewport_dependencies(contract, batch, args.expect_test_deps_sha256)
            )
        if full_checks:
            phase = "security-evidence-policy"
            result["security"] = security_checks(
                contract,
                scanner,
                paths["security_dir"],
                args.expect_security_sha256,
                scope,
                batch / "security",
                viewport_versions=viewport_versions,
            )
            require(
                all(
                    value == "passed" for value in result["security"]["policy"].values()
                )
            )
            result["checks"]["security_evidence_policy"] = "passed"

        phase = "wheel-source-and-install"
        package, data = wheel_members(copies["wheel"], identity, source_git)
        require(package.get("web_studio_installed.py") == wrapper_sha)
        environment = batch / "installation"
        command(
            [interpreter, "-I", "-B", "-m", "venv", environment],
            env,
            batch,
            seconds=100,
        )
        python, launcher = (environment / "bin" / name for name in ("python", "oc-box"))
        pip_install(python, [copies["wheel"]], env, batch)
        # pip 25+ explicitly chmods console scripts (0755) ignoring umask 0077;
        # keep the private guest installation strictly owner-only.
        for item in environment.rglob("*"):
            info = item.lstat()
            if not stat.S_ISLNK(info.st_mode) and info.st_mode & 0o7077:
                item.chmod(stat.S_IMODE(info.st_mode) & ~0o7077)
        if workspace_v2:
            site = installed_package_root(python, env, batch, viewport=True).parent
            install_viewport_dependencies(site, dependency_payloads)
        launcher_sha = verify_install(
            python,
            launcher,
            package,
            data,
            identity["version"],
            env,
            batch,
            dependencies=dependency_pins,
        )
        result["checks"]["wheel_matches_source_and_noneditable_install"] = "passed"

        if full_checks:
            phase = "source-and-native-regressions"
            _source_regressions(
                contract,
                source,
                interpreter,
                env,
                batch,
                paths,
                pycache,
                source_git,
                workspace_v2,
                copies,
                args,
                native_sha,
                result["checks"],
                progress,
            )

        phase = "browser-versions"
        versions = {
            name: version_browser(paths[name], name, env, batch)
            for name in active_browsers
        }
        phase = "final-input-recheck"
        for name, digest in executable_shas.items():
            system_elf(paths[name], digest)
        require(
            read_pin(podman, maximum=512 * _MIB, expected=podman_sha)[0] == podman_sha
        )
        require(
            source_snapshot(
                history,
                clean_git(source, args.expect_commit, trusted_guest_checkout=trusted),
                source,
                args.expect_commit,
            )
            == identity
        )
        clean_git(runner, args.expect_runner_commit, trusted_guest_checkout=trusted)
        prerequisite._host_guard()
        if preparation is not None:
            system_elf(podman, args.expect_guest_podman_sha256)
        phase = "handoff-receipt"
        receipt = batch / "admission.json"
        report = {
            "format": formats["handoff"] if formats else _FORMAT,
            **profile_fields,
            "scope": "admission-only",
            "external_acceptance_established": False,
            "source": result["source"],
            "runner": {"commit": args.expect_runner_commit, "sha256": runner_pins},
            "exercise_sha256": exercise_sha,
            "exercise_fixtures_sha256": fixture_pins,
            "exercise_provider_donors_sha256": provider_pins,
            "manager_oracle_sha256": oracle_sha,
            "wheel_sha256": args.expect_wheel_sha256,
            "sdist_sha256": args.expect_sdist_sha256,
            "launcher_sha256": launcher_sha,
            "installation_package_sha256": package,
            "installation_data_sha256": data,
            "retained_wrapper_sha256": wrapper_sha,
            "image_archive_sha256": args.expect_image_sha256,
            "native_sha256": native_sha,
            "podman_executable_sha256": podman_sha,
            "test_deps_sha256": args.expect_test_deps_sha256,
            "security_sha256": args.expect_security_sha256,
            "browser_order": list(active_browsers),
            "browsers": {
                name: {
                    "version": versions[name],
                    "executable_sha256": executable_shas[name],
                }
                for name in active_browsers
            },
        }
        if workspace_v2:
            report[contract.VIEWPORT_DEPENDENCY_PINS] = dependency_pins
            report[contract.PREFLIGHT_IMAGE_PIN] = args.expect_preflight_image_sha256
            if args.allow_operator_original_send:
                report[contract.OPERATOR_ORIGINAL_POLICY] = True
        if profile:
            contract.require_workspace_only_handoff(report, profile=profile)
        new_json(receipt, report)
        receipt_sha = read_pin(receipt, maximum=_ADMISSION_MAX)[0]
        result["admission_sha256"] = receipt_sha
        phase = "exercise-handoff"
        read_pin(copies["exercise"], maximum=_MIB, expected=exercise_sha)
        for name, digest in fixture_pins.items():
            read_pin(fixture_dir / name, maximum=_MIB, expected=digest)
        check_provider_inputs(source_git, source, provider_dir, provider_pins)
        read_pin(copies["opencode_v2"], maximum=512 * _MIB, expected=native_sha)
        for key, digest in image_pins.items():
            read_pin(copies[key], maximum=_IMAGE_MAX, expected=digest)
        if preparation is not None:
            preparation.finish(
                receipt_sha, launcher_sha, result["checks"], result.get("security")
            )
            return 0
        exercise_argv = _exercise_argv(
            source,
            runner,
            batch,
            identity["commit"],
            podman,
            paths,
            workspace_v2=workspace_v2,
        )
        if workspace_v2:
            phase = "live-case-workers-unavailable"
            raise Refused()
        code, cancelled = exercise_once(interpreter, exercise_argv, env, batch)
        result["exercise_exit"] = code
        result["exercise_cancelled"] = cancelled
        phase = "live-observations"
        complete = False
        if code is not None:
            read_pin(receipt, maximum=_ADMISSION_MAX, expected=receipt_sha)
            evidence_path = batch / contract.LIVE_REPORT
            info = evidence_path.lstat()
            require(info.st_uid == os.getuid() and not info.st_mode & 0o077)
            _, evidence = read_pin(evidence_path, maximum=64 * 1024, read=True)
            if profile:
                result["observations"], complete = contract.workspace_only_observations(
                    evidence, report, receipt_sha, oracle, profile=profile
                )
            else:
                result["observations"], complete = contract.observations(
                    evidence, report, receipt_sha, oracle
                )
        require(code == 0 and not cancelled and complete)
        phase = "final-source-and-install-recheck"
        require(
            source_snapshot(
                history,
                clean_git(source, args.expect_commit),
                source,
                args.expect_commit,
            )
            == identity
            and verify_install(
                python,
                launcher,
                package,
                data,
                identity["version"],
                env,
                batch,
                dependencies=dependency_pins,
            )
            == launcher_sha
        )
        for name, digest in executable_shas.items():
            system_elf(paths[name], digest)
        for key, limit, digest in (
            ("exercise", _MIB, exercise_sha),
            ("wheel", 48 * _MIB, args.expect_wheel_sha256),
            ("sdist", 64 * _MIB, args.expect_sdist_sha256),
            ("opencode_v2", 512 * _MIB, native_sha),
        ):
            read_pin(copies[key], maximum=limit, expected=digest)
        read_pin(podman, maximum=512 * _MIB, expected=podman_sha)
        check_provider_inputs(source_git, source, provider_dir, provider_pins)
        clean_git(runner, args.expect_runner_commit)
        prerequisite._host_guard()
        result.update(verdict="PASS", external_acceptance_established=True)
        if profile:
            contract.require_workspace_only_pass_result(
                result, args.expect_runner_commit, manager_checks, profile=profile
            )
        new_json(batch / "result.json", result)
    except (Exception, KeyboardInterrupt):
        if preparation is not None:
            return 1
        print(f"Studio installed batch INCOMPLETE: {phase}", file=sys.stderr)
        if result is not None:
            result.update(
                verdict="INCOMPLETE",
                external_acceptance_established=False,
                boundary=phase,
            )
            try:
                new_json(batch / "result.json", result)
            except OSError:
                print(
                    "Studio batch result could not be recorded safely.", file=sys.stderr
                )
        if batch is not None:
            print(
                f"Retained private batch directory name: {batch.name}", file=sys.stderr
            )
        return 1
    print(f"Studio installed batch PASS: {batch.name}")
    return 0


def _source_package_checks(
    contract,
    source,
    source_git,
    interpreter,
    env,
    batch,
    dist,
    pycache,
    identity,
    profile,
    args,
    copies,
    checks,
    progress,
):
    progress("source-channel-identity")
    release_script = "tools/check_release.py"
    artifact_script = "tools/check_release_artifacts.py"
    package_script = "tools/check_package.py"
    for relative in (release_script, artifact_script, package_script):
        source_file(source_git, source, relative)
    release = contract.load_json(
        command(
            [interpreter, "-I", "-S", "-B", source / release_script, "--root", source],
            env,
            source,
        )
    )
    require(
        release["publish_validated"] is False
        and release["release_channel"] == args.expect_channel
        and release.get("studio_profile") == profile
        and all(
            release[key] == identity[key]
            for key in ("commit", "version", "commit_count", "dirty")
        )
    )
    checks["source_channel_identity"] = "passed"
    progress("build-only-package-checks")
    identity_path = batch / "build-identity.json"
    new_json(identity_path, release)
    run_script(
        interpreter,
        source,
        artifact_script,
        pycache,
        env,
        dist,
        "--root",
        source,
        "--identity",
        identity_path,
    )
    # No extras: those fetch from PyPI.
    run_script(interpreter, source, package_script, pycache, env, dist, seconds=240)
    read_pin(copies["wheel"], maximum=48 * _MIB, expected=args.expect_wheel_sha256)
    read_pin(copies["sdist"], maximum=64 * _MIB, expected=args.expect_sdist_sha256)
    checks["build_only_wheel_and_sdist"] = "passed"


def _source_regressions(
    contract,
    source,
    interpreter,
    env,
    batch,
    paths,
    pycache,
    source_git,
    workspace_v2,
    copies,
    args,
    native_sha,
    checks,
    progress,
):
    progress("source-regressions")
    for relative in ("tools/build_docs.py", *_NATIVE_TESTS.values()):
        source_file(source_git, source, relative)
    require(
        all(
            shutil.which(name, path=env["PATH"]) for name in ("node", "makeinfo", "age")
        )
    )
    if workspace_v2:
        read_pin(copies["wheel"], maximum=48 * _MIB, expected=args.expect_wheel_sha256)
    test_python = source_test_python(
        contract,
        interpreter,
        env,
        batch,
        paths["test_deps_dir"],
        args.expect_test_deps_sha256,
        staged=workspace_v2,
        app_wheel=copies["wheel"] if workspace_v2 else None,
    )
    with source_probe_environment(env, workspace_v2=workspace_v2) as probe_env:
        unit = contract.load_json(
            command(
                [
                    test_python,
                    "-I",
                    "-B",
                    "-X",
                    f"pycache_prefix={pycache}",
                    "-c",
                    _UNIT,
                    source,
                ],
                probe_env,
                source,
                # Full source discovery took about 26 minutes in development.
                seconds=2400 if workspace_v2 else 900,
            )
        )
    require(
        type(unit) is dict
        and unit.keys() == {"ran", "skipped"}
        and all(type(value) is int for value in unit.values())
        and 0 <= unit["skipped"] < unit["ran"] <= 100_000
    )
    checks["source_regressions"] = unit
    progress("manuals-and-completion")
    run_script(interpreter, source, "tools/build_docs.py", pycache, env, "--check")
    command(
        ["/usr/bin/bash", "-n", source / "completions/oc-box"], env, source, quiet=True
    )
    checks["manuals_and_completion"] = "passed"
    progress("stock-native-regressions")
    read_pin(copies["opencode_v2"], maximum=512 * _MIB, expected=native_sha)
    with source_probe_environment(env, workspace_v2=workspace_v2) as probe_env:
        for checkpoint, relative in _NATIVE_TESTS.items():
            native_args = ["--opencode", copies["opencode_v2"]]
            if checkpoint == "native-stopped-history":
                native_args.extend(("--release", "2.4.1"))
            run_script(
                test_python,
                source,
                relative,
                pycache,
                probe_env,
                *native_args,
                seconds=240,
                source_imports=workspace_v2,
            )
            checks[checkpoint] = "passed"


def _exercise_argv(source, runner, batch, commit, podman, paths, *, workspace_v2):
    inputs = batch / "inputs"
    return [
        inputs / "exercise.py",
        "--source",
        source,
        "--expect-commit",
        commit,
        "--runner",
        runner,
        "--batch",
        batch,
        "--admission",
        batch / "admission.json",
        "--fixture-dir",
        inputs / "live-fixtures",
        "--oc-box",
        batch / "installation/bin/oc-box",
        "--opencode-v2",
        inputs / "opencode",
        "--image-archive",
        inputs / "image.archive",
        *(
            ("--preflight-image-archive", inputs / "preflight-image.archive")
            if workspace_v2
            else ()
        ),
        "--podman",
        podman,
        *(item for name in _BROWSERS for item in ("--" + name, paths[name])),
    ]


if __name__ == "__main__":
    sys.exit(main())

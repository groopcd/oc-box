#!/usr/bin/env python3
"""Verify the empty private store prerequisite for the external Studio chat fixture.

Run on a disposable non-root, loopback-only Linux host, with python3 -I -S -B
and a separate clean --source checkout. This only asks Podman for store info.
It never starts OpenCode, provisions an image or container, resumes a fixture,
or removes resources. A successful preflight is not chat or drain acceptance.
"""

import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import resource
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
from types import ModuleType
from unittest.mock import patch


_FORMAT = "oc-box-studio-guest-host-preflight-v1"
_REPORT = "studio-guest-preflight.json"
_NATIVE_SHA = "ec93043f18f8a6b4d8e71ec9260e292ba6f91b66b142782135d40f0b58b0c152"
_NATIVE_SIZE = 275163312
_INFO = ("podman", "--remote=false", "info", "--format", "json")


class Refused(ValueError):
    """Fixed stage failures; do not print subprocess or input details."""


def _require(condition):
    if not condition:
        raise Refused()


def _host_guard():
    _require(
        sys.platform == "linux"
        and os.uname().machine == "x86_64"
        and os.getuid() == os.geteuid() != 0
        and os.getgid() == os.getegid()
        and os.environ.get("OC_BOX_CONTAINER") != "1"
        and "container" not in os.environ
        and not any(
            os.path.lexists(name) for name in ("/.dockerenv", "/run/.containerenv")
        )
    )
    _require([name for _, name in socket.if_nameindex()] == ["lo"])
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        flags = fcntl.ioctl(probe, 0x8913, struct.pack("16s24x", b"lo"))  # SIOCGIFFLAGS
        _require(struct.unpack_from("H", flags, 16)[0] & 1)


def _history_helper(path):
    """Execute only the trusted runner companion's source, never cached bytecode."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        _require(stat.S_ISREG(os.fstat(fd).st_mode))
        data = stream.read(1024 * 1024 + 1)
        _require(0 < len(data) <= 1024 * 1024)
    module = ModuleType("_studio_preflight_history")
    module.__file__ = str(path)
    exec(compile(data, str(path), "exec"), module.__dict__)
    return module, hashlib.sha256(data).hexdigest()


def _native_digest(path):
    """Check only the fixture input bytes, without executing the artifact."""

    def stamp(info):
        return (
            info.st_dev,
            info.st_ino,
            info.st_size,
            info.st_mtime_ns,
            info.st_ctime_ns,
        )

    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        _require(
            stat.S_ISREG(info.st_mode)
            and info.st_size == _NATIVE_SIZE
            and info.st_mode & stat.S_IXUSR
            and not info.st_mode & 0o6022
        )
        digest = hashlib.sha256()
        remaining = _NATIVE_SIZE
        while remaining:
            block = stream.read(min(remaining, 1024 * 1024))
            _require(block)
            digest.update(block)
            remaining -= len(block)
        _require(
            not stream.read(1)
            and stamp(os.fstat(fd)) == stamp(path.lstat()) == stamp(info)
        )
        value = digest.hexdigest()
        _require(value == _NATIVE_SHA)
        return value


def _private_parent(history, path, source, runner):
    parent = history.fresh_parent(path)
    info = parent.stat()
    _require(
        info.st_uid == os.getuid()
        and not info.st_mode & 0o077
        and not parent.is_relative_to(source)
        and not parent.is_relative_to(runner)
        and not any(
            os.path.lexists(point / ".oc-box-id") for point in (parent, *parent.parents)
        )
    )
    return parent


def _system_podman():
    selected = shutil.which("podman", path=os.defpath)
    _require(selected is not None)
    binary = Path(selected).resolve(strict=True)
    info = binary.stat()
    _require(
        stat.S_ISREG(info.st_mode)
        and info.st_uid == 0
        and not info.st_mode & 0o6022
        and binary.is_relative_to("/usr")
    )
    return binary


def _store_empty(info):
    store = info["store"]
    options = store.get("graphOptions")
    _require(
        store.get("transientStore") is False
        and type(options) is dict
        and not any("additionalimagestores" in name.lower() for name in options)
    )
    for kind, fields in (
        ("containerStore", ("number", "running", "paused", "stopped")),
        ("imageStore", ("number",)),
    ):
        for field in fields:
            value = store[kind].get(field)
            _require(type(value) is int and value == 0)


def _verify_store(fixture, root):
    """Only these two info calls may go to the engine, with private selectors."""
    runtime = root / "runtime"

    def runtime_identity():
        info = runtime.lstat()
        _require(
            stat.S_ISDIR(info.st_mode)
            and info.st_uid == os.getuid()
            and not info.st_mode & 0o077
        )
        return info.st_dev, info.st_ino

    stamp = runtime_identity()
    # Do not let Podman share the user's runtime directory, pause state, bus
    # or inherited selector. The native wrapper restores the verified private
    # configs even in the allowlisted environment used by the real owner.
    environment = fixture.isolated_env(
        root, {"XDG_RUNTIME_DIR": str(runtime), "PATH": os.defpath}
    )
    with patch.dict(os.environ, environment, clear=True):
        for index, env in enumerate((environment, fixture.box.maintenance_host_env())):
            fixture.validate_fixture(root)
            _require(runtime_identity() == stamp)
            _require(not fixture.workspace_records(root))
            fixture.require_runtime_boot(root, allow_uninitialized=index == 0)
            result = fixture.box.run(
                list(_INFO),
                env=env,
                cwd=root,
                stdin=subprocess.DEVNULL,
                capture=True,
                private=True,
                timeout=30,
            )
            value = json.loads(result.stdout)
            fixture.validate_store_info(root, value, root / "temporary")
            _store_empty(value)
        fixture.validate_fixture(root)
        _require(runtime_identity() == stamp)
        fixture.require_runtime_boot(root)


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Studio guest preflight: invalid-options\n")


def main(argv=None):
    parser = _Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--expect-commit", required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--opencode-v2", type=Path, required=True)
    parser.add_argument("--confirm-disposable-host", action="store_true", required=True)
    args = parser.parse_args(argv)
    phase = "host-only"
    root = None
    try:
        _host_guard()
        phase = "isolated-python-required"
        _require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode)
        phase = "source-pin"
        runner = Path(__file__).resolve(strict=True)
        helper = runner.with_name("test_session_sync_podman.py")
        history, helper_sha = _history_helper(helper)
        runner_sha = history.file_hash(runner)
        source = history.safe_path(args.source)
        _require(not runner.is_relative_to(source))
        # Pin Git discovery; do not clear host/container markers before guards.
        with patch.dict(os.environ, {"PATH": os.defpath}):
            history.host_guard()
            loaded = history.load_source(source, args.expect_commit)
        loaded.fixture.host_guard()

        def recheck_source():
            with patch.dict(os.environ, {"PATH": os.defpath}):
                _require(
                    history.source_snapshot(source, args.expect_commit)
                    == loaded.identity
                )
            _require(
                history.file_hash(runner) == runner_sha
                and history.file_hash(helper) == helper_sha
            )

        phase = "placement"
        parent = _private_parent(history, args.work_dir, source, runner.parents[1])
        phase = "native-artifact"
        binary = history.safe_path(args.opencode_v2)
        _require(not binary.is_relative_to(source))
        native_sha = _native_digest(binary)
        phase = "system-podman"
        podman = _system_podman()
        phase = "private-store"
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        f = loaded.fixture
        old_umask = os.umask(0o077)
        try:
            root = Path(
                tempfile.mkdtemp(prefix=f.PREFIX + "studio-preflight-", dir=parent)
            )
            f.prepare_root(root, "tumbleweed", profiled=True)
            (root / "runtime").mkdir(mode=0o700)
            f.prepare_podman_cli(root, podman)
            phase = "source-recheck"
            recheck_source()
            phase = "private-store"
            _verify_store(f, root)
            phase = "source-recheck"
            recheck_source()
            phase = "preflight-report"
            f.write_json_new(
                root / _REPORT,
                {
                    "format": _FORMAT,
                    "scope": "empty-store-only",
                    "external_chat_acceptance": False,
                    "source": loaded.identity,
                    "runner_sha256": runner_sha,
                    "history_helper_sha256": helper_sha,
                    "native_input": {
                        "version": "2.4.1",
                        "sha256": native_sha,
                        "executed": False,
                    },
                },
            )
        finally:
            os.umask(old_umask)
    except (Exception, KeyboardInterrupt):
        print(f"Studio guest preflight refused: {phase}", file=sys.stderr)
        if root is not None:
            print(f"Retained preflight directory name: {root.name}", file=sys.stderr)
        return 1
    print(f"Empty-store preflight only (no chat acceptance): {root.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

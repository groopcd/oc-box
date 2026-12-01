#!/usr/bin/env python3
"""Installed Studio exercise: frozen handoff and private empty-store boundary.

Run only as the external batch runner's child. The live case drivers are not
yet enabled. An admitted handoff by itself is always INCOMPLETE.
"""

import argparse
from contextlib import contextmanager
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
import pwd
import re
import resource
import stat
import subprocess
import sys
import tempfile
from types import ModuleType, SimpleNamespace


_MIB = 1024**2
_COMMIT = re.compile(r"[a-f0-9]{40}")
_RUNNER = "tools/run_studio_external_acceptance.py"
_EXERCISE = "tools/exercise_studio_installed_podman.py"
_FIXTURE_PACKAGE = "_installed_studio_fixture"
_BROWSERS = ("brave", "firefox")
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


def host_process():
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
    null = os.stat("/dev/null")
    require(
        all(
            stat.S_ISCHR(info.st_mode) and info.st_rdev == null.st_rdev
            for info in (os.fstat(fd) for fd in (0, 1, 2))
        )
    )
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)


def parent_options(runner_path):
    """Bind the receipt to the documented live runner, not a standalone CLI."""
    pid = os.getppid()
    peer = Path("/proc") / str(pid)
    require(
        peer.stat().st_uid == os.getuid()
        and (peer / "exe").resolve(strict=True)
        == Path(sys.executable).resolve(strict=True)
    )
    with (peer / "cmdline").open("rb") as stream:
        raw = stream.read(16 * 1024 + 1)
    require(len(raw) <= 16 * 1024 and raw.endswith(b"\0"))
    command = [os.fsdecode(arg) for arg in raw[:-1].split(b"\0")]
    require(
        command[1:5] == ["-I", "-S", "-B", str(runner_path)] and os.getppid() == pid
    )
    confirms = {"--confirm-disposable-host", "--confirm-frozen-candidate"}
    opts = {}
    args = iter(command[5:])
    for name in args:
        require(re.fullmatch(r"--[a-z][a-z0-9-]*", name) and name not in opts)
        opts[name] = True if name in confirms else next(args)
    require(confirms <= opts.keys())
    return pid, opts


def bootstrap_runner(path, commit):
    """Load verified Git bytes, with no checkout on sys.path."""
    require(_COMMIT.fullmatch(commit))
    data = subprocess.run(
        [
            "/usr/bin/git",
            "--no-replace-objects",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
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
    runner = ModuleType("_installed_studio_runner")
    runner.__file__ = str(path)
    exec(compile(data, str(path), "exec"), runner.__dict__)
    digest = hashlib.sha256(data).hexdigest()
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


def admit_placement(args, runner, prerequisite, history, opts):
    prerequisite._host_guard()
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
    require(os.environ == env)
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
    if profile is not None:
        contract.require_workspace_only_handoff(receipt, profile=profile)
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
    site = (
        venv
        / f"lib/python{sys.version_info.major}.{sys.version_info.minor}/site-packages"
    )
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
    if receipt.get("profile") == contract.WORKSPACE_ONLY_V2_PROFILE:
        _, _, dependencies = runner.viewport_dependencies(
            contract, args.batch, receipt["test_deps_sha256"]
        )
        require(dependencies == receipt[contract.VIEWPORT_DEPENDENCY_PINS])
        runner.verify_viewport_install(site, dependencies)
    return site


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
    exercise = Path(__file__)
    private(exercise, read_only=True)
    runner.read_pin(exercise, maximum=_MIB, expected=receipt["exercise_sha256"])
    runner.source_file(
        source_git, args.source, _EXERCISE, expected=receipt["exercise_sha256"]
    )
    fixtures = receipt["exercise_fixtures_sha256"]
    require(type(fixtures) is dict and len(fixtures) <= 64)
    tracked = source_git(
        "ls-tree", "-r", "--name-only", "-z", "HEAD", "--", runner._FIXTURES
    ).split(b"\0")
    require(
        {record.decode("ascii") for record in tracked if record}
        == {f"{runner._FIXTURES}/{name}" for name in fixtures}
        and {path.name for path in args.fixture_dir.iterdir()} == fixtures.keys()
    )
    for name, digest in fixtures.items():
        require(
            re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,100}", name)
            and name not in runner._PROVIDER_DONORS
            and type(digest) is str
            and runner._SHA.fullmatch(digest)
        )
        path = args.fixture_dir / name
        private(path, read_only=True)
        runner.read_pin(path, maximum=_MIB, expected=digest)
        runner.source_file(
            source_git, args.source, f"{runner._FIXTURES}/{name}", expected=digest
        )
    runner.check_provider_inputs(
        source_git,
        args.source,
        args.batch / "inputs/provider-fixtures",
        receipt["exercise_provider_donors_sha256"],
    )

    require(
        type(receipt["browsers"]) is dict
        and receipt["browsers"].keys() == set(_BROWSERS)
    )
    browser_ids = set()
    for name in _BROWSERS:
        path = getattr(args, name)
        row = receipt["browsers"][name]
        require(
            Path(opts["--" + name]) == path
            and type(row) is dict
            and row.keys() == {"version", "executable_sha256"}
            and row["executable_sha256"] == opts[f"--expect-{name}-sha256"]
        )
        prefix, suffix = {
            "brave": ("Brave Browser", r"(?: Chromium: [0-9]+(?:\.[0-9]+){1,4})?"),
            "firefox": ("Mozilla Firefox", r"(?:esr)?"),
        }[name]
        require(
            re.fullmatch(rf"{prefix} [0-9]+(?:\.[0-9]+){{1,4}}{suffix}", row["version"])
        )
        runner.system_elf(path, row["executable_sha256"])
        info = path.stat()
        browser_ids.add((info.st_dev, info.st_ino))
    require(len(browser_ids) == len(_BROWSERS))


class _FixtureImports:
    """Resolve reviewed Python bytes without using a checkout or venv search path."""

    def __init__(self, handoff, stdlib):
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
    """Reserve the sealed import lifetime for a future admitted case driver."""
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


def require_live_drivers(_handoff):
    # Replace only with exact binding to a reviewed stock graphical adapter
    # and production case drivers. A fixture manifest or a caller's boolean
    # cannot authorize provision or grant fallback behavior.
    raise LiveDriversUnavailable()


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


def main(argv=None):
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
    parser.add_argument("--expect-commit", required=True)
    args = parser.parse_args(argv)
    phase = "disposable-runner-child"
    try:
        host_process()
        runner_path = canonical(args.runner / _RUNNER)
        parent, opts = parent_options(runner_path)
        require(
            args.expect_commit == opts["--expect-commit"]
            and args.source == Path(opts["--source"])
            and not args.source.is_relative_to(args.runner)
            and not args.runner.is_relative_to(args.source)
        )
        phase = "runner-pin"
        commit = opts["--expect-runner-commit"]
        runner, runner_sha = bootstrap_runner(runner_path, commit)
        runner_git = runner.clean_git(args.runner, commit)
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
        phase = "private-placement"
        mount = admit_placement(args, runner, prerequisite, history, opts)
        phase = "tracked-acceptance-profile"
        source_git = runner.clean_git(canonical(args.source), args.expect_commit)
        profile = runner.source_profile(source_git, contract)
        phase = "admission-pin"
        receipt_sha, receipt = admission(
            args, runner, contract, opts, pins, profile=profile
        )
        phase = "frozen-source-and-wheel"
        identity = runner.source_snapshot(
            history, source_git, args.source, args.expect_commit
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
        phase = "external-input-pin"

        def recheck_inputs():
            runner.read_pin(
                args.admission, maximum=runner._ADMISSION_MAX, expected=receipt_sha
            )
            current_git = runner.clean_git(args.source, args.expect_commit)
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

        site = recheck_inputs()
        oracle, _ = runner.companion(
            args.source / runner._MANAGER_ORACLE,
            source_git,
            args.source,
            expected=receipt["manager_oracle_sha256"],
        )
        if profile:
            contract.workspace_only_oracle(oracle, profile)
        else:
            require(callable(oracle.gaps))
        require(os.getppid() == parent)
        handoff = SimpleNamespace(
            args=args,
            runner=runner,
            prerequisite=prerequisite,
            identity=identity,
            receipt=receipt,
            site=site,
            mount=mount,
            parent=parent,
            oracle=oracle,
            profile=profile,
            recheck_inputs=recheck_inputs,
        )

        # No reviewed graphical adapter or production case driver has been
        # integrated. Pinning stock browser bytes and having the browser oracle
        # is NOT adapter verification. Never invoke prepare_empty_store here,
        # or use a manual verdict, a smoke DOM, or the preflight as live evidence.
        phase = "live-drivers-unavailable"
        try:
            require_live_drivers(handoff)
        except LiveDriversUnavailable:
            report_refusal(handoff, contract, receipt_sha)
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

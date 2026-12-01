"""Fixture-only proof of an empty installed-Studio browser case store.

The trusted disposable desktop VM supervisor must allocate a fresh account and
exclusive guest storage for each browser case. This profile uses `studio-brave`
and `studio-firefox`, with their real passwd homes under the root-owned
`/var/lib/oc-box-studio-fixture`. Each account needs its own normal login runtime
and an initialized, current-boot stock Podman store. The supervisor must not
rehome a store, reuse an account, admit concurrent Podman clients, or change
the system engine under a running case. The caller still owns VM, artifact,
desktop, network and final custody admission.

One unprivileged batch process cannot select both accounts. Use separate
case workers in those desktop accounts, or separate disposable guests with
independently verified fresh writable disks. The live supervisor must bind
the case observations to those deployments; an operator-supplied receipt or
a different hash alone does not establish distinct stores.

This verifier uses the installed engine's unforced selection and only native
info and list queries. Podman may touch runtime metadata even on those queries.
It does not provision, reset, clean up, or open a browser.
"""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import stat
from time import monotonic

from oc_box import entrypoint_migration, history_overlap_engine, history_overlap_remote
from oc_box import oc_box as box
from oc_box import workspace_podman, workspace_uninstall


_CASE_HOMES = Path("/var/lib/oc-box-studio-fixture")
_ACCOUNTS = {"brave": "studio-brave", "firefox": "studio-firefox"}
_PODMAN = "/usr/bin/podman"
_BOOT_ID = "/proc/sys/kernel/random/boot_id"
_BOOT = re.compile(rb"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\n")
_SHA = re.compile(r"[a-f0-9]{64}")
_VERSION = re.compile(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}")
_INFO = ("info", "--format", "json")
_INVENTORIES = (
    ("ps", "--all", "--external", "--no-trunc", "--format", "{{.ID}}"),
    ("volume", "ls", "--format", "{{.Name}}"),
    ("image", "ls", "--all", "--no-trunc", "--format", "{{.ID}}"),
)
_ENGINE_LIMIT = 512 * 1024**2
_REFUSAL = "Studio stock browser store was not verified."
_BIND_ERRORS = (
    AttributeError,
    OSError,
    KeyError,
    TypeError,
    ValueError,
    box.BoxError,
    history_overlap_remote.RemoteWitnessError,
)


class StockStoreRefused(ValueError):
    """Fixed refusal; no native output, paths, or boot ID in the diagnostic."""


def _require(condition):
    if not condition:
        raise StockStoreRefused(_REFUSAL)


def _covers(root, *children):
    # Pins already checked every path component without following links.
    # st_dev alone would admit a bind mount of a retained store.
    return all(
        pin.stamp[0] == root.stamp[0] and pin.stamp[2] == root.stamp[2]
        for pin in children
    )


def _check_binary(pin, wanted):
    info = os.fstat(pin.fd)
    _require(
        stat.S_ISREG(info.st_mode)
        and info.st_mode & 0o111
        and not info.st_mode & 0o6000
        and 4 <= info.st_size <= _ENGINE_LIMIT
    )
    with open(f"/proc/self/fd/{pin.fd}", "rb") as stream:
        magic = stream.read(4)
        _require(magic == b"\x7fELF")
        digest = hashlib.sha256(magic)
        remaining = info.st_size - len(magic)
        while remaining:
            data = stream.read(min(remaining, 1024**2))
            _require(data)
            digest.update(data)
            remaining -= len(data)
        _require(not stream.read(1) and digest.hexdigest() == wanted)
    pin.recheck()


@dataclass(frozen=True, repr=False)
class StockStoreProof:
    browser: str
    podman_version: str
    store_sha256: str
    _boot: bytes
    _uid: int
    _directories: frozenset[tuple[int, int]]


def require_distinct_same_guest(first, second):
    """Compare two live-supervisor observations from the same guest boot.

    Across guest boots the deployment supervisor must establish disk custody.
    A reboot alone gives no evidence that the disk/store is different.
    """
    _require(
        type(first) is StockStoreProof
        and type(second) is StockStoreProof
        and {first.browser, second.browser} == _ACCOUNTS.keys()
        and first._boot == second._boot
        and first._uid != second._uid
        and first._directories.isdisjoint(second._directories)
        and first.store_sha256 != second.store_sha256
    )


class _Pins:
    def __init__(self, stack, browser, wanted, disk_mount):
        self.environment = entrypoint_migration.engine_environment(box)
        self.uid = workspace_podman._host_uid(self.environment)
        account = pwd.getpwuid(self.uid)
        home = _CASE_HOMES / _ACCOUNTS[browser]
        runtime = Path(f"/run/user/{self.uid}")
        _require(
            os.getuid() == self.uid == account.pw_uid
            and os.getgid() == os.getegid()
            and account.pw_name == home.name
            and account.pw_dir == self.environment.get("HOME") == str(home)
            and self.environment.get("XDG_RUNTIME_DIR") == str(runtime)
        )
        graph = home / ".local/share/containers/storage"
        temp = runtime / "libpod/tmp"

        def pin(path, *, system=False, directory=True):
            owner = 0 if system else self.uid
            return workspace_podman._pin(
                stack, str(path), owner, owner=owner, directory=directory
            )

        proc = history_overlap_remote._open_proc(stack)
        self.boot_file = pin(_BOOT_ID, system=True, directory=False)
        _require(self.boot_file.stamp[2] == workspace_uninstall._mount_id(proc))
        self.boot = workspace_podman._read_pin(self.boot_file, 64)
        _require(_BOOT.fullmatch(self.boot))
        parent_pin, home_pin, runtime_pin = (
            pin(_CASE_HOMES, system=True),
            pin(home),
            pin(runtime),
        )
        graph_pin, run_pin, volume_pin, temp_pin = (
            pin(path)
            for path in (graph, runtime / "containers", graph / "volumes", temp)
        )
        self.alive = pin(temp / "alive", directory=False)
        self.roots = (graph_pin, run_pin, volume_pin)
        self.directories = (home_pin, runtime_pin, *self.roots, temp_pin)
        _require(
            not home_pin.stamp[-1] & 0o077
            and not runtime_pin.stamp[-1] & 0o077
            and _covers(parent_pin, home_pin, graph_pin, volume_pin)
            and _covers(runtime_pin, run_pin, temp_pin, self.alive)
            and disk_mount(home) == str(home_pin.stamp[2]).encode("ascii")
        )
        self.executable = pin(_PODMAN, system=True, directory=False)
        self.pins = (
            *self.directories,
            parent_pin,
            self.boot_file,
            self.alive,
            self.executable,
        )
        self.recheck()
        _check_binary(self.executable, wanted)

    def recheck(self):
        _require(entrypoint_migration.engine_environment(box) == self.environment)
        for pin in self.pins:
            pin.recheck()
        _require(
            workspace_podman._read_pin(self.boot_file, 64) == self.boot
            and workspace_podman._read_pin(self.alive, 64) == self.boot
        )

    def proof(self, browser, version):
        directories = [(pin.path, pin.stamp[:3]) for pin in self.directories]
        identity = json.dumps(directories, separators=(",", ":")).encode("ascii")
        digest = hashlib.sha256(b"studio-stock-store-v1\0" + self.boot + identity)
        return StockStoreProof(
            browser,
            version,
            digest.hexdigest(),
            self.boot,
            self.uid,
            frozenset(pin.stamp[:2] for pin in self.directories),
        )


def _empty_info(engine, deadline):
    info = engine._json(_INFO, deadline)
    _require(engine._config.require_local_store(info) == engine.profile)
    store = info["store"]
    for kind, fields in (
        ("containerStore", ("number", "running", "paused", "stopped")),
        ("imageStore", ("number",)),
    ):
        for field in fields:
            value = store[kind][field]
            _require(type(value) is int and value == 0)
    version = info["version"]["Version"]
    _require(type(version) is str and _VERSION.fullmatch(version))
    return version


@contextmanager
def verify_empty_stock_case(browser, *, podman_sha256, disk_mount):
    """Yield `(proof, recheck)` while the checked engine/store pins are live.

    Call only after the external host and input gates. `disk_mount` is the
    reviewed exercise's local block-mount check, with its normal fdinfo
    cross-check here. The exact owner environment must already be selected.
    `recheck` verifies binding only; emptiness is the pre-provision observation.
    """
    _require(
        type(browser) is str
        and browser in _ACCOUNTS
        and type(podman_sha256) is str
        and _SHA.fullmatch(podman_sha256)
    )
    with ExitStack() as stack:
        try:
            pins = _Pins(stack, browser, podman_sha256, disk_mount)
            pins.recheck()
            engine = stack.enter_context(
                history_overlap_engine.pin_local_witness_engine(pins.environment)
            )
            _require(
                dict(engine.environment) == pins.environment
                and engine.executable.path == _PODMAN
                and engine.executable.stamp == pins.executable.stamp
                and engine.profile == tuple(pin.path for pin in pins.roots)
                and tuple((pin.path, pin.stamp) for pin in engine._roots)
                == tuple((pin.path, pin.stamp) for pin in pins.roots)
            )
        except _BIND_ERRORS:
            raise StockStoreRefused(_REFUSAL) from None
        live = True

        def recheck():
            _require(live)
            try:
                pins.recheck()
                engine.recheck()
            except _BIND_ERRORS:
                raise StockStoreRefused(_REFUSAL) from None

        try:
            deadline = monotonic() + 30
            recheck()
            version = _empty_info(engine, deadline)
            for argv in _INVENTORIES:
                recheck()
                _require(not engine._query(argv, deadline, 4096).strip())
            recheck()
            _require(_empty_info(engine, deadline) == version)
            recheck()
        except _BIND_ERRORS:
            raise StockStoreRefused(_REFUSAL) from None
        try:
            yield pins.proof(browser, version), recheck
            recheck()
        finally:
            live = False

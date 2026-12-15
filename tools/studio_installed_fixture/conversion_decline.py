"""One installed conversion decline in the admitted loopback-only guest.

Call only from the sealed exercise's conversion-decline worker, with exclusive
custody of the guest account and its network namespace through owner retirement.
The supervisor must keep that namespace isolated: these are kernel readbacks,
not permission to change network policy or grant a different namespace access.
"""

from contextlib import ExitStack, closing, contextmanager
from dataclasses import dataclass
import errno
import fcntl
from hashlib import sha256
import json
import math
import os
from pathlib import Path
import pwd
import re
import select
import socket
import sqlite3
import sys
from threading import active_count, current_thread, main_thread
from time import monotonic
from types import FunctionType, SimpleNamespace
from unittest.mock import patch
from uuid import UUID

from oc_box import entrypoint_migration as migration
from oc_box import (
    history_recovery,
    studio_approval,
    workspace_control,
    workspace_podman,
)
from oc_box import oc_box as box
from oc_box import opencode_v2_io as native
from oc_box import web_studio_guest_durable_fence as fence
from oc_box import web_studio_guest_host_history as host_history
from oc_box import web_studio_guest_restore_delta as history

from . import conversion_owner as transport
from . import stock_store, workspace_setup


_CASE = "conversion-decline"
_STORE_NAME = "conversion-store"
_GRAPHROOT = "data/containers/storage"
_RUNROOT = "podman-run"
_VOLUMES = _GRAPHROOT + "/volumes"
_STATIC = _GRAPHROOT + "/libpod"
_ENGINE_TMP = "podman-tmp"
_STORE_DIRS = ("runtime", _GRAPHROOT, _RUNROOT, _VOLUMES, _ENGINE_TMP)
_BOOT_ID = re.compile(rb"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\n")
_DONOR = "tools/run_studio_read_only_podman.py"
_VERSION = "2.4.1"
_HEX = re.compile(r"[0-9a-f]{64}")
_VERSION_SHAPE = re.compile(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}")
_LEGACY = "exec sleep infinity"
_STOCK_NETWORK = "pasta:--no-map-gw,--map-host-loopback,169.254.1.2"
_DB = ".local/share/opencode/oc-box-v2.db"
_OS_MARKER = "oc-box-fixture-os-marker"
_PROJECT_MARKER = "fixture.txt"
_HOME_MARKER = "fixture-home.txt"
_MIB = 1024**2
_CLEANUP_SECONDS = 20


class DeclineRefused(ValueError):
    """A fixed diagnostic without PTY output, environment or guest paths."""


class DeclineUnreaped(DeclineRefused):
    """The exercise retains exact owner custody for supervisor disposition."""

    def __init__(self, owner):
        super().__init__("decline-owner-retirement-unverified")
        self.owner = owner


def _require(ok, category):
    if not ok:
        raise DeclineRefused(category)


def _within(deadline, seconds):
    return workspace_setup._until(deadline, seconds)


@dataclass(frozen=True, slots=True, repr=False)
class _Isolation:
    """Keep the exact upstream namespace and read back effective route denial."""

    net: int
    boot: bytes

    @classmethod
    def pin(cls, stack):
        fd = os.open("/proc/self/ns/net", os.O_RDONLY | os.O_CLOEXEC)
        stack.callback(os.close, fd)
        result = cls(fd, studio_approval.boot_identity())
        result.check()
        return result

    def check(self, pid=None):
        expected = os.fstat(self.net)
        _require(
            studio_approval.boot_identity() == self.boot
            and os.path.samestat(expected, os.stat("/proc/self/ns/net"))
            and socket.if_nameindex() == [(1, "lo")],
            "decline-upstream-namespace-unverified",
        )
        if pid is not None:
            _require(
                type(pid) is int
                and pid > 1
                and os.path.samestat(expected, os.stat(f"/proc/{pid}/ns/net")),
                "decline-owner-namespace-unverified",
            )
        for family, target in (
            (socket.AF_INET, ("192.0.2.1", 443)),
            (socket.AF_INET6, ("2001:db8::1", 443)),
        ):
            # Datagram connect does a kernel route lookup without sending a
            # packet, even if an unexpected external route is installed.
            with socket.socket(family, socket.SOCK_DGRAM) as probe:
                _require(
                    probe.connect_ex(target) == errno.ENETUNREACH,
                    "decline-external-route-present",
                )


def _pin(stack, path, *, directory=False, system=False):
    uid = os.getuid()
    return workspace_podman._pin(
        stack, str(path), uid, owner=0 if system else uid, directory=directory
    )


def _same_mount(root, *pins):
    _require(stock_store._covers(root, *pins), "decline-store-mount-changed")


def _new_file(path, value, mode=0o400):
    with path.open("xb") as stream:
        stream.write(value)
    path.chmod(mode)


@dataclass(frozen=True, slots=True, repr=False)
class _OrderedStore:
    pins: tuple[workspace_podman._Pin, ...]
    boot: bytes
    digest: str

    @property
    def root(self) -> Path:
        return Path(self.pins[0].path)

    @classmethod
    def pin(cls, stack, handoff, context, isolation, disk_mount):
        root = context.store_root
        boot = str(UUID(bytes=isolation.boot)).encode("ascii") + b"\n"
        _require(
            root == handoff.args.batch / _STORE_NAME
            and disk_mount(root) == handoff.mount
            and context.boot == boot,
            "decline-ordered-store-unverified",
        )
        pins = tuple(
            _pin(stack, path, directory=True)
            for path in (root, *(root / name for name in _STORE_DIRS))
        )
        _same_mount(pins[0], *pins[1:])
        _require(
            len({pin.stamp[:2] for pin in pins}) == len(pins)
            and all(not pin.stamp[-1] & 0o7077 for pin in pins),
            "decline-ordered-store-unverified",
        )

        # Inspect only the fixed reserved tree. No retained entries, links,
        # or existing boot marker can be handed to the first native call.
        _require_empty_store(root, os.getuid())
        # Match the supervisor's wire binding: role order, actual VFS
        # dev/inode IDs, canonical paths, and newline-terminated boot ID.
        # Mount IDs are checked locally above; a private CLONE_NEWNS mount
        # namespace assigns fresh mnt_ids to the same underlying filesystem.
        identity = [(pin.path, pin.stamp[:2]) for pin in pins]
        digest = sha256(
            b"studio-conversion-store-v2\0"
            + boot
            + json.dumps(identity, separators=(",", ":")).encode("ascii")
        ).hexdigest()
        _require(digest == context.store_sha256, "decline-store-digest-mismatch")
        result = cls(pins, boot, digest)
        result.recheck()
        return result

    def recheck(self):
        for pin in self.pins:
            pin.recheck()


def _require_empty_store(root, uid):
    paths = tuple(map(Path, _STORE_DIRS))
    for relative in {path for item in paths for path in (item, *item.parents)}:
        children = {
            item.parts[len(relative.parts)]
            for item in paths
            if relative in item.parents
        }
        with os.scandir(root / relative) as entries:
            for entry in entries:
                _require(
                    entry.name in children
                    and entry.is_dir(follow_symlinks=False)
                    and entry.stat(follow_symlinks=False).st_uid == uid,
                    "decline-store-not-empty",
                )
                children.remove(entry.name)
        _require(not children, "decline-store-not-empty")


def _environment(root, store_root):
    # Keep both explicit selectors and their normal XDG defaults identical.
    # The real launcher's maintenance helpers omit the explicit selectors.
    dirs = {
        "HOME": "host",
        "XDG_RUNTIME_DIR": "r",
        "XDG_CONFIG_HOME": "config",
        "XDG_DATA_HOME": "data",
        "XDG_STATE_HOME": "state",
        "XDG_CACHE_HOME": "cache",
        "OC_BOX_STATE_HOME": "registry",
        "TMPDIR": "tmp",
    }
    for name in (*dirs.values(), "bin"):
        (root / name).mkdir(mode=0o700)
    (store_root / _STATIC).mkdir(mode=0o700)
    config = root / "config/containers"
    config.mkdir(mode=0o700)
    storage, engine = _store_settings(store_root)
    _new_file(config / "storage.conf", storage)
    _new_file(config / "containers.conf", engine)
    user = pwd.getpwuid(os.getuid()).pw_name
    return {
        **{key: str(root / name) for key, name in dirs.items()},
        "PATH": f"{root / 'bin'}:/usr/bin",
        "USER": user,
        "LOGNAME": user,
        "CONTAINERS_CONF": str(config / "containers.conf"),
        "CONTAINERS_STORAGE_CONF": str(config / "storage.conf"),
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
        "LANG": "C.UTF-8",
        "TERM": "xterm-256color",
        "PYTHONDONTWRITEBYTECODE": "1",
        "OC_BOX_UPDATE_CHECKED": "1",
        "OPENCODE_DISABLE_MODELS_FETCH": "1",
        "OPENCODE_DISABLE_AUTOUPDATE": "1",
    }


def _store_settings(store_root):
    graph, runroot, volumes, temp = (
        json.dumps(str(store_root / name))
        for name in (_GRAPHROOT, _RUNROOT, _VOLUMES, _ENGINE_TMP)
    )

    storage = (
        f'[storage]\ndriver = "overlay"\ngraphroot = {graph}\nrunroot = {runroot}\n'
    )
    engine = (
        '[engine]\nremote = false\nhooks_dir = []\nevents_logger = "none"\n'
        'cgroup_manager = "cgroupfs"\n'
        f"static_dir = {json.dumps(str(store_root / _STATIC))}\ntmp_dir = {temp}\n"
        f"volume_path = {volumes}\n"
        '[containers]\nnetns = "private"\nenv = []\nmounts = []\ndevices = []\n'
    )
    return storage.encode("ascii"), engine.encode("ascii")


class _Engine:
    """Pinned execution for the same new store selected by the real launcher."""

    def __init__(self, stack, root, handoff, isolation, ordered, environment, deadline):
        self._isolation = isolation
        self._ordered = ordered
        self._marker = ordered.root / _ENGINE_TMP / "alive"
        self._alive = None
        self.environment = environment
        self.root = _pin(stack, root, directory=True)
        self.profile = tuple(
            str(ordered.root / path) for path in (_GRAPHROOT, _RUNROOT, _VOLUMES)
        )
        self._pins = (
            *(
                _pin(stack, environment[key], directory=True)
                for key in transport._PRIVATE_DIRS
            ),
            _pin(stack, ordered.root / _STATIC, directory=True),
            *(_pin(stack, environment[key]) for key in transport._STORE_SELECTORS),
        )
        _same_mount(self.root, *ordered.pins, *self._pins)
        self.executable = _pin(stack, handoff.args.podman, system=True)
        stock_store._check_binary(
            self.executable, handoff.receipt["podman_executable_sha256"]
        )
        _require(not os.path.lexists(self._marker), "decline-store-already-initialized")
        self.version = self._info(deadline, environment, fresh=True, initializing=True)
        _require(os.path.lexists(self._marker), "decline-store-boot-unverified")
        self._alive = _pin(stack, self._marker)
        _same_mount(ordered.pins[-1], self._alive)
        self.check_store(deadline, fresh=True)
        self.digest = ordered.digest

    def recheck(self):
        self._isolation.check()
        self._ordered.recheck()
        for pin in (self.root, self.executable, *self._pins):
            pin.recheck()
        if self._alive is not None:
            self._alive.recheck()
            _require(
                workspace_podman._read_pin(self._alive, 64) == self._ordered.boot,
                "decline-store-boot-unverified",
            )

    def _info(self, deadline, env, *, fresh, initializing=False):
        self.recheck()
        if initializing:
            _require(
                not os.path.lexists(self._marker), "decline-store-already-initialized"
            )
        status, raw = workspace_podman._capture_pinned(
            self.executable,
            ("--remote=false", "info", "--format", "json"),
            env,
            deadline,
            _MIB,
            command_seconds=8,
        )
        _require(status == 0, "decline-store-info-unverified")
        info = workspace_podman._json(raw)
        store, host = info["store"], info["host"]
        version = info["version"]["Version"]
        _require(
            host["serviceIsRemote"] is False
            and host["security"]["rootless"] is True
            and store["graphDriverName"] == "overlay"
            and store["transientStore"] is False
            and type(store["graphOptions"]) is dict
            and not any(
                "additionalimagestores" in key.lower() for key in store["graphOptions"]
            )
            and tuple(store[key] for key in ("graphRoot", "runRoot", "volumePath"))
            == self.profile
            and store["imageCopyTmpDir"] == self.environment["TMPDIR"]
            and store.get("configFile", self.environment["CONTAINERS_STORAGE_CONF"])
            == self.environment["CONTAINERS_STORAGE_CONF"]
            and type(version) is str
            and _VERSION_SHAPE.fullmatch(version),
            "decline-store-info-unverified",
        )
        if fresh:
            for kind, keys in (
                ("containerStore", ("number", "running", "paused", "stopped")),
                ("imageStore", ("number",)),
            ):
                _require(
                    all(
                        type(store[kind][key]) is int and store[kind][key] == 0
                        for key in keys
                    ),
                    "decline-store-not-empty",
                )
        self.recheck()
        return version

    def check_store(self, deadline, *, fresh=False):
        _require(
            all(
                self._info(deadline, env, fresh=fresh) == self.version
                for env in (self.environment, box.maintenance_host_env())
            ),
            "decline-store-selection-changed",
        )


def _inspect(store, kind, ident, deadline):
    rows = workspace_podman._json(
        store._command((kind, "inspect", "--", ident), deadline)
    )
    _require(
        type(rows) is list and len(rows) == 1 and type(rows[0]) is dict,
        "decline-inspect-unverified",
    )
    return rows[0]


def _legacy_args(data, project, *, approval=False):
    # Donor test_entrypoint_migration_podman: keep the production create argv,
    # removing init and using the historical shell command on a fresh image.
    args = list(box.container_create_args(data, project))
    _require(
        args[-2:] == ["-c", history_recovery.PASSIVE_COMMAND],
        "decline-create-unverified",
    )
    args.pop(args.index("--init"))
    args[args.index("--pull=missing")] = "--pull=never"
    network = next(
        index for index, arg in enumerate(args) if arg.startswith("--network=")
    )
    _require(args[network + 1] == "--add-host", "decline-create-unverified")
    network_args = args[network : network + 3] if approval else ["--network=none"]
    if approval:
        _require(
            network_args[0] == "--network=" + _STOCK_NETWORK,
            "decline-create-unverified",
        )
    args[network : network + 3] = [
        *network_args,
        "--restart=no",
        "--http-proxy=false",
        "--env-host=false",
        "--unsetenv-all",
        "--no-healthcheck",
        "--image-volume=ignore",
    ]
    args[-1] = _LEGACY
    return tuple(args)


def _legacy_row(store, engine, data, ident, deadline, *, approval=False):
    row = _inspect(store, "container", ident, deadline)
    host, cfg, net = row["HostConfig"], row["Config"], row["NetworkSettings"]
    _require(
        row["Id"] == ident
        and row["Name"] == data["container"]
        and transport._image(row["Image"]) == data["image"]
        and cfg["Labels"][box.LABEL] == data["id"]
        and cfg["Labels"].get("io.oc-box.managed") == "true"
        and "io.oc-box.entrypoint-conversion" not in cfg["Labels"]
        and cfg["Cmd"] == ["-c", _LEGACY]
        and cfg["Entrypoint"] in ("/bin/sh", ["/bin/sh"])
        and len(row["Mounts"]) == 2
        and all(item["RW"] is True for item in row["Mounts"])
        and host.get("Init", False) is False
        and host["Privileged"] is False
        and (_stock_network(row) if approval else host["NetworkMode"] == "none")
        and host["PublishAllPorts"] is False
        and not host.get("PortBindings")
        and net.get("Ports") in (None, {})
        and (
            approval
            or net.get("Networks") in (None, {})
            or (type(net.get("Networks")) is dict and set(net["Networks"]) == {"none"})
        )
        and not any(host.get(key) for key in ("AutoRemove", "Devices", "VolumesFrom")),
        "decline-legacy-mount-or-network-unverified",
    )
    graph = row["GraphDriver"]
    upper = Path(graph["Data"]["UpperDir"])
    overlay = Path(engine.profile[0]) / "overlay"
    _require(
        graph["Name"] == "overlay"
        and upper.parent.parent == overlay
        and _HEX.fullmatch(upper.parent.name)
        and upper.name == "diff",
        "decline-os-layer-unverified",
    )
    return row, upper


def _stock_network(row):
    return row["HostConfig"]["NetworkMode"] in ("pasta", _STOCK_NETWORK) and [
        arg for arg in row["Config"]["CreateCommand"] if arg.startswith("--network=")
    ] == ["--network=" + _STOCK_NETWORK]


def _history_snapshot(database, root, mount, deadline):
    # Read a stopped checkpoint only. Immutable SQLite would ignore a WAL, so
    # refuse rather than silently substituting an older view.
    with ExitStack() as stack:
        db = _pin(stack, database)
        _same_mount(mount, db)
        _require(0 < os.fstat(db.fd).st_size <= 16 * _MIB, "decline-history-size")

        def quiet():
            db.recheck()
            _require(
                not any(
                    os.path.lexists(str(database) + suffix)
                    for suffix in ("-wal", "-shm", "-journal")
                ),
                "decline-history-not-checkpointed",
            )

        quiet()
        with closing(
            sqlite3.connect(
                database.as_uri() + "?mode=ro&immutable=1", uri=True, timeout=0
            )
        ) as conn:
            conn.execute("PRAGMA query_only=ON")
            conn.execute("PRAGMA trusted_schema=OFF")
            until = _within(deadline, 5)
            with history._bounded(conn, until):
                _require(
                    conn.execute("PRAGMA quick_check(1)").fetchmany(2) == [("ok",)],
                    "decline-history-integrity-unverified",
                )
                history._check_schema(conn)
                history.live._durable_quiet(conn)
                rows = []
                for table, row, digest in history._rows(conn, b"", until):
                    _require(len(rows) < 16, "decline-history-inventory-unverified")
                    rows.append((table, row, digest))
        quiet()
    sessions = [row for table, row, _ in rows if table == "session_v2"]
    sequences = [
        row
        for table, row, _ in rows
        if table == "event_sequence" and row["aggregate_id"] == root
    ]
    messages = {
        (row["id"], row["session_id"], row["type"])
        for table, row, _ in rows
        if table == "session_message"
    }
    _require(
        len(sessions) == 1
        and sessions[0]["id"] == root
        and sessions[0]["parent_id"] is None
        and messages
        == {
            ("msg_studio_seed_user", root, "user"),
            ("msg_studio_seed_idle", root, "idle"),
        }
        and len(sequences) == 1,
        "decline-history-seed-unverified",
    )
    session_row = sessions[0]
    seq_row = sequences[0]
    session_without_viewed = tuple(
        (key, session_row[key]) for key in sorted(session_row) if key != "time_viewed"
    )
    content_rows = tuple(
        sorted(
            (table, digest)
            for table, _, digest in rows
            if table not in ("session_v2", "event_sequence")
        )
    )
    return (
        db.stamp[:3],
        content_rows,
        session_without_viewed,
        (seq_row["aggregate_id"], seq_row["owner_id"]),
        (session_row["time_viewed"], session_row["time_idle"], seq_row["seq"]),
    )


def _history_unchanged_after_view(before, after):
    """Accept exact equality or the single stock 2.4.1 TUI session.viewed mark."""
    if after == before:
        return True
    if after[:4] != before[:4]:
        return False
    b_viewed, b_idle, b_seq = before[4]
    a_viewed, a_idle, a_seq = after[4]
    return (
        b_viewed is None
        and a_idle == b_idle
        and a_viewed == b_idle
        and a_seq == b_seq + 1
    )


@contextmanager
def _released(lock, pin):
    with os.fdopen(
        os.open(lock, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK), "rb"
    ) as stream:
        pin.recheck()
        _require(
            os.path.samestat(os.fstat(stream.fileno()), os.fstat(pin.fd)),
            "decline-lock-identity-changed",
        )
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
        pin.recheck()


def _inventory(store, expected, deadline):
    values = []
    for args, identity in zip(stock_store._INVENTORIES, expected, strict=True):
        raw = store._command(args, deadline)
        row = (identity + "\n").encode("ascii")
        _require(
            raw == row or (args[0] == "image" and raw == b"sha256:" + row),
            "decline-inventory-changed",
        )
        values.append({identity})
    return tuple(values)


def _answered(readback):
    return (
        type(readback) is transport.OwnerReadback
        and readback.offer_matched is True
        and readback.answer_written is True
        and readback.duplicate_offer is False
        and readback.retirement_reported_after_answer is False
        and readback.interrupt_attempted is False
        and readback.observation_lost is False
    )


def _ordinary(readback, *, quit_dispatched):
    return (
        _answered(readback)
        and type(readback.exit_code) is int
        and 0 <= readback.exit_code <= 255
        and readback.pty_eof is True
        and readback.quit_dispatched is quit_dispatched
        and readback.ordinary_exit
    )


def _drive(owner, target, root, isolation, *, inspect, request, top, deadline):
    _require(type(owner) is transport._OwnerPTY, "decline-owner-unverified")
    isolation.check(owner._child.pid)
    _require(
        _answered(owner.answer_offer(deadline=deadline)), "decline-offer-unverified"
    )
    # Observe this one PTY until ordinary exit or positively bound readiness.
    # A new stopped generation alone cannot establish voluntary Quit.
    while True:
        readback = owner.wait(deadline=_within(deadline, 0.20))
        _require(_answered(readback), "decline-owner-observation-lost")
        if readback.exit_code is not None or readback.pty_eof:
            readback = owner.wait(deadline=deadline)
            _require(
                _ordinary(readback, quit_dispatched=False),
                "decline-owner-exit-unverified",
            )
            return readback, None
        try:
            ready = owner.observe_native_ready(
                box, root, inspect=inspect, request=request, deadline=deadline
            )
        except transport.ConversionRefused as exc:
            if str(exc) not in (
                "conversion-native-foreground-unverified",
                "conversion-native-readiness-unverified",
                "conversion-native-controller-unverified",
                "conversion-native-lock-unverified",
                "conversion-native-selection-unverified",
            ):
                raise
            continue
        break

    _require(
        type(ready) is transport.NativeReady
        and ready.container.container == target.original_id
        and ready.selected_root == root
        and ready.container.started_at != target.started_at,
        "decline-ordinary-readiness-unverified",
    )
    isolation.check(owner._child.pid)
    with owner.arm_native_reap(
        box, ready, top=top, inspect=inspect, request=request, deadline=deadline
    ) as witness:
        _require(
            type(witness) is transport._NativeReapWitness,
            "decline-native-reap-unverified",
        )
        owner.dispatch_native_quit(
            box, ready, inspect=inspect, request=request, deadline=deadline
        )
        reaped = owner.observe_native_reap(witness, deadline=deadline)
        _require(
            type(reaped) is transport.NativeServiceReap and reaped.ready is ready,
            "decline-native-reap-unverified",
        )
        readback = owner.wait(deadline=deadline)
        _require(
            _ordinary(readback, quit_dispatched=True), "decline-owner-exit-unverified"
        )
        _require(
            owner.stopped_after_native(box, inspect=inspect, deadline=deadline)
            == readback,
            "decline-native-stop-unverified",
        )
        init = witness.bindings[0][0].pidfd
        poll = select.poll()
        poll.register(init, select.POLLIN)
        _require(
            poll.poll(0) == [(init, select.POLLIN | select.POLLHUP)],
            "decline-native-init-exit-unverified",
        )
    return readback, ready


def _retire_on_refusal(owner, deadline):
    # Abandoning an observation never turns cleanup into an ordinary exit.
    try:
        owner.interrupt()
        result = owner.wait(deadline=deadline)
    except (Exception, KeyboardInterrupt):
        result = owner.readback()
    if result.exit_code is None or result.pty_eof is not True:
        raise DeclineUnreaped(owner) from None


def _final_transition(
    target, current, row, state, ready, *, containers, volumes, images
):
    transition = transport.stopped_decline_readback(
        box,
        target,
        current,
        row,
        containers=containers,
        images=images,
        volumes=volumes,
    )
    _require(
        type(transition) is transport.DeclineReadback
        and transition.new_start_generation is (ready is not None)
        and (
            host_history._exact_json(row["State"], state)
            if ready is None
            else type(ready) is transport.NativeReady
            and row["State"]["StartedAt"] == ready.container.started_at
        ),
        "decline-unobserved-transition",
    )
    return transition


def _native_request(
    store, container, root, directory, endpoint, method, route, body, *, deadline
):
    # Reuse the pinned installed HTTP implementation, inside the exact
    # container's loopback. A peer credential crosses only private stdin.
    _require(
        (
            method == "GET"
            and body is None
            and route in ("/api/info", f"/api/session/{root}")
        )
        or (
            method == "POST"
            and route == transport.ui_state._target("snapshot", directory)
        ),
        "decline-native-read-route-unverified",
    )
    script = (box.PACKAGE / "opencode_v2_io.py").read_text(encoding="utf-8")
    script += """
endpoint, method, route, body, until = json.loads(sys.stdin.buffer.read(4097))
value = endpoint_request(endpoint, no_redirect=True)(
    method, route, body, deadline=until, max_body=1048576, decode=lambda raw: raw
)
sys.stdout.buffer.write(value)
"""
    # Suppress the production bridge's CLI dispatch in this fixed read helper.
    script = f"exec({script!r}, {{'__name__': '_decline_read', '__package__': None}})"
    payload = json.dumps((endpoint, method, route, body, _within(deadline, 4))).encode()
    _require(len(payload) <= 4096, "decline-native-read-input-limit")
    with os.fdopen(
        os.memfd_create("studio-decline-native-read", os.MFD_CLOEXEC), "w+b"
    ) as stream:
        stream.write(payload)
        stream.seek(0)
        return transport.native.named_native_json(
            store._exec(
                container,
                deadline,
                "/usr/bin/python3",
                "-I",
                "-S",
                "-B",
                "-c",
                script,
                stdin=stream,
            )
        )


@dataclass(frozen=True, slots=True, repr=False)
class DeclineObservation:
    """Closed result; guest/batch admission and publication remain the caller's."""

    store_sha256: str
    podman_version: str
    _owner: transport.OwnerReadback
    _transition: transport.DeclineReadback

    def case(self):
        """Emit only facts gated by the live ready/stopped/custody checks."""
        _require(
            type(self) is DeclineObservation
            and type(self._transition) is transport.DeclineReadback
            and type(self._transition.new_start_generation) is bool
            and _ordinary(
                self._owner, quit_dispatched=self._transition.new_start_generation
            )
            and transport._identifier(_HEX, self.store_sha256)
            and transport._identifier(_VERSION_SHAPE, self.podman_version),
            "decline-result-unverified",
        )
        return {
            "name": _CASE,
            "store_sha256": self.store_sha256,
            "checks": {
                "private_empty_local_rootless_overlay_and_boot": True,
                "offline_image_binding": True,
                "actual_installed_conversion_offer_and_decline": _answered(self._owner),
                "exact_declining_owner_ordinary_exit_observed": self._owner.ordinary_exit,
                "legacy_original_stopped_and_unchanged": True,
                "project_home_os_and_history_unchanged": True,
                "no_replacement_or_retirement": True,
                "exact_processes_reaped": True,
                "final_workspace_lock_released": True,
                "private_store_custody_confirmed": True,
                "conversion_decline_no_external_egress": True,
            },
            "owner_exits": {"owner": self._owner.exit_code},
            # No provider fixture, input or network grant exists in this case.
            "provider_requests": 0,
        }


def _admit(handoff, context, disk_mount, deadline, *, approval_check=None):
    transport._bounded(deadline)
    _require(
        type(handoff) is SimpleNamespace
        and __spec__ is not None
        and sys.meta_path == [__spec__.loader]
        and __spec__.loader.handoff is handoff
        and __name__ in __spec__.loader.fixtures
        and type(disk_mount) is FunctionType
        and type(__spec__.loader).load.__globals__["disk_mount"] is disk_mount
        and handoff.profile
        in ("studio-workspace-only-v2", "studio-workspace-only-v2-brave")
        and (
            type(context) is SimpleNamespace
            or type(context).__name__ == "_CaseExerciseContext"
        )
        and context.parent_pid == handoff.parent
        and context.admission_sha256 == handoff.receipt_sha
        and context.launcher_sha256 == handoff.receipt["launcher_sha256"]
        and context.store_root == handoff.args.batch / _STORE_NAME
        and type(context.boot) is bytes
        and _BOOT_ID.fullmatch(context.boot)
        and transport._identifier(_HEX, context.store_sha256)
        and os.getppid() == handoff.parent
        and current_thread() is main_thread()
        and active_count() == 1
        and box.PACKAGE == handoff.site / "oc_box"
        and disk_mount(handoff.args.batch) == handoff.mount,
        "decline-guest-admission-unverified",
    )
    if approval_check is None:
        handoff.prerequisite._host_guard()
    else:
        approval_check()
    _require(
        handoff.recheck_inputs() == handoff.site, "decline-installation-unverified"
    )
    _within(deadline, 1)


def _provision(
    store, engine, data, project, binary, digest, deadline, *, approval=False
):
    volume = data["home_volume"]
    _require(
        store._command(
            ("volume", "create", "--label", f"{box.LABEL}={data['id']}", volume),
            deadline,
        )
        == (volume + "\n").encode("ascii"),
        "decline-volume-create-unverified",
    )
    raw = store._command(
        _legacy_args(data, project, approval=approval), deadline, seconds=65
    )
    ident = raw.removesuffix(b"\n").decode("ascii")
    _require(raw.endswith(b"\n") and _HEX.fullmatch(ident), "decline-create-unverified")
    initial, _ = _legacy_row(store, engine, data, ident, deadline, approval=approval)
    _require(
        migration._stopped(initial, ("created", "configured")),
        "decline-create-state-unverified",
    )
    _inventory(store, (ident, volume, data["image"]), deadline)
    # This fixture-only first start happens before the owner or review. Never
    # seed a PATH shadow that would run during the ordinary decline branch.
    store._command(("start", "--", ident), deadline, seconds=45)
    running, _ = _legacy_row(store, engine, data, ident, deadline, approval=approval)
    _require(
        migration.running_replacement(running)
        and running["State"]["StartedAt"] != initial["State"]["StartedAt"],
        "decline-fixture-start-unverified",
    )
    store._install_native(ident, binary, digest, deadline)
    store._exec(
        ident,
        deadline,
        "/bin/sh",
        "-ec",
        'test ! -e "$1" && test ! -L "$1"; umask 077; set -C; printf "%s\\n" "$2" > "$1"',
        "fixture",
        "/" + _OS_MARKER,
        "fixture OS change",
    )
    store._command(("stop", "--time", "5", "--", ident), deadline, seconds=30)
    stopped, upper = _legacy_row(
        store, engine, data, ident, deadline, approval=approval
    )
    _require(
        migration._stopped(stopped, ("exited", "stopped"))
        and stopped["State"]["StartedAt"] == running["State"]["StartedAt"]
        and migration._generation(stopped["State"]["FinishedAt"])
        > migration._generation(stopped["State"]["StartedAt"]),
        "decline-fixture-stop-unverified",
    )
    return ident, upper


def _observe(handoff, context, disk_mount, deadline):
    cutoff = deadline - _CLEANUP_SECONDS
    _admit(handoff, context, disk_mount, cutoff)
    args, runner = handoff.args, handoff.runner
    git = handoff.source_git()
    donor, _ = runner.companion(args.source / _DONOR, git, args.source)
    with ExitStack() as stack:
        isolation = _Isolation.pin(stack)
        ordered = _OrderedStore.pin(stack, handoff, context, isolation, disk_mount)
        archive, image, image_current = stack.enter_context(
            workspace_setup._offline_image(handoff, donor, cutoff)
        )
        digest = handoff.receipt["native_sha256"]
        binary, binary_current = stack.enter_context(
            native._pinned_history_source_binary(args.opencode_v2, digest, cutoff)
        )
        native_path_pin = _pin(stack, args.opencode_v2)
        launcher_pin = _pin(stack, args.oc_box)
        _require(
            os.path.samestat(os.stat(binary), os.fstat(native_path_pin.fd)),
            "decline-native-input-changed",
        )
        # Leave room for the launcher's fixed AF_UNIX socket suffix without
        # moving runtime outside the admitted private batch.
        root = args.batch / "d"
        runtime = root / "r"
        _require(
            len(
                os.fsencode(
                    runtime / f"oc-box-live-{os.getuid()}" / ("0" * 24 + ".sock")
                )
            )
            < 108,
            "decline-runtime-path-too-long",
        )
        root.mkdir(mode=0o700)
        _require(disk_mount(root) == handoff.mount, "decline-fixture-mount-unverified")
        env = _environment(root, ordered.root)
        path_native = root / "bin/opencode"
        path_native.symlink_to(args.opencode_v2)
        stack.enter_context(patch.dict(os.environ, env, clear=True))
        engine = _Engine(stack, root, handoff, isolation, ordered, env, cutoff)
        bin_dir = _pin(stack, path_native.parent, directory=True)

        def executables_current():
            launcher_pin.recheck()
            native_path_pin.recheck()
            binary_current()
            bin_dir.recheck()
            _require(
                path_native.is_symlink()
                and path_native.readlink() == args.opencode_v2
                and set(os.listdir(path_native.parent)) == {"opencode"},
                "decline-start-input-changed",
            )

        store = workspace_setup._CaseStore(handoff, engine, executables_current)
        store.load(archive, image, image_current, cutoff)

        project = root / "project"
        project.mkdir(mode=0o700)
        _new_file(project / _PROJECT_MARKER, b"Synthetic Studio decline project\n")
        path, data = box.create_workspace(box.validate_project(project), "tumbleweed")
        data.update(
            image=image,
            ready=True,
            opencode_version=_VERSION,
            devices=[],
            podman_args=[],
        )
        with box.workspace_lock(path):
            ident, upper = _provision(
                store, engine, data, project, binary, digest, cutoff
            )
            home = Path(engine.profile[2]) / data["home_volume"] / "_data"
            store._volume(data, home, cutoff)
            volume_created = _inspect(store, "volume", data["home_volume"], cutoff)[
                "CreatedAt"
            ]
            migration._generation(volume_created)
            (home / ".local/share").mkdir(parents=True, mode=0o700)
            _new_file(home / _HOME_MARKER, b"Synthetic Studio decline private home\n")
            session = workspace_setup._seed(
                donor, binary, project, home, root / "seed", cutoff
            )
            warm_candidates = [args.image_archive.with_name("warm-sdk-2.4.1.tar")]
            if isinstance(
                getattr(context, "runner_options", None), dict
            ) and context.runner_options.get("--image-archive"):
                warm_candidates.append(
                    Path(context.runner_options["--image-archive"]).with_name(
                        "warm-sdk-2.4.1.tar"
                    )
                )
            warm_path = next((p for p in warm_candidates if p.is_file()), None)
            if warm_path is not None:
                from oc_box import sync_config
                from . import conversion_case_provision as sdk_provision

                saved_env = {k: os.environ.get(k) for k in ("HOME", "XDG_CONFIG_HOME")}
                try:
                    os.environ["HOME"] = env["HOME"]
                    os.environ["XDG_CONFIG_HOME"] = env["XDG_CONFIG_HOME"]
                    payload = box.config_archive(data)
                finally:
                    for k, v in saved_env.items():
                        if v is None:
                            os.environ.pop(k, None)
                        else:
                            os.environ[k] = v
                with open(warm_path, "rb") as warm_stream:
                    warm_digest = sdk_provision._digest(
                        warm_stream.fileno(),
                        sdk_provision._SDK_ARCHIVE_MAX,
                        cutoff,
                    )
                    warm_sdk = sdk_provision.WarmSDK(warm_stream.fileno(), warm_digest)
                    config = home / ".config/opencode"
                    _require(
                        not sync_config.sync_config(home, payload, _VERSION),
                        "decline-sdk-seed-unverified",
                    )
                    sdk_provision._install_sdk(config, warm_sdk, cutoff)
                    _require(
                        sync_config.mark_sdk_installed(home, _VERSION)
                        and sync_config.sync_config(home, payload, _VERSION),
                        "decline-sdk-seed-unverified",
                    )
            box.atomic_json(path, data, durable=True)
            stop_token = workspace_control.capture(path)
        (runtime / f"oc-box-live-{os.getuid()}").mkdir(mode=0o700)
        address, lock = transport._native_paths(
            Path(env["OC_BOX_STATE_HOME"]), runtime, data["id"]
        )
        lock_pin = _pin(stack, lock)
        dirs = tuple(
            _pin(stack, item, directory=True) for item in (project, home, upper)
        )
        markers = tuple(
            _pin(stack, item)
            for item in (
                project / _PROJECT_MARKER,
                project / box.MARKER,
                home / _HOME_MARKER,
                upper / _OS_MARKER,
            )
        )
        _same_mount(engine.root, lock_pin, *dirs, *markers)
        expected_files = (
            b"Synthetic Studio decline project\n",
            (data["id"] + "\n").encode("ascii"),
            b"Synthetic Studio decline private home\n",
            b"fixture OS change\n",
        )

        def content(until):
            for pin in markers:
                pin.recheck()
            _require(
                tuple(workspace_podman._read_pin(pin, 128) for pin in markers)
                == expected_files
                and set(os.listdir(project)) == {_PROJECT_MARKER, box.MARKER},
                "decline-sentinel-changed",
            )
            result = _history_snapshot(home / _DB, session, engine.root, until)
            for pin in markers:
                pin.recheck()
            return result

        def inspect(*, deadline):
            registration, current = box.find_workspace(project)
            row, layer = _legacy_row(store, engine, data, ident, deadline)
            _require(
                registration == path
                and host_history._exact_json(current, data)
                and layer == upper
                and workspace_control.observe(path) == stop_token
                and not os.path.lexists(path.with_name("native-runtime-guard.json")),
                "decline-original-binding-changed",
            )
            _require(
                fence.lookup(path, data["id"]).status is fence.Status.ABSENT,
                "decline-guest-fence-changed",
            )
            for pin in dirs:
                pin.recheck()
            return current, row

        def request(container, endpoint, method, route, body, *, deadline):
            _require(container == ident, "decline-native-container-changed")
            return _native_request(
                store,
                ident,
                session,
                box.container_project(data),
                endpoint,
                method,
                route,
                body,
                deadline=deadline,
            )

        def top(container, *, deadline, maximum):
            _require(
                container == ident and type(maximum) is int,
                "decline-native-container-changed",
            )
            raw = store._command(("top", ident, "pid", "hpid"), deadline)
            _require(len(raw) <= maximum, "decline-native-top-limit")
            return raw

        fresh, stopped = inspect(deadline=cutoff)
        state = stopped["State"]
        target = transport.StoppedLegacy.bind(box, fresh, stopped)
        _require(
            target.mounts
            == (str(project), box.container_project(data), str(home), data["home"]),
            "decline-mounts-unverified",
        )
        expected = ident, data["home_volume"], image
        _inventory(store, expected, cutoff)
        before = content(cutoff)
        start = transport.InstalledStart(
            args.batch, args.oc_box, args.podman, env, target, False
        )

        def recheck(*, deadline):
            _admit(handoff, context, disk_mount, deadline)
            _require(
                transport._controller_absent(address), "decline-controller-present"
            )
            executables_current()
            engine.check_store(deadline)
            with _released(lock, lock_pin):
                current, row = inspect(deadline=deadline)
                _require(
                    host_history._exact_json(row["State"], state)
                    and content(deadline) == before,
                    "decline-stopped-baseline-changed",
                )
                return transport.StoppedLegacy.bind(box, current, row)

        owner = start.launch(recheck=recheck, deadline=cutoff)
        try:
            readback, ready = _drive(
                owner,
                target,
                session,
                isolation,
                inspect=inspect,
                request=request,
                top=top,
                deadline=cutoff,
            )
            _require(owner._retirement_count == 0, "decline-retirement-reported")
        except BaseException:
            _retire_on_refusal(owner, deadline)
            raise

        with _released(lock, lock_pin):
            engine.check_store(cutoff)
            current, row = inspect(deadline=cutoff)
            containers, volumes, images = _inventory(store, expected, cutoff)
            store._volume(data, home, cutoff)
            _require(
                _inspect(store, "volume", data["home_volume"], cutoff)["CreatedAt"]
                == volume_created,
                "decline-volume-generation-changed",
            )
            transition = _final_transition(
                target,
                current,
                row,
                state,
                ready,
                containers=containers,
                images=images,
                volumes=volumes,
            )
            _require(
                transport._controller_absent(address),
                "decline-controller-present",
            )
            _require(
                _history_unchanged_after_view(before, content(cutoff)),
                "decline-history-changed",
            )
            engine.recheck()
            image_current()
            isolation.check()
            _within(cutoff, 1)
        return DeclineObservation(engine.digest, engine.version, readback, transition)


def run(handoff, *, disk_mount, deadline, context):
    """Use the authenticated ordered context; return a closed DeclineObservation."""
    try:
        _require(
            type(deadline) in (int, float) and math.isfinite(deadline),
            "decline-deadline-unavailable",
        )
        return _observe(
            handoff,
            context,
            disk_mount,
            min(deadline, monotonic() + transport._MAX_WAIT),
        )
    except DeclineRefused:
        raise
    except (Exception, KeyboardInterrupt):
        raise DeclineRefused("decline-observation-unverified") from None

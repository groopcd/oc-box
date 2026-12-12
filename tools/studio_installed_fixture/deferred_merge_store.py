"""Read-only original workspace and synthetic mirror witnesses for deferred merge."""

from contextlib import ExitStack, closing, contextmanager
import ctypes
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import pwd
import re
import select
import sqlite3
import stat
import struct
import sys
from time import monotonic
from weakref import WeakKeyDictionary

from oc_box import entrypoint_migration as migration
from oc_box import history_overlap_engine, history_recovery
from oc_box import oc_box as box
from oc_box import web_studio_guest_host_history as archive
from oc_box import web_studio_guest_prepared_profile as prepared
from oc_box import web_studio_guest_restore_delta as delta
from oc_box import web_studio_guest_root_preflight as preflight
from oc_box import web_studio_guest_resident_producer as producer
from oc_box import workspace_control, workspace_podman

from . import deferred_merge_witness as merge
from . import stock_store


_require = merge._require
_DB_DIR = (".local", "share", "opencode")
_PTY_DIR = (".local", "state", "opencode", "pty")
_PTY_RUN = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
)
_PTY_FILES = frozenset(("service.json", "service.lock"))
_SQLITE = frozenset((*delta.live._FILES, prepared._DB + "-journal"))
_ACCESS_OR_CHANGE = 0x00000FFF  # access, open, writes, closes, moves, create/delete
_SELECTIVE_CHANGE = (
    0x00000FCE  # writes, moves, create/delete/attrib (no read-only churn)
)
_WATCH_FAILURE = 0x0000E000  # unmount, overflow, ignored
_EVENT = struct.Struct("=iIII")
_REGISTRY_MIRROR = frozenset(
    (archive._CHECKPOINT, *archive._HISTORY_JOURNAL, "history", "controller")
)
_CAP = 16 * 1024 * 1024
_MIRRORS = WeakKeyDictionary()


def _until(deadline):
    now = monotonic()
    _require(type(deadline) in (int, float) and now < deadline < float("inf"))
    return min(deadline, now + 9)


def _digest(domain, value):
    encoded = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")
    return sha256(domain + b"\0" + encoded).hexdigest()


def _workspace_digest(kind, value):
    return _digest(b"oc-box/installed-studio/workspace-only/" + kind + b"/v1", value)


def _tree(directory, deadline, *, home=False, running=False):
    """No-follow content inventory; no SQLite, logger, shell or native command."""
    mount = prepared._mount(directory)
    rows, excluded, remaining = [], [], _CAP
    count = 0
    pty_run_seen = False

    def walk(fd, prefix):
        nonlocal count, remaining, pty_run_seen
        prepared._budget(deadline)
        _require(len(prefix) < 20)
        before = os.fstat(fd)
        with os.scandir(fd) as scan:
            names = []
            for entry in scan:
                count += 1
                _require(count <= 512)
                names.append(entry.name)
        for name in sorted(names):
            prepared._budget(deadline)
            path = (*prefix, name)
            with ExitStack() as files:
                child = prepared._inside(files, fd, name, prepared._PATH, mount)
                info = os.fstat(child)
                if stat.S_ISDIR(info.st_mode):
                    stamp = prepared._stamp(info, directory=True)
                    nested = prepared._open(
                        files, ".", prepared._DIR | os.O_NOATIME, child
                    )
                    _require(
                        os.path.samestat(info, os.fstat(nested))
                        and prepared._mount(nested) == mount
                    )
                    if (
                        home
                        and running
                        and prefix == _PTY_DIR
                        and _PTY_RUN.fullmatch(name)
                    ):
                        # Native opencode-pty keeps one runtime dir alive until
                        # serve --stdio EOF removes it during clean retirement.
                        _require(not pty_run_seen)
                        pty_run_seen = True
                        run_before = os.fstat(nested)
                        with os.scandir(nested) as run_scan:
                            run_names = []
                            for entry in run_scan:
                                count += 1
                                _require(count <= 512)
                                run_names.append(entry.name)
                        _require(set(run_names) <= _PTY_FILES)
                        for run_name in sorted(run_names):
                            prepared._budget(deadline)
                            with ExitStack() as run_files:
                                run_child = prepared._inside(
                                    run_files, nested, run_name, prepared._PATH, mount
                                )
                                run_info = os.fstat(run_child)
                                prepared._file_stamp(run_info)
                                _require(
                                    os.path.samestat(
                                        run_info,
                                        os.stat(
                                            run_name,
                                            dir_fd=nested,
                                            follow_symlinks=False,
                                        ),
                                    )
                                )
                        run_after = os.fstat(nested)
                        _require(
                            (run_before.st_mtime_ns, run_before.st_ctime_ns)
                            == (run_after.st_mtime_ns, run_after.st_ctime_ns)
                        )
                    else:
                        rows.append((path, stamp, info.st_gid))
                        walk(nested, path)
                else:
                    stamp = prepared._file_stamp(info)
                    if home and prefix == _DB_DIR and name in _SQLITE:
                        # The detached logical projection accounts for these.
                        continue
                    if home and path == (*_DB_DIR, *prepared._STOCK_LOG):
                        # Native EOF may append to this positively identified log.
                        excluded.append((path, stamp[:3]))
                        continue
                    read = prepared._open(
                        files, f"/proc/self/fd/{child}", prepared._READ | os.O_NOATIME
                    )
                    remaining -= info.st_size
                    _require(remaining >= 0)
                    digest = prepared._sqlite_digest(read, stamp, _CAP, deadline)
                    rows.append((path, stamp[:3], info.st_gid, digest.hex()))
                _require(
                    os.path.samestat(
                        info, os.stat(name, dir_fd=fd, follow_symlinks=False)
                    )
                )
        after = os.fstat(fd)
        _require(
            (before.st_mtime_ns, before.st_ctime_ns)
            == (after.st_mtime_ns, after.st_ctime_ns)
        )

    with ExitStack() as files:
        reopened = prepared._open(files, ".", prepared._DIR | os.O_NOATIME, directory)
        _require(os.path.samestat(os.fstat(reopened), os.fstat(directory)))
        walk(reopened, ())
    return _digest(b"studio-deferred-files-v1", (rows, excluded))


def _sqlite(pins, deadline):
    """Reconstruct the exact committed generation, then query only scratch RAM."""
    pins.check(deadline)
    image = preflight._image(pins, deadline)
    with closing(sqlite3.connect(":memory:", timeout=0)) as db:
        db.deserialize(bytes(image))
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA temp_store=MEMORY")
        with delta._bounded(db, deadline):
            _require(db.execute("PRAGMA integrity_check(1)").fetchone() == ("ok",))
            delta._check_schema(db)
            delta.live._durable_quiet(db)
            schema = db.execute(
                "SELECT type, name, tbl_name, sql FROM main.sqlite_schema "
                "ORDER BY type, name LIMIT 257"
            ).fetchall()
            _require(len(schema) < 257)
            tables = delta._other_tables(db, b"", deadline)
            other = {
                name: sorted((key.hex(), count) for key, count in counts.items())
                for name, counts in tables.items()
            }
            rows, sessions, messages = [], [], {}
            for table, row, digest in delta._rows(db, b"", deadline):
                _require(len(rows) < 512)
                rows.append((table, digest.hex()))
                if table == "session_v2":
                    sessions.append(row["id"])
                if table == "session_message":
                    messages.setdefault(row["session_id"], []).append(
                        (row["seq"], row["id"], row["type"])
                    )
    pins.check(deadline)
    return (
        _digest(b"studio-deferred-native-store-v1", (schema, sorted(rows), other)),
        tuple(sorted(sessions)),
        {
            key: tuple((ident, kind) for _, ident, kind in sorted(rows))
            for key, rows in messages.items()
        },
    )


class WorkspaceStore:
    """Keep independent local engine, registration and mount pins through stop."""

    def __init__(self, stack, run, deadline):
        owner = run.owner
        self._producer = owned = owner._producer
        self._held = held = owner.custody._held
        self.identity, self.path = run._identity, owner.owner.path
        self.mounts, volume = held._mounts
        self._pins = held._pins
        self._data = owned._proof.data
        self._env = env = dict(owned._plan.engine_environment)
        _require(
            type(owned) is producer.ResidentOwnerProducer
            and type(held) is producer._PreparedWorkspace
            and owner._same_custody()
            and self._pins._paths == self.mounts[::2]
            and self.mounts[0] == self._data["project"]
            and self.path
            == box.state_root()
            / "workspaces"
            / self.identity.workspace_id
            / "workspace.json"
        )
        self._engine = engine = stack.enter_context(
            history_overlap_engine.pin_local_witness_engine(env)
        )
        prefix = owned._engine()
        _require(
            dict(engine.environment) == env
            and prefix[1:] == ("--remote=false",)
            and os.path.samestat(os.stat(prefix[0]), os.fstat(engine.executable.fd))
            and len(volume) == 3
            and volume[:2] == (self._data["home_volume"], self.mounts[2])
        )
        uid = os.getuid()

        def pin(path, *, directory=False):
            return workspace_podman._pin(
                stack, str(path), uid, owner=uid, directory=directory
            )

        self._record = pin(self.path)
        self._project, self._home = (
            pin(path, directory=True) for path in self.mounts[::2]
        )
        self._lock = pin(self.path.with_name("lock"))
        self._volume_created = volume[2]
        self.binding = {
            "workspace_id": self.identity.workspace_id,
            "container_id": self.identity.container_id,
            "project_sha256": _digest(
                b"studio-mount-identity", (self.mounts[:2], self._project.stamp)
            ),
            "home_sha256": _digest(
                b"studio-mount-identity", (self.mounts[2:], self._home.stamp)
            ),
        }
        self.scope = _workspace_digest(b"scope", self.binding)
        self.check(deadline, running=True)

    def check(self, deadline, *, running):
        deadline = _until(deadline)
        for pin in (self._project, self._home, self._record, self._lock):
            pin.recheck()
        _require(archive._exact_json(box.read_json(self.path), self._data))
        row = self._engine.inspect(self.identity.container_id, deadline)
        state = row["State"]
        _require(
            row["Id"] == self.identity.container_id
            and row["Name"] == self._data["container"]
            and row["Image"].removeprefix("sha256:") == self._data["image"]
            and state["StartedAt"] == self.identity.started_at
            and history_recovery.verified_container_state(row, running=running)
            and row["HostConfig"]["NetworkMode"] == "none"
            and len(row["Mounts"]) == 2
            and all(item["RW"] is True for item in row["Mounts"])
            and history_recovery.passive_workspace_mounts(box, self._data, row)
            == self.mounts
        )
        volume = self._engine.inspect_volume(self._data["home_volume"], deadline)
        _require(
            volume["Name"] == self._data["home_volume"]
            and volume["Driver"] == "local"
            and volume["CreatedAt"] == self._volume_created
            and volume["Mountpoint"] == self.mounts[2]
            and not volume["Options"]
            and volume["Labels"][box.LABEL] == self.identity.workspace_id
        )
        if running:
            _require(
                self._producer._prepared_mounts(deadline, initial=False)
                == self._held._mounts
            )
        else:
            _require(
                type(volume["MountCount"]) is int
                and volume["MountCount"] == 0
                and type(state.get("ConmonPid", 0)) is int
                and type(state["ExitCode"]) is int
                and state["ExitCode"] in (0, 143)
                and state["OOMKilled"] is False
                and migration._generation(state["FinishedAt"])
                > migration._generation(state["StartedAt"])
            )
        prepared._budget(deadline)

    def sample(self, deadline, *, running):
        self.check(deadline, running=running)
        until = _until(deadline)
        # A stopped owner has already closed its profile handles. Reopen
        # independently against the still-held original mount and DB identities.
        with prepared.pin(*self._pins._paths, deadline=until) as pins:
            _require(
                pins._paths == self._pins._paths
                and pins._mounts == self._pins._mounts
                and pins.evidence.roots[:7] == self._pins.evidence.roots[:7]
                and pins.evidence.database[:3] == self._pins.evidence.database[:3]
            )
            project = _tree(pins.cwd, until)
            home = _tree(pins.home, until, home=True, running=running)
            native = _sqlite(pins, until)
            _require(
                (project, home)
                == (
                    _tree(pins.cwd, until),
                    _tree(pins.home, until, home=True, running=running),
                )
            )
        self.check(deadline, running=running)
        return project, home, native

    @contextmanager
    def stopped_lock(self):
        # The original launcher has already released this lock. Reacquire
        # the same inode for the independent read, with no lock-file creation.
        with ExitStack() as stack:
            fd = stack.enter_context(workspace_control._workspace_directory(self.path))
            self._lock.recheck()
            stream = stack.enter_context(
                os.fdopen(
                    os.open(
                        "lock",
                        os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                        dir_fd=fd,
                    ),
                    "rb",
                )
            )
            _require(
                os.path.samestat(os.fstat(stream.fileno()), os.fstat(self._lock.fd))
            )
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield
            self._lock.recheck()


def _watch_fd(stack):
    libc = ctypes.CDLL(None, use_errno=True)
    init, add = libc.inotify_init1, libc.inotify_add_watch
    init.argtypes, init.restype = (ctypes.c_int,), ctypes.c_int
    add.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32)
    add.restype = ctypes.c_int
    fd = init(os.O_NONBLOCK | os.O_CLOEXEC)
    _require(fd >= 0)
    stack.callback(os.close, fd)
    return fd, add


class MirrorWatch:
    """Hold synthetic content pins and reject opens/reads and filesystem changes.

    The isolated account lends no mirror descriptors to the runtime. inotify
    does not by itself attest failed lookup attempts or reads through mmap.
    """

    def __init__(self, stack, roots, leaves, deadline, *, absent=()):
        self._uid, self._pid = os.getuid(), os.getpid()
        self._failed = self._finished = False
        self._roots = roots
        self._leaves = leaves
        self._absent = absent
        self._digest = self._contents(deadline)
        self._fd, add = _watch_fd(stack)
        self._watches = {}
        for pin, selective in (*roots, *((pin, None) for pin in leaves)):
            mask = _ACCESS_OR_CHANGE if selective is None else _SELECTIVE_CHANGE
            watch = add(self._fd, os.fsencode(f"/proc/self/fd/{pin.fd}"), mask)
            _require(watch >= 0 and watch not in self._watches)
            self._watches[watch] = selective
        self.sample(deadline)

    def _contents(self, deadline):
        rows = []
        for pin in self._leaves:
            fd = os.open(f"/proc/self/fd/{pin.fd}", prepared._READ | os.O_NOATIME)
            with os.fdopen(fd, "rb") as stream:
                stamp = prepared._file_stamp(os.fstat(stream.fileno()))
                digest = prepared._sqlite_digest(
                    stream.fileno(), stamp, _CAP, _until(deadline)
                )
            pin.recheck()
            rows.append((Path(pin.path).name, stamp, digest.hex()))
        return _digest(b"studio-synthetic-host-mirror-v1", rows)

    def _idle(self):
        for _ in range(16):
            try:
                raw = os.read(self._fd, 64 * 1024)
            except BlockingIOError:
                return
            _require(bool(raw))
            offset = 0
            while offset < len(raw):
                watch, mask, _, size = _EVENT.unpack_from(raw, offset)
                offset += _EVENT.size
                end = offset + size
                _require(
                    end <= len(raw)
                    and not mask & _WATCH_FAILURE
                    and watch in self._watches
                )
                name = os.fsdecode(raw[offset:end].split(b"\0", 1)[0])
                selective = self._watches[watch]
                _require(selective is not None and name not in selective)
                offset = end
        # No unlimited drain in the face of unrelated registry churn.
        _require(not select.select([self._fd], [], [], 0)[0])

    def sample(self, deadline):
        """No open or read on a watched object during the protected interval."""
        _require(
            not (self._failed or self._finished)
            and (os.getuid(), os.getpid()) == (self._uid, self._pid)
        )
        try:
            _until(deadline)
            self._idle()
            for pin, _ in self._roots:
                pin.recheck()
            for pin in self._leaves:
                pin.recheck()
            _require(not any(os.path.lexists(path) for path in self._absent))
            self._idle()
            _until(deadline)
            return self._digest
        except Exception:
            self._failed = True
            raise merge.DeferredMergeUnverified() from None

    def require_scope(self, path):
        _require(type(self) is MirrorWatch and _MIRRORS.get(self) == path)

    def finish(self, deadline):
        """After exact owner retirement, verify original bytes again independently."""
        baseline = self.sample(deadline)
        self._finished = True
        _require(self._contents(deadline) == baseline)
        return baseline


@contextmanager
def watch_synthetic_mirror(handoff, path, *, deadline, existing=False):
    """Enroll only the fresh stock case's marker files, before the owner starts."""
    try:
        loader = __spec__.loader
        _require(
            sys.meta_path == [loader]
            and loader.handoff is handoff
            and __name__ in loader.fixtures
            and handoff.profile
            in ("studio-workspace-only-v2", "studio-workspace-only-v2-brave")
            and os.getppid() == handoff.parent
            and path.parent.parent.parent
            == handoff.args.batch / "send-workspace/registry"
            and re.fullmatch(r"[0-9a-f]{32}", path.parent.name)
            and path.name == "workspace.json"
        )
        handoff.prerequisite._host_guard()
        stock = Path(os.environ["HOME"])
        data = Path(box.host_archive_data_home())
        _require(
            stock
            in tuple(
                stock_store._CASE_HOMES / name
                for name in stock_store._ACCOUNTS.values()
            )
            and os.getuid() == os.geteuid() != 0
            and pwd.getpwuid(os.getuid()).pw_dir == str(stock)
            and data == stock / ".local/share"
            and box.state_root() == path.parent.parent.parent
        )
        with ExitStack() as stack:
            uid = os.getuid()

            def pin(path, *, directory=False):
                return workspace_podman._pin(
                    stack, str(path), uid, owner=uid, directory=directory
                )

            pin(data, directory=True)
            registry = pin(path.parent, directory=True)
            pin(path)
            _require(box.find_workspace(workspace_id=path.parent.name)[0] == path)
            store, history = data / "opencode", path.parent / "history"
            absent = tuple(
                path.with_name(name)
                for name in (archive._CHECKPOINT, *archive._HISTORY_JOURNAL)
            )
            _require(not any(map(os.path.lexists, absent)))
            markers = (
                store / "opencode.db",
                store / "opencode.db-wal",
                store / "opencode.db-shm",
                history / "ses_studio_external_mirror.json",
            )
            if existing:
                for marker in markers:
                    expected = (
                        b"Synthetic external mirror sentinel: "
                        + marker.name.encode("ascii")
                        + b"\n"
                    )
                    m_pin = pin(marker)
                    fd = os.open(
                        f"/proc/self/fd/{m_pin.fd}", prepared._READ | os.O_NOATIME
                    )
                    with os.fdopen(fd, "rb") as stream:
                        _require(stream.read(len(expected) + 1) == expected)
            else:
                store.mkdir(mode=0o700)
                history.mkdir(mode=0o700)
                for marker in markers:
                    with marker.open("xb") as stream:
                        stream.write(
                            b"Synthetic external mirror sentinel: "
                            + marker.name.encode("ascii")
                            + b"\n"
                        )
            watch = MirrorWatch(
                stack,
                (
                    (pin(store, directory=True), None),
                    (pin(history, directory=True), None),
                    (pin(path.parent / "controller", directory=True), None),
                    (registry, _REGISTRY_MIRROR),
                ),
                tuple(map(pin, markers)),
                deadline,
                absent=absent,
            )
            _MIRRORS[watch] = path
            try:
                yield watch
            finally:
                del _MIRRORS[watch]
    except merge.DeferredMergeUnverified:
        raise
    except Exception:
        raise merge.DeferredMergeUnverified() from None

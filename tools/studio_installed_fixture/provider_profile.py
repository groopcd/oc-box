"""Fixture-only staged config and readback for the installed Studio Send case.

The pinned stock 2.4.1 config, provider and model routes expose the resolver's
inputs. Only the independent provider child can attest its actual request.
"""

from contextlib import ExitStack, closing, contextmanager
from hashlib import sha256
import json
import os
import re
import select
import sqlite3
import stat
import subprocess
from time import monotonic

from oc_box import private_memory, session_terminal, web_named_protocol
from oc_box import web_manager_resident_sessions as sessions
from oc_box import web_manager_stock_composer as composer
from oc_box import web_studio_conversation as conversation
from oc_box import web_studio_guest_passive_stop as passive
from oc_box import web_studio_guest_prepared_profile as prepared
from oc_box import web_studio_guest_prepared_supervisor as supervisor
from oc_box import web_studio_guest_prepared_work as work
from oc_box import web_studio_guest_startup_inputs as startup_inputs
from oc_box.file_preview_io import _procfs
from oc_box.web_manager_foreground import _ForegroundLaunch
from oc_box.web_manager_native_pair import OriginalPairTransport
from oc_box.web_studio_guest_binding import _ResidentLease
from oc_box.web_studio_guest_prepared_carrier import Custody
from oc_box.web_studio_guest_resident_producer import HeldResidentOwner

from . import provider_role_wire as wire
from .provider_bootstrap import (
    CheckedFixtureProvider,
    DECLINED_TERMINAL,
    _ENDPOINT,
    _PROFILE,
    _bound_terminal,
)
from .provider_receipts import ProviderEvidenceRefused, _require as require


_ROOT = wire.legacy.GUEST_SESSION
SEED_TITLE = "Synthetic Studio browser fixture"
_PROVIDER = "fixture"
_MODEL = wire.legacy.MODEL
_MODEL_REF = {"providerID": _PROVIDER, "id": _MODEL, "variant": "default"}
_CONFIG = ".config/opencode"
_DETAIL = f"/api/session/{_ROOT}"
_LOCALS = (
    ".opencode",
    ".agents",
    ".claude",
    "opencode.json",
    "opencode.jsonc",
    "config.json",
)
_AUTH = (
    "auth.json",
    "opencode.db",
    "opencode.db-wal",
    "opencode.db-shm",
    "opencode.db-journal",
)
_GUEST_DIR = prepared._DIR | os.O_RDONLY
_POLICY = {
    "automations": False,
    "snapshots": False,
    "formatter": False,
    "update": "disable",
    "warming": False,
    "policies": [
        {"action": action, "resource": resource, "effect": effect}
        for action, resource, effect in (
            ("plugin.use", "*", "deny"),
            ("provider.use", "*", "deny"),
            ("tool.use", "*", "deny"),
            ("provider.use", _PROVIDER, "allow"),
        )
    ],
}


def _require(ok):
    require(ok, _PROFILE)


def _json(value):
    # Keep booleans and integers distinct in the closed config comparisons.
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _config():
    value = wire.legacy.guest_config({"policies": []})
    del value["policies"]  # The ordinary prepared supervisor owns this policy.
    value["model"] = {"providerID": _PROVIDER, "model": _MODEL, "variant": "default"}
    model = value["providers"][_PROVIDER]["models"][_MODEL]
    model["capabilities"]["reasoning"] = {"supported": False}
    return value


_CONFIG_BYTES = (_json(_config()) + "\n").encode("ascii")
_CONFIG_SHA = sha256(_CONFIG_BYTES).digest()


def planned_seed(directory, project):
    """One exact synthetic import envelope for the runner's approved native store."""
    conversation._directory(directory)
    _require(type(project) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", project))
    location = {"directory": directory}
    return {
        "info": {
            "id": _ROOT,
            "projectID": project,
            "title": SEED_TITLE,
            "agent": "build",
            "model": dict(_MODEL_REF),
            "cost": 0,
            "tokens": {
                "input": 0,
                "output": 0,
                "reasoning": 0,
                "cache": {"read": 0, "write": 0},
            },
            "outcome": "succeeded",
            "time": {"created": 1, "updated": 3, "busy": 1, "idle": 3},
            "location": location,
        },
        "messages": [
            {
                "id": "msg_studio_seed_user",
                "type": "user",
                "text": "SYNTHETIC_" + _ROOT,
                "time": {"created": 1},
            },
            {
                "id": "msg_studio_seed_idle",
                "type": "idle",
                "outcome": "succeeded",
                "time": {"created": 3},
            },
        ],
        "location": dict(location),
    }


def _profile_file(stack, directory, mount):
    # A previous scandir may have advanced the pinned directory's offset.
    scan = prepared._open(stack, ".", _GUEST_DIR, directory)
    with os.scandir(scan) as rows:
        first = next(rows, None)
        _require(
            first is not None
            and first.name == prepared._PROFILE
            and next(rows, None) is None
        )
    fd, stamp = prepared._artifact(stack, directory, prepared._PROFILE, mount)
    _require(
        os.pread(fd, len(_CONFIG_BYTES) + 1, 0) == _CONFIG_BYTES
        and prepared._file_stamp(os.fstat(fd)) == stamp
        and stat.S_IMODE(stamp[2]) == 0o400
    )
    return fd, (*stamp, _CONFIG_SHA)


@contextmanager
def stage_profile(project, home, *, workspace_id, image_id, deadline):
    """Only for the runner's independently admitted, stopped synthetic home.

    The fixture has already created the private home/config roots. Hold the
    original file across startup; an existing profile is never reused or
    overwritten. No native command, workspace launch, or import occurs here.
    """
    with ExitStack() as stack:
        try:
            roots, paths, cfg, mount = _host_profile(
                stack, project, home, workspace_id, image_id, deadline
            )
            with os.scandir(cfg) as rows:
                _require(next(rows, None) is None)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW
            with os.fdopen(
                os.open(prepared._PROFILE, flags, 0o600, dir_fd=cfg), "wb"
            ) as stream:
                stream.write(_CONFIG_BYTES)
                stream.flush()
                os.fchmod(stream.fileno(), 0o400)
                os.fsync(stream.fileno())
            os.fsync(cfg)
            profile_fd, stamp = _profile_file(stack, cfg, mount)
            selection = _StagedProfile(
                roots, paths, workspace_id, image_id, profile_fd, stamp, fresh=True
            )
            prepared._budget(deadline)
        except Exception:
            raise ProviderEvidenceRefused(_PROFILE) from None
        try:
            yield selection
        finally:
            selection._open = False


def _host_profile(stack, project, home, workspace_id, image_id, deadline):
    prepared._budget(deadline)
    _require(
        web_named_protocol._match(web_named_protocol._HEX64, image_id)
        and web_named_protocol._match(web_named_protocol._HEX32, workspace_id)
    )
    project, home = prepared._locations(str(project), str(home), guest=False)
    project_fd = prepared._absolute(stack, project, deadline)
    home_fd = prepared._absolute(stack, home, deadline)
    roots = tuple(
        prepared._stamp(os.fstat(fd), directory=True) for fd in (project_fd, home_fd)
    )
    mount = prepared._mount(home_fd)
    cfg, _ = prepared._directory(stack, home_fd, ".config", mount)
    cfg, _ = prepared._directory(stack, cfg, "opencode", mount)
    return roots, (str(project), str(home)), cfg, mount


@contextmanager
def pin_staged_profile(project, home, *, workspace_id, image_id, expected, deadline):
    """Reopen the original staged file read-only in a dedicated foreground."""
    with ExitStack() as stack:
        try:
            roots, paths, cfg, mount = _host_profile(
                stack, project, home, workspace_id, image_id, deadline
            )
            fd, stamp = _profile_file(stack, cfg, mount)
            selection = _StagedProfile(roots, paths, workspace_id, image_id, fd, stamp)
            _require(selection.binding() == expected)
            prepared._budget(deadline)
        except Exception:
            raise ProviderEvidenceRefused(_PROFILE) from None
        try:
            yield selection
        finally:
            selection._open = False


def _native_config(read, scope, project, identity, selection):
    _require((selection.directory, selection.session) == (scope.cwd, _ROOT))

    def selected():
        pid, directory, canonical, project_id, row = conversation._snapshot(
            read, identity.endpoint, scope.cwd, _DETAIL, _ROOT
        )
        _require(
            (pid, directory, canonical, project_id)
            == (identity.native_pid, scope.cwd, scope.cwd, project)
            and row.get("model") == _MODEL_REF
            and row.get("agent") == "build"
            and "parentID" not in row
            and "subpath" not in row
            and "archived" not in row["time"]
        )
        return row

    before = selected()
    directory = scope.home + "/" + _CONFIG
    # Stock 2.4.1 Config.Service.entries() returns ordered, normalized
    # documents for this exact Location, including the anonymous inline
    # document. Refuse every additional source (and every extra field).
    entries = [
        {"type": "directory", "path": directory},
        {
            "type": "document",
            "path": directory + "/" + prepared._PROFILE,
            "info": _config(),
        },
        {"type": "document", "info": _POLICY},
    ]
    _require(_json(read("/api/config")) == _json(entries))

    # Before comparing settings we have already refused competing paths,
    # environment inputs and stored credentials. Nothing from these private
    # GETs is retained or returned. Catalog IDs alone are not evidence.
    fixture = _config()["providers"][_PROVIDER]
    # Stock 2.4.1's unscoped catalog can use the built-in provider even
    # when the selected location has a verified fixture configuration.
    providers = read(composer.target(selection, "provider").decode("ascii"))
    _require(
        providers
        == {
            "location": {"directory": scope.cwd},
            "data": [
                {
                    "id": _PROVIDER,
                    "name": _PROVIDER,
                    "activation": "enabled",
                    "package": fixture["package"],
                    "settings": fixture["settings"],
                }
            ],
        }
    )
    model = fixture["models"][_MODEL]
    cap = {key: model["capabilities"][key] for key in ("input", "output", "tools")}
    expected = {
        "id": _MODEL,
        "modelID": _MODEL,
        "providerID": _PROVIDER,
        "name": model["name"],
        # Model.snapshot merges the provider package/settings into the raw
        # default-model response. A model-level overlay would appear here.
        "package": fixture["package"],
        "settings": fixture["settings"],
        "capabilities": cap,
        "variants": [],
        "time": {"released": 0},
        "cost": [],
        "status": "active",
        "enabled": True,
        "limit": model["limit"],
    }
    _require(
        _json(read(composer.target(selection, "model/default").decode("ascii")))
        == _json({"location": {"directory": scope.cwd}, "data": expected})
    )
    _require(selected() == before)


def _native_terminal(read, created):
    """Check the selected root's running singleton (or empty declined list) against BIND."""
    if created is DECLINED_TERMINAL:
        value = read(f"/api/experimental/session/{_ROOT}/terminal")
        _require(
            type(value) is dict and value.keys() == {"data"} and value["data"] == []
        )
        return
    value = read(f"/api/experimental/session/{created.session_id}/terminal")
    _require(
        type(value) is dict
        and value.keys() == {"data"}
        and type(rows := value["data"]) is list
        and len(rows) == 1
    )
    try:
        pid = session_terminal._resident_pty(
            rows[0], created.pty_id, created.session_id, created.directory
        )
    except ValueError:
        raise ProviderEvidenceRefused(_PROFILE) from None
    _require(pid == created.pty_pid)


def _no_stored_overrides(pins, deadline):
    # The stock catalog can read its SQLite cache even with fetching disabled.
    # Reuse the bounded committed-WAL projection; never open the live database
    # with SQLite or query credential/settings values in the scratch image.
    inputs = tuple(
        None if fd is None else work._read(fd, stamp, limit, deadline)
        for fd, stamp, limit in zip(
            pins.sqlite,
            pins.evidence.sqlite_stamps,
            prepared._SQLITE_LIMITS,
            strict=True,
        )
    )
    image = work._committed(*inputs, deadline)
    with closing(sqlite3.connect(":memory:")) as db:
        db.deserialize(bytes(image))
        db.set_progress_handler(lambda: int(monotonic() >= deadline), 1000)
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        try:
            startup_inputs._no_stored_provider_overrides(db)
        except startup_inputs.StartupInputsRefusal:
            raise ProviderEvidenceRefused(_PROFILE) from None
    pins.check(deadline)


def _missing(directory, names):
    for name in names:
        try:
            os.stat(name, dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            continue
        _require(False)


def _guest_paths(stack, root, scope, deadline):
    """Open exact guest paths without following competing config links."""
    cwd, home = prepared._locations(scope.cwd, scope.home, guest=True)
    held = {cwd.parents[-1]: root}
    for path in (cwd, home):
        chain = (*reversed(path.parents), path)
        _require(len(chain) <= 64)
        for parent, child in zip(chain, chain[1:]):
            prepared._budget(deadline)
            if child not in held:
                ancestor = held[parent]
                fd = held[child] = prepared._open(
                    stack, child.name, _GUEST_DIR, ancestor
                )
                _require(
                    (prepared._mount(fd) != prepared._mount(ancestor))
                    == (child in (cwd, home))
                )
    for fd in held.values():
        _missing(fd, _LOCALS)
    etc = prepared._inside(stack, root, "etc", _GUEST_DIR, prepared._mount(root))
    _missing(etc, ("opencode",))
    project_fd, home_fd = held[cwd], held[home]
    _require(
        tuple(
            prepared._stamp(os.fstat(fd), directory=True)
            for fd in (project_fd, home_fd)
        )
        == scope.evidence.roots[:2]
    )
    mount = prepared._mount(home_fd)
    cfg, a = prepared._directory(stack, home_fd, ".config", mount)
    cfg, b = prepared._directory(stack, cfg, "opencode", mount)
    _require((a, b) == scope.evidence.roots[2:4])
    _, stamp = _profile_file(stack, cfg, mount)
    _require(stamp == scope.evidence.profile)
    store = home_fd
    for index, name in ((4, ".local"), (5, "share"), (6, "opencode")):
        store, stamp = prepared._directory(stack, store, name, mount)
        _require(stamp == scope.evidence.roots[index])
    _missing(store, _AUTH)
    # Changes in the inspected ancestor directories are grounds for refusal,
    # including a competing file added and removed between the two reads.
    watched = (*held.values(), etc, cfg)
    return (
        project_fd,
        mount,
        tuple(
            (
                info.st_dev,
                info.st_ino,
                prepared._mount(fd),
                info.st_ctime_ns,
                info.st_mtime_ns,
            )
            for fd in watched
            for info in (os.fstat(fd),)
        ),
    )


def _native_store(stack, process, sqlite, mount, deadline):
    """Reject replacement or missing SQLite files, including a detached WAL."""
    expected = {stamp[:2]: stamp for stamp in sqlite if stamp is not None}
    _require(len(expected) == len(prepared._SQLITE))
    directory = prepared._open(stack, "fd", _GUEST_DIR, process)
    observed = set()
    with os.scandir(directory) as entries:
        for count, entry in enumerate(entries, 1):
            prepared._budget(deadline)
            _require(count <= supervisor._MAX_NATIVE_FDS and entry.name.isdecimal())
            try:
                info = os.stat(entry.name, dir_fd=directory)
            except FileNotFoundError:
                continue  # An unrelated native descriptor can close during census.
            key = info.st_dev, info.st_ino
            if key in expected:
                # Follow only the original process's kernel FD link. The
                # cross-namespace spelling of its target is not authority.
                fd = prepared._open(stack, entry.name, supervisor._PROC, directory)
                _require(
                    prepared._mount(fd) == mount
                    and prepared._file_stamp(os.fstat(fd)) == expected[key]
                )
                observed.add(key)
    _require(observed == expected.keys())


_PROTECTED_NATIVE_PROBE = r"""
import ctypes, fcntl, hashlib, json, os, pathlib, re, resource, stat, sys

resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
cfg = json.loads(sys.stdin.buffer.read().decode("utf-8"))
DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
REG = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
F_GET_SEALS = 1034
IMMUTABLE_SEALS = 0x0001 | 0x0002 | 0x0004 | 0x0008
PROC_MAGIC = 0x9FA0

def req(ok, tag="check"):
    if not ok:
        raise ValueError(tag)

def mnt_id(fd):
    with open(f"/proc/self/fdinfo/{fd}", "rb") as s:
        raw = s.read(4097)
    ids = re.findall(rb"^mnt_id:\s*([0-9]{1,20})$", raw, re.MULTILINE)
    req(len(raw) <= 4096 and len(ids) == 1, "mnt_id")
    return int(ids[0])

def stamp(info, *, directory=False):
    req(
        info.st_uid == os.geteuid()
        and not (info.st_mode & 0o022)
        and (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1),
        "stamp",
    )
    return [info.st_dev, info.st_ino, info.st_mode]

def file_stamp(info):
    return stamp(info) + [info.st_size, info.st_mtime_ns, info.st_ctime_ns]

def procfs_ok(fd):
    buf = ctypes.create_string_buffer(128)
    libc = ctypes.CDLL(None, use_errno=True)
    req(libc.fstatfs(fd, buf) == 0, "fstatfs")
    magic = int.from_bytes(buf.raw[:8], sys.byteorder, signed=False)
    return magic == PROC_MAGIC

def read_proc(dfd, name):
    fd = os.open(name, REG, dir_fd=dfd)
    try:
        chunks = []
        total = 0
        while True:
            part = os.read(fd, 65536)
            if not part:
                break
            total += len(part)
            req(total <= 262144, "proc_limit")
            chunks.append(part)
        return b"".join(chunks)
    finally:
        os.close(fd)

def missing(dfd, names):
    for nm in names:
        try:
            os.stat(nm, dir_fd=dfd, follow_symlinks=False)
        except FileNotFoundError:
            continue
        req(False, f"unexpected:{nm}")

fds = []
def hold(path, flags, dfd=None):
    fd = os.open(path, flags) if dfd is None else os.open(path, flags, dir_fd=dfd)
    fds.append(fd)
    return fd

try:
    init_dir = hold(f"/proc/{cfg['init_pid']}", DIR)
    sib_dir = hold(f"/proc/{cfg['sibling_pid']}", DIR)
    req(os.path.samestat(os.stat("ns/user", dir_fd=sib_dir), os.stat("ns/user", dir_fd=init_dir)), "ns_user")
    req(read_proc(sib_dir, "cgroup") == read_proc(init_dir, "cgroup"), "cgroup")
    for nm in ("mnt", "pid", "net"):
        req(not os.path.samestat(os.stat(f"ns/{nm}", dir_fd=sib_dir), os.stat(f"ns/{nm}", dir_fd=init_dir)), f"ns_diff_{nm}")
    root = hold("root", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC, sib_dir)
    proc = hold("proc", DIR, root)
    req(procfs_ok(proc), "procfs")
    native = hold(str(cfg["native_pid"]), DIR, proc)
    exe = hold("exe", os.O_RDONLY | os.O_CLOEXEC, native)
    req(fcntl.fcntl(exe, F_GET_SEALS) == IMMUTABLE_SEALS, "seals")
    req(os.readlink("exe", dir_fd=native) == "/memfd:oc-box-resident-native (deleted)", "exe_link")
    for nm in ("mnt", "pid", "net", "user"):
        req(os.path.samestat(os.stat(f"ns/{nm}", dir_fd=native), os.stat(f"ns/{nm}", dir_fd=sib_dir)), f"native_ns_{nm}")
    ifaces = read_proc(native, "net/dev").splitlines()
    req(len(ifaces) == 3 and ifaces[2].partition(b":")[0].strip() == b"lo", "net_dev")
    native_root = hold("root", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC, native)
    native_cwd = hold("cwd", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC, native)

    cwd = pathlib.PurePosixPath(cfg["cwd"])
    home = pathlib.PurePosixPath(cfg["home"])
    held = {cwd.parents[-1]: root}
    for path in (cwd, home):
        chain = (*reversed(path.parents), path)
        req(len(chain) <= 64, "depth")
        for parent, child in zip(chain, chain[1:]):
            if child not in held:
                anc = held[parent]
                fd = held[child] = hold(child.name, DIR, anc)
                req((mnt_id(fd) != mnt_id(anc)) == (child in (cwd, home)), "mount_edge")
    for fd in held.values():
        missing(fd, cfg["locals"])
    etc = hold("etc", DIR, root)
    req(mnt_id(etc) == mnt_id(root), "etc_mnt")
    missing(etc, ("opencode",))
    project_fd, home_fd = held[cwd], held[home]
    req([stamp(os.fstat(project_fd), directory=True), stamp(os.fstat(home_fd), directory=True)] == cfg["roots"][:2], "roots_01")
    req(os.path.samestat(os.fstat(root), os.fstat(native_root)), "root_same")
    req(os.path.samestat(os.fstat(native_cwd), os.fstat(project_fd)), "cwd_same")

    home_mnt = mnt_id(home_fd)
    cfg_dir = hold(".config", DIR, home_fd)
    req(mnt_id(cfg_dir) == home_mnt and stamp(os.fstat(cfg_dir), directory=True) == cfg["roots"][2], "root2")
    cfg_oc = hold("opencode", DIR, cfg_dir)
    req(mnt_id(cfg_oc) == home_mnt and stamp(os.fstat(cfg_oc), directory=True) == cfg["roots"][3], "root3")
    scan = hold(".", DIR, cfg_oc)
    with os.scandir(scan) as rows:
        first = next(rows, None)
        req(first is not None and first.name == cfg["profile_name"] and next(rows, None) is None, "profile_only")
    pfd = hold(cfg["profile_name"], REG, cfg_oc)
    pinfo = os.fstat(pfd)
    req(mnt_id(pfd) == home_mnt and file_stamp(pinfo) == cfg["profile_stamp"] and stat.S_IMODE(pinfo.st_mode) == 0o400, "profile_stamp")
    pdata = os.pread(pfd, cfg["profile_size"] + 1, 0)
    req(len(pdata) == cfg["profile_size"] and hashlib.sha256(pdata).hexdigest() == cfg["profile_sha"], "profile_sha")

    store = home_fd
    for idx, nm in ((4, ".local"), (5, "share"), (6, "opencode")):
        store = hold(nm, DIR, store)
        req(mnt_id(store) == home_mnt and stamp(os.fstat(store), directory=True) == cfg["roots"][idx], f"root{idx}")
    missing(store, cfg["auth"])

    expected_sql = {tuple(row[:2]): row for row in cfg["sqlite_stamps"]}
    fd_dir = hold("fd", DIR, native)
    obs = set()
    with os.scandir(fd_dir) as entries:
        for count, entry in enumerate(entries, 1):
            req(count <= cfg["max_fds"] and entry.name.isdecimal(), "max_fds")
            try:
                info = os.stat(entry.name, dir_fd=fd_dir)
            except FileNotFoundError:
                continue
            key = (info.st_dev, info.st_ino)
            if key in expected_sql:
                sfd = hold(entry.name, os.O_RDONLY | os.O_CLOEXEC, fd_dir)
                req(mnt_id(sfd) == home_mnt and file_stamp(os.fstat(sfd)) == expected_sql[key], "sql_stamp")
                obs.add(key)
    req(obs == expected_sql.keys(), "sql_missing")

    req(read_proc(native, "cmdline") == b"\0".join(os.fsencode(a) for a in cfg["argv"]) + b"\0", "cmdline")
    env_raw = read_proc(native, "environ")
    req(env_raw.endswith(b"\0") and sorted(env_raw[:-1].split(b"\0")) == sorted(os.fsencode(e) for e in cfg["expected_env"]), "environ")

    watched = (*held.values(), etc, cfg_oc)
    paths = [
        [info.st_dev, info.st_ino, mnt_id(fd), info.st_ctime_ns, info.st_mtime_ns]
        for fd in watched
        for info in (os.fstat(fd),)
    ]
    n_st, e_st = os.fstat(native), os.fstat(exe)
    sys.stdout.write(json.dumps({"native": [n_st.st_dev, n_st.st_ino], "exe": [e_st.st_dev, e_st.st_ino], "paths": paths}))
finally:
    for fd in reversed(fds):
        try:
            os.close(fd)
        except OSError:
            pass
"""


class _StatKey:
    __slots__ = ("st_dev", "st_ino")

    def __init__(self, dev, ino):
        self.st_dev = dev
        self.st_ino = ino


def _native_process_unshare(
    producer,
    init,
    scope,
    identity,
    password,
    sqlite,
    deadline,
    *,
    protected_candidate,
):
    prepared._budget(deadline)
    init.current()
    _require(
        type(protected_candidate.sibling_pid) is int
        and protected_candidate.sibling_pid > 1
        and type(protected_candidate.sibling_pidfd) is int
        and protected_candidate.sibling_pidfd >= 3
    )
    watch = select.poll()
    watch.register(protected_candidate.sibling_pidfd, select.POLLIN)
    _require(not watch.poll(0))
    home = scope.home
    expected_env = {
        "HOME": home,
        "PWD": scope.cwd,
        "XDG_CONFIG_HOME": home + "/.config",
        "XDG_DATA_HOME": home + "/.local/share",
        "XDG_STATE_HOME": home + "/.local/state",
        "XDG_CACHE_HOME": home + "/.cache",
        "OPENCODE_CONFIG": home + "/" + _CONFIG + "/" + prepared._PROFILE,
        "OPENCODE_DB": prepared._DB,
        "OPENCODE_PASSWORD": password,
        "LANG": "C.UTF-8",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "OPENCODE_FLAGS": "-machines,-sqlite_fts",
        "OPENCODE_DISABLE_AUTOUPDATE": "1",
        "OPENCODE_DISABLE_MODELS_FETCH": "1",
        "OPENCODE_DISABLE_CLAUDE_CODE": "1",
        "OPENCODE_FILEWATCHER_DISABLE": "1",
        "OPENCODE_CONFIG_CONTENT": json.dumps(_POLICY, separators=(",", ":")),
        "BUN_TMPDIR": startup_inputs.shell_view._BUN_CACHE_PATH,
        "OPENCODE_PTY_BIN": "/" + startup_inputs.shell_view._DAEMON,
    }
    sql_rows = [list(row) for row in sqlite if row is not None]
    _require(len(sql_rows) == len(prepared._SQLITE))
    payload = json.dumps(
        {
            "init_pid": init._pid,
            "sibling_pid": protected_candidate.sibling_pid,
            "native_pid": identity.native_pid,
            "cwd": scope.cwd,
            "home": scope.home,
            "argv": [supervisor.resident.NATIVE, *supervisor.resident.startup._ARGS],
            "expected_env": [f"{k}={v}" for k, v in expected_env.items()],
            "roots": [list(r) for r in scope.evidence.roots],
            "profile_name": prepared._PROFILE,
            "profile_stamp": list(scope.evidence.profile[:-1]),
            "profile_sha": scope.evidence.profile[-1],
            "profile_size": len(_CONFIG_BYTES),
            "sqlite_stamps": sql_rows,
            "locals": list(_LOCALS),
            "auth": list(_AUTH),
            "max_fds": supervisor._MAX_NATIVE_FDS,
        }
    ).encode("utf-8")
    remaining = max(0.5, deadline - monotonic())
    result = subprocess.run(
        (
            *producer._engine(),
            "unshare",
            "/usr/bin/python3",
            "-I",
            "-S",
            "-B",
            "-c",
            _PROTECTED_NATIVE_PROBE,
        ),
        input=payload,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        cwd="/",
        env=dict(producer._plan.engine_environment),
        timeout=remaining,
        check=False,
    )
    _require(result.returncode == 0 and 0 < len(result.stdout) <= 65536)
    data = json.loads(result.stdout.decode("ascii"))
    init.current()
    prepared._budget(deadline)
    return (
        _StatKey(*data["native"]),
        _StatKey(*data["exe"]),
        tuple(tuple(row) for row in data["paths"]),
    )


def _native_process(
    stack,
    init,
    scope,
    identity,
    password,
    sqlite,
    deadline,
    *,
    protected_candidate=None,
    producer=None,
):
    prepared._budget(deadline)
    init.current()
    if protected_candidate is None:
        source = init._directory
    else:
        _require(
            type(protected_candidate.sibling_pid) is int
            and protected_candidate.sibling_pid > 1
            and type(protected_candidate.sibling_pidfd) is int
            and protected_candidate.sibling_pidfd >= 3
        )
        watch = select.poll()
        watch.register(protected_candidate.sibling_pidfd, select.POLLIN)
        _require(not watch.poll(0))
        source = prepared._open(
            stack,
            f"/proc/{protected_candidate.sibling_pid}",
            _GUEST_DIR,
        )
        try:
            _require(
                os.path.samestat(
                    os.stat("ns/user", dir_fd=source),
                    os.stat("ns/user", dir_fd=init._directory),
                )
                and passive._read_proc(source, "cgroup")
                == passive._read_proc(init._directory, "cgroup")
                and all(
                    not os.path.samestat(
                        os.stat(f"ns/{name}", dir_fd=source),
                        os.stat(f"ns/{name}", dir_fd=init._directory),
                    )
                    for name in ("mnt", "pid", "net")
                )
            )
        except PermissionError:
            # Protected siblings set PR_SET_DUMPABLE=0, so direct /proc/<pid>/ns
            # and /proc/<pid>/root reads require CAP_SYS_PTRACE in the owning
            # rootless user namespace (via the same pinned `podman unshare`).
            _require(producer is not None)
            return _native_process_unshare(
                producer,
                init,
                scope,
                identity,
                password,
                sqlite,
                deadline,
                protected_candidate=protected_candidate,
            )
    # The first hop is the verified init's (or sibling's) kernel magic link;
    # subsequent lookups use that guest's real procfs and the native guest PID.
    root = prepared._open(
        stack, "root", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC, source
    )
    proc = prepared._open(stack, "proc", _GUEST_DIR, root)
    _require(_procfs(proc))
    native = prepared._open(stack, str(identity.native_pid), _GUEST_DIR, proc)
    exe = prepared._open(stack, "exe", os.O_RDONLY | os.O_CLOEXEC, native)
    _require(
        private_memory.is_sealed(exe, exact=True)
        and os.readlink("exe", dir_fd=native)
        == "/memfd:oc-box-resident-native (deleted)"
        and all(
            os.path.samestat(
                os.stat(f"ns/{name}", dir_fd=native),
                os.stat(f"ns/{name}", dir_fd=source),
            )
            for name in ("mnt", "pid", "net", "user")
        )
    )
    interfaces = passive._read_proc(native, "net/dev").splitlines()
    _require(len(interfaces) == 3 and interfaces[2].partition(b":")[0].strip() == b"lo")
    native_root = prepared._open(
        stack, "root", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC, native
    )
    cwd = prepared._open(
        stack, "cwd", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC, native
    )
    project, mount, paths = _guest_paths(stack, root, scope, deadline)
    _require(
        supervisor._same_fd(root, native_root) and supervisor._same_fd(cwd, project)
    )
    _native_store(stack, native, sqlite, mount, deadline)
    argv = (supervisor.resident.NATIVE, *supervisor.resident.startup._ARGS)
    _require(
        passive._read_proc(native, "cmdline")
        == b"\0".join(map(os.fsencode, argv)) + b"\0"
    )
    # Compare the complete exec environment, including all normal selectors
    # and deny policy. In particular no proxy, model path, global/config
    # override, provider credential, or ambient service credential is carried.
    _check_environment(
        passive._read_proc(native, "environ"),
        scope,
        password,
        protected=protected_candidate is not None,
    )
    init.current()
    prepared._budget(deadline)
    return os.fstat(native), os.fstat(exe), paths


def _check_environment(raw, scope, password, *, protected=False):
    home = scope.home
    environment = {
        "HOME": home,
        "PWD": scope.cwd,
        "XDG_CONFIG_HOME": home + "/.config",
        "XDG_DATA_HOME": home + "/.local/share",
        "XDG_STATE_HOME": home + "/.local/state",
        "XDG_CACHE_HOME": home + "/.cache",
        "OPENCODE_CONFIG": home + "/" + _CONFIG + "/" + prepared._PROFILE,
        "OPENCODE_DB": prepared._DB,
        "OPENCODE_PASSWORD": password,
        "LANG": "C.UTF-8",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "OPENCODE_FLAGS": "-machines,-sqlite_fts",
        "OPENCODE_DISABLE_AUTOUPDATE": "1",
        "OPENCODE_DISABLE_MODELS_FETCH": "1",
        "OPENCODE_DISABLE_CLAUDE_CODE": "1",
        "OPENCODE_FILEWATCHER_DISABLE": "1",
        "OPENCODE_CONFIG_CONTENT": json.dumps(_POLICY, separators=(",", ":")),
    }
    if protected:
        environment["BUN_TMPDIR"] = startup_inputs.shell_view._BUN_CACHE_PATH
        environment["OPENCODE_PTY_BIN"] = "/" + startup_inputs.shell_view._DAEMON
    expected = sorted(
        os.fsencode(f"{key}={value}") for key, value in environment.items()
    )
    _require(raw.endswith(b"\0") and sorted(raw[:-1].split(b"\0")) == expected)


class _StagedProfile:
    def __init__(self, roots, paths, workspace_id, image, fd, stamp, *, fresh=False):
        self._roots, self._paths, self._workspace = roots, paths, workspace_id
        self._image, self._fd, self._stamp = image, fd, stamp
        self._open = True
        self._unused_case = fresh

    def binding(self):
        _require(
            self._open and prepared._file_stamp(os.fstat(self._fd)) == self._stamp[:-1]
        )
        return sha256(
            _json(
                [
                    self._workspace,
                    self._image,
                    self._paths,
                    self._roots,
                    prepared._mount(self._fd),
                    self._stamp[:-1],
                    self._stamp[-1].hex(),
                ]
            ).encode("ascii")
        ).hexdigest()

    def observe_profile(self, run):
        """Bind one callback for ProviderBootstrap to the exact foreground."""
        _require(type(run) is _ForegroundLaunch and self._open)
        terminal = (
            run._terminal_binding
            if run._terminal_binding is not None
            else DECLINED_TERMINAL
        )
        refused = False

        def observe(identity, deadline):
            nonlocal refused
            _require(not refused)
            refused = True
            try:
                result = self._observe(run, identity, terminal, deadline)
            except Exception:
                raise ProviderEvidenceRefused(_PROFILE) from None
            refused = False
            return result

        return observe

    def _observe(self, run, identity, terminal, deadline):
        prepared._budget(deadline)
        owner, source, state = run.owner, run.transport, run.state
        _require(
            self._open
            and type(owner) is HeldResidentOwner
            and type(owner.custody) is Custody
            and owner.custody._fixture is None
            and type(source) is OriginalPairTransport
            and source.reviewed_send_ready()
            and state is not None
            and state is source._state
            and run._workspace_only is True
            and run._send_only_chat is True
        )
        lease = sessions._source_binding(source)
        custody = owner.custody
        held = custody._held
        scope, producer = held._scope, owner._producer
        review, selection = owner.native_send_review, source._selected
        project = source._selected_project
        _require(
            type(lease) is _ResidentLease
            and type(review) is prepared.NativeSendReview
            and lease.owner is owner
            and owner.identity is run._identity is lease.identity is identity
            and identity.version == "2.4.1"
            and identity.workspace_id == self._workspace
            and custody._native_send_granted is scope.native_send_review is review
            and (review.root, review.provider_id, review.model_id)
            == (_ROOT, _PROVIDER, _MODEL)
            and selection is not None
            and (selection.session, selection.directory) == (_ROOT, scope.cwd)
            and type(project) is str
            and terminal is not None
            and _bound_terminal(run, custody, identity, _ROOT) is terminal
            and held._pins._paths == self._paths
            and scope.evidence.roots[:2] == self._roots
            and scope.evidence.profile == self._stamp
            and prepared._file_stamp(os.fstat(self._fd)) == self._stamp[:-1]
        )

        def live():
            if not (
                self._open
                and run.outcome is None
                and run.owner is owner
                and run.transport is source
                and run.state is state is source._state
                and run._identity is identity
                and _bound_terminal(run, custody, identity, _ROOT) is terminal
                and source._selected is state._selected_session is selection
                and source._selected_project == project
                and owner.native_send_review is review
                and owner._control_withheld()
            ):
                return False
            with state._lock:
                # The pre-pair Send readback does not approve provider startup.
                return (
                    state._chat_requires_read_grant is True
                    and state._chat_reads_current()
                )

        def inspect():
            _require(live() and lease.current(deadline, inspect=True) is identity)
            engine = producer._engine()
            info = web_named_protocol._inspect_one(
                producer._box,
                "container",
                identity.container_id,
                env=dict(producer._plan.engine_environment),
                engine=engine,
                deadline=deadline,
            )
            state, host, network = (
                info["State"],
                info["HostConfig"],
                info["NetworkSettings"],
            )
            _require(
                info["Id"] == identity.container_id
                and info["Image"].removeprefix("sha256:") == self._image
                and state["StartedAt"] == identity.started_at
                and state["Status"] == "running"
                and state["Running"] is True
                and state["Paused"] is False
                and state["Restarting"] is False
                and host["Privileged"] is False
                and host["NetworkMode"] == "none"
                and host["PublishAllPorts"] is False
                and host["PortBindings"] in (None, {})
                and network["Ports"] in (None, {})
                and type(held._approved_init) is passive.CatatonitInit
                and producer._engine() == engine
                and live()
            )
            return state["Pid"]

        with ExitStack() as pins:
            pid = inspect()
            init = passive._Init(pins, pid, approved_init=held._approved_init)
            with held._pins.reopen(deadline=deadline) as store:
                _require(
                    store.evidence.profile == self._stamp
                    and store.evidence.roots == scope.evidence.roots
                    and store.evidence.database[:3] == scope.evidence.database[:3]
                )
                sqlite = store.evidence.sqlite_stamps
                protected = custody._protected_candidate if custody._protected else None
                before = _native_process(
                    pins,
                    init,
                    scope,
                    identity,
                    owner.ready.password,
                    sqlite,
                    deadline,
                    protected_candidate=protected,
                    producer=producer,
                )
                _no_stored_overrides(store, deadline)
                with sessions._borrow_paired(
                    source, lease, _ROOT, deadline=deadline, use=None, live=live
                ) as (peer, _):
                    _require(peer.directory == scope.cwd)

                    def read(route):
                        return peer._get(route.encode("ascii"), 8192)

                    expected_terminal = (
                        DECLINED_TERMINAL
                        if terminal is DECLINED_TERMINAL
                        else terminal.created
                    )
                    _native_terminal(read, expected_terminal)
                    _native_config(read, scope, project, identity, selection)
                    _native_terminal(read, expected_terminal)
                store.check(deadline)
                _require(inspect() == pid)
                with ExitStack() as after:
                    current = _native_process(
                        after,
                        init,
                        scope,
                        identity,
                        owner.ready.password,
                        sqlite,
                        deadline,
                        protected_candidate=protected,
                        producer=producer,
                    )
                    _require(
                        all(
                            os.path.samestat(a, b)
                            for a, b in zip(before[:2], current[:2], strict=True)
                        )
                        and before[2] == current[2]
                    )
            _require(source.mint_retired and live())
        return CheckedFixtureProvider(identity, review, terminal, _ENDPOINT, True, True)

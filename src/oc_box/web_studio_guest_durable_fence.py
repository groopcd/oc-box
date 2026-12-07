"""Append-only evidence and original-custody routing for a managed guest."""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
import fcntl
import json
import os
from pathlib import Path
import stat
from threading import current_thread
from time import monotonic
from weakref import ref

if __package__:
    from . import studio_registry, workspace_identity
    from . import web_named_protocol as native, workspace_control as control
    from .web_named_stop_fence import _require_flock
    from .web_studio_guest_owner import GuestOwnerIdentity, _VERSION
    from .workspace_service import (
        LIFECYCLE_LOCK,
        _original_lifecycle_context,
        live_connection,
    )
else:
    import studio_registry
    import workspace_identity
    import web_named_protocol as native
    import workspace_control as control
    from web_named_stop_fence import _require_flock
    from web_studio_guest_owner import GuestOwnerIdentity, _VERSION
    from workspace_service import (
        LIFECYCLE_LOCK,
        _original_lifecycle_context,
        live_connection,
    )


_SLOT = "managed-guest"
_FINISHED = "managed-guest-finished-"
_RELEASE_PENDING = "managed-guest-release-pending.json"
_ROUTE_LOCK = "managed-guest-route.lock"
_LIMIT = 512
_RESTORE_LIMIT = 4096
_RESTORE_ID_LIMIT = 50
_RESTORE_INTENT = "stopped-restore-intent.json"
_RESTORE_RESULT = "stopped-restore-result.json"
_RESTORE_FINISHED = "managed-guest-restore-finished-"
_MAX_SECONDS = 10
_ROUTE_SECONDS = 1
_MAX_CATALOG_ENTRIES = 128
_RENAME_NOREPLACE = 1
_KEYS = {"version", "phase", "workspace", "container", "started_at", "owner", "stop"}


class Phase(Enum):
    ARMED = "armed"
    RETIRING = "retiring"
    RECEIPT = "receipt"
    STOPPED = "stopped"


class Status(Enum):
    ABSENT = "absent"
    UNRESOLVED = "unresolved"
    ACTIVE = "active"


@dataclass(frozen=True, slots=True)
class Observation:
    status: Status
    phase: Phase | None = None  # Visible record, not proof it committed.
    stop_requested: bool | None = None


@dataclass(frozen=True, slots=True, repr=False)
class RunningGuest:
    workspace_id: str
    container_id: str
    started_at: str
    generation: str


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class StoppedRestore:
    workspace_id: str
    container_id: str
    fresh_ids: tuple[str, ...]
    correlation: str


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class StoppedRestoreDispatch:
    target: StoppedRestore


class GuestFenceError(ValueError):
    def __init__(self):
        super().__init__("The managed Studio guest lifetime could not be verified.")


def _require(ok):
    if not ok:
        raise GuestFenceError()


@contextmanager
def _errors():
    try:
        yield
    except Exception:
        raise GuestFenceError() from None


def _path(path, ident):
    path = Path(path)
    _require(
        native._match(native._HEX32, ident)
        and path.anchor == "/"
        and path.name == "workspace.json"
        and path.parent.name == ident
        and path.parent.parent.name == "workspaces"
        and ".." not in path.parts
    )
    return path


def _run_valid(run):
    _require(
        type(run) is RunningGuest
        and native._match(native._HEX32, run.workspace_id)
        and native._match(native._HEX64, run.container_id)
        and native._match(native._STARTED, run.started_at)
        and native._match(native._HEX32, run.generation)
    )
    datetime.fromisoformat(run.started_at[:19])  # Keep the original nanoseconds.


def _stamp(fd):
    info = os.fstat(fd)
    return info.st_dev, info.st_ino


def _route_lock(fd, deadline, *, exclusive):
    how = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
    while True:
        try:
            fcntl.flock(fd, how | fcntl.LOCK_NB)
            return
        except (BlockingIOError, InterruptedError):
            control._pause(deadline)


@contextmanager
def _workspace_route_gate(directory, deadline, *, exclusive, previous=None):
    """Lock a private file independent of the history journal's directory flock."""
    try:
        fd = control._open_file(directory, _ROUTE_LOCK, write=True)
    except FileNotFoundError:
        _require(previous is None)
        try:
            fd = os.open(
                _ROUTE_LOCK,
                os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                0o600,
                dir_fd=directory,
            )
        except FileExistsError:
            fd = control._open_file(directory, _ROUTE_LOCK, write=True)
        else:
            try:
                # Do not change ctime after a concurrent opener has already
                # verified a file created with the correct mode.
                if stat.S_IMODE(os.fstat(fd).st_mode) != 0o600:
                    os.fchmod(fd, 0o600)
            except BaseException:
                os.close(fd)
                raise
    try:
        pinned_dir = _stamp(directory)
        info = control._file_info(fd)
        pinned_lock = studio_registry._stamp(info)
        _require(info.st_size == 0 and (previous is None or previous == pinned_lock))
        _route_lock(fd, deadline, exclusive=exclusive)

        def recheck(current):
            _require(
                _stamp(current) == pinned_dir
                and studio_registry._stamp(os.fstat(fd))
                == studio_registry._entry(current, _ROUTE_LOCK)
                == pinned_lock
            )
            _require_flock(fd, "owner-lock", exclusive=exclusive)
            return pinned_lock

        recheck(directory)
        yield recheck
    finally:
        os.close(fd)


def _exists(directory, name):
    try:
        os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def _require_absent(directory):
    # Even a torn record or dangling link is an obstruction. The archived
    # slot is evidence, not permission to disregard a pending release.
    _require(not _exists(directory, _SLOT) and not _exists(directory, _RELEASE_PENDING))


@contextmanager
def _registry_gate(path, deadline, *, exclusive):
    """Lock the actual workspaces directory, not HOME or a creatable file."""
    catalog_path = studio_registry._path(path.parent.parent)
    with studio_registry._absolute_directory(catalog_path) as catalog:
        control._directory_info(catalog, private=False)
        _route_lock(catalog, deadline, exclusive=exclusive)
        pinned = _stamp(catalog)
        thread, pid = current_thread(), os.getpid()
        active = True

        def recheck(workspace=None):
            _require(active and current_thread() is thread and os.getpid() == pid)
            _require(_stamp(catalog) == pinned)
            _require_flock(catalog, "owner-lock", exclusive=exclusive)
            with studio_registry._absolute_directory(catalog_path) as current:
                control._directory_info(current, private=False)
                _require(_stamp(current) == pinned)
            if workspace is not None:
                entry = os.stat(path.parent.name, dir_fd=catalog, follow_symlinks=False)
                _require((entry.st_dev, entry.st_ino) == _stamp(workspace))

        try:
            recheck()
            yield catalog, recheck
        finally:
            active = False


def _catalog_snapshot(catalog):
    """Bounded, no-follow scan of all registrations in this held catalog."""
    before = studio_registry._stamp(os.fstat(catalog))
    names = []
    # Give each scan its own directory position, not a dup of the locked fd.
    scan = os.open(".", control._DIR_FLAGS, dir_fd=catalog)
    try:
        _require(_stamp(scan) == _stamp(catalog))
        with os.scandir(scan) as entries:
            for entry in entries:
                _require(len(names) < _MAX_CATALOG_ENTRIES)
                _require(native._match(native._HEX32, entry.name))
                names.append(entry.name)
    finally:
        os.close(scan)
    rows = {}
    for ident in sorted(names):
        with _directory(catalog, ident, private=False) as directory:
            stamp = studio_registry._stamp(os.fstat(directory))
            _require_absent(directory)
            rows[ident] = _registered(directory, ident, require_project=True)
            _require(studio_registry._entry(catalog, ident) == stamp)
    _require(studio_registry._stamp(os.fstat(catalog)) == before)
    return before, rows


@contextmanager
def bulk_purge_route(path):
    """Require catalog-wide absence without guessing which projects overlap."""
    with ExitStack() as stack:
        with _errors():
            path = Path(path)
            path = _path(path, path.parent.name)
            catalog, recheck = stack.enter_context(
                _registry_gate(path, monotonic() + _ROUTE_SECONDS, exclusive=True)
            )
            original = _catalog_snapshot(catalog)
            _require(path.parent.name in original[1])
            recheck()

        def verify():
            with _errors():
                recheck()
                _require(_catalog_snapshot(catalog) == original)
                recheck()

        yield verify


def _registration_pin(directory, encoded=None, *, strict_json=False):
    def stamp(fd):
        row = os.fstat(fd)
        return row.st_dev, row.st_ino, row.st_size, row.st_mtime_ns, row.st_ctime_ns

    fd = control._open_file(directory, "workspace.json", private=False)
    try:
        original = stamp(fd)
        if encoded is not None:
            with os.fdopen(fd, "r", closefd=False) as stream:
                # Match the ordinary JSON reader, but read from the pinned
                # descriptor. Compare JSON types as well as Python values.
                observed = json.load(
                    stream,
                    object_pairs_hook=control._marker_object if strict_json else None,
                    parse_constant=studio_registry._invalid_constant
                    if strict_json
                    else None,
                )
            _require(_encoded(observed) == encoded)
        control._same_file(directory, "workspace.json", fd, private=False)
        _require(stamp(fd) == original)
        return original
    finally:
        os.close(fd)


def _registration_parts(record):
    _require(type(record) is dict)
    identity_keys = {"project_identity", workspace_identity.STABLE_IDENTITY_KEY}
    fixed = {key: value for key, value in record.items() if key not in identity_keys}
    identity = {key: record[key] for key in identity_keys if key in record}
    return _encoded(fixed), _encoded(identity)


@contextmanager
def ordinary_route(
    path,
    workspace_id,
    *,
    registration=None,
    allow_identity_refresh=False,
    allow_equal_registration_replacement=False,
    read_only=False,
):
    """Keep the original ordinary route absent until the caller finishes.

    Readers share the private route flock; arming and release take it
    exclusively before control admission. This neither acquires the owner
    flock nor initializes legacy control. When supplied, the original
    selection's registration must match the pinned file. Recheck before
    downstream effects, without selecting a replacement workspace.

    An opt-in caller may re-pin once after its existing verified project
    identity refresh, under the workspace's actual lifecycle flock.
    No other field or directory can change.

    Explicit stop may instead accept an atomic registry replacement whose
    typed JSON is still the exact original selection.

    A read-only preview can check the same pinned registry without creating
    a route lock. It does not exclude fence publication; any effect requires
    a fresh locked route.
    """
    with ExitStack() as stack:
        with _errors():
            path = _path(path, workspace_id)
            directory = stack.enter_context(control._workspace_directory(path))
            _require(
                type(read_only) is bool
                and (
                    not read_only
                    or (
                        not allow_identity_refresh
                        and not allow_equal_registration_replacement
                    )
                )
                and (
                    not allow_equal_registration_replacement
                    or (
                        type(registration) is dict
                        and registration.get("id") == workspace_id
                        and not allow_identity_refresh
                    )
                )
            )
            pinned_dir = _stamp(directory)
            encoded = None if registration is None else _encoded(registration)
            check_gate = None
            if not read_only:
                check_gate = stack.enter_context(
                    _workspace_route_gate(
                        directory, monotonic() + _ROUTE_SECONDS, exclusive=False
                    )
                )
            pinned_record = _registration_pin(directory, encoded)
            original = (
                _registration_parts(registration) if allow_identity_refresh else None
            )
            thread, pid = current_thread(), os.getpid()
        active = True
        refreshed = False

        def recheck(*, refreshed_identity=None):
            nonlocal pinned_record, refreshed
            with _errors(), control._workspace_directory(path) as current:
                _require(
                    active
                    and current_thread() is thread
                    and os.getpid() == pid
                    and _stamp(directory) == _stamp(current) == pinned_dir
                )
                if check_gate is not None:
                    check_gate(current)
                _require_absent(current)
                if refreshed_identity is None:
                    observed = _registration_pin(current)
                    if observed != pinned_record:
                        _require(
                            allow_equal_registration_replacement
                            and observed[:2] != pinned_record[:2]
                            and _registration_pin(current, encoded, strict_json=True)
                            == observed
                        )
                        pinned_record = observed
                else:
                    _require(original is not None and not refreshed)
                    fixed, identity = _registration_parts(refreshed_identity)
                    _require(fixed == original[0] and identity != original[1])
                    held = LIFECYCLE_LOCK.get()
                    _require(type(held) is tuple and len(held) == 2 and held[0] == path)
                    fd = held[1].fileno()
                    _require_flock(fd, "owner-lock")
                    control._same_file(current, "lock", fd, private=False)
                    pinned_record = _registration_pin(
                        current, _encoded(refreshed_identity)
                    )
                    refreshed = True

        try:
            recheck()
            yield recheck
        finally:
            active = False


def _read(directory, name, limit, *, private=True, optional=False):
    try:
        fd = control._open_file(directory, name, private=private)
    except FileNotFoundError:
        if optional:
            return None, None
        raise
    try:
        item = os.fstat(fd)
        raw = os.read(fd, limit + 1)
        control._same_file(directory, name, fd, private=private)
        check = os.fstat(fd)
        _require(
            0 < len(raw) == item.st_size <= limit
            and (item.st_ctime_ns, item.st_mtime_ns, item.st_size)
            == (check.st_ctime_ns, check.st_mtime_ns, check.st_size)
        )
        return raw, (*_stamp(fd), item.st_ctime_ns)
    finally:
        os.close(fd)


def _object(raw):
    value = json.loads(raw, object_pairs_hook=control._marker_object)
    _require(type(value) is dict)
    return value


def _registered(directory, ident, *, require_project=False):
    raw, stamp = _read(directory, "workspace.json", 32768, private=False)
    row = _object(raw)
    _require(
        type(row.get("version")) is int
        and row["version"] == 2
        and row.get("id") == ident
    )
    if require_project:
        # Validate the registration shape, not the project's realpath or
        # availability. A stale but well-formed registration can be absent.
        studio_registry._path(row.get("project"))
    return _stamp(directory), stamp


@contextmanager
def _directory(parent, name, *, private=True, optional=False):
    try:
        fd = os.open(name, control._DIR_FLAGS, dir_fd=parent)
    except FileNotFoundError:
        if not optional:
            raise
        yield None
        return
    try:
        control._directory_info(fd, private=private)
        yield fd
    finally:
        os.close(fd)


def _encoded(row):
    return (
        json.dumps(row, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"
    )


def _phase_name(phase):
    return phase.value + ".json"


def _row_for(row, phase):
    return {**row, "phase": phase.value}


def _history_fields(checkpoint, workspace_history):
    if workspace_history is None:
        _require(native._match(native._HEX64, checkpoint))
        return {"checkpoint": checkpoint}
    _require(checkpoint is None and native._match(native._HEX64, workspace_history))
    return {"workspace_history": workspace_history}


def _armed(slot, workspace):
    raw, _ = _read(slot, _phase_name(Phase.ARMED), _LIMIT)
    row = _object(raw)
    _require(
        row.keys() == _KEYS
        and type(row["version"]) is int
        and row["version"] == 1
        and row["phase"] == Phase.ARMED.value
        and row["workspace"] == workspace
        and native._match(native._HEX64, row["stop"])
    )
    _run_valid(
        RunningGuest(workspace, row["container"], row["started_at"], row["owner"])
    )
    _require(raw == _encoded(row))
    return row


def _phase(slot, row):
    phase = Phase.ARMED
    for required, candidate in (
        (Phase.ARMED, Phase.RETIRING),
        (Phase.RETIRING, Phase.RECEIPT),
        (Phase.RECEIPT, Phase.STOPPED),
    ):
        extra, _ = _read(slot, _phase_name(candidate), _LIMIT, optional=True)
        if extra is not None:
            expected = _row_for(row, candidate)
            if candidate is Phase.STOPPED:
                history = _object(extra)
                expected.update(
                    _history_fields(
                        history.get("checkpoint"), history.get("workspace_history")
                    )
                )
            _require(phase is required and extra == _encoded(expected))
            phase = candidate
    return phase


@contextmanager
def _new_synced_record(directory, name, row):
    # Never undo a failed or partial publication. Even an empty entry can be
    # an obstruction. Keep the exact inode available to a successful caller.
    fd = control._open_file(directory, name, write=True, create=True)
    try:
        control._write_all(fd, _encoded(row))
        os.fsync(fd)
        control._same_file(directory, name, fd)
        os.fsync(directory)
        yield fd
    finally:
        os.close(fd)


def _write_new(slot, name, row):
    with _new_synced_record(slot, name, row):
        pass


def _check_synced_record(directory, name, fd, row, limit):
    raw, stamp = _read(directory, name, limit)
    control._same_file(directory, name, fd)
    item = os.fstat(fd)
    _require(
        raw == _encoded(row) and stamp == (item.st_dev, item.st_ino, item.st_ctime_ns)
    )
    return stamp


def _check_release_pending(directory, fd, row):
    _check_synced_record(directory, _RELEASE_PENDING, fd, row, _LIMIT)


def _move_finished(directory, name):
    """Move the exact evidence without overwrite; this does not release routes."""
    import ctypes

    rename = ctypes.CDLL(None, use_errno=True).renameat2
    rename.argtypes = (
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    )
    rename.restype = ctypes.c_int
    if rename(
        directory, os.fsencode(_SLOT), directory, os.fsencode(name), _RENAME_NOREPLACE
    ):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def _only_records(slot, names):
    names = set(names)
    scan = os.open(".", control._DIR_FLAGS, dir_fd=slot)
    try:
        with os.scandir(scan) as entries:
            for entry in entries:
                _require(entry.name in names)
                names.remove(entry.name)
    finally:
        os.close(scan)
    _require(not names)


def _only_phases(slot, expected):
    _only_records(slot, (_phase_name(phase) for phase in expected))


def lookup(path, workspace_id):
    """Read-only advisory classification. No durable row proves live authority."""
    with _errors():
        path = _path(path, workspace_id)
        with control._workspace_directory(path) as directory:
            _registered(directory, workspace_id)
            stop_requested = None
            try:
                with _directory(directory, _SLOT, optional=True) as slot:
                    if slot is None:
                        return Observation(
                            Status.UNRESOLVED
                            if _exists(directory, _RELEASE_PENDING)
                            else Status.ABSENT
                        )
                    row = _armed(slot, workspace_id)
                    try:
                        with _directory(directory, control._DIRECTORY) as marker_dir:
                            control._validate_locks(marker_dir)
                            latest = control._read_marker(marker_dir)
                        stop_requested = latest["token"] != row["stop"]
                    except (OSError, ValueError):
                        pass
                    return Observation(
                        Status.UNRESOLVED, _phase(slot, row), stop_requested
                    )
            except (OSError, ValueError, TypeError, RecursionError):
                return Observation(Status.UNRESOLVED, stop_requested=stop_requested)


def _remaining(deadline):
    left = deadline - monotonic()
    _require(0 < left <= _MAX_SECONDS)
    return left


class _ReservationOwner:
    def __init__(self, path, workspace, container, baseline):
        self.path, self.workspace, self.container = path, workspace, container
        self.baseline = baseline
        self._held = LIFECYCLE_LOCK.get()
        self._thread, self._pid = current_thread(), os.getpid()
        _require(type(self._held) is tuple and self._held[0] == path)
        self._lock = self._held[1].fileno()
        self._registry = self._slot = self._route = None

    def _owner(self, directory):
        _require(
            LIFECYCLE_LOCK.get() is self._held
            and current_thread() is self._thread
            and os.getpid() == self._pid
            and self._held[1].fileno() == self._lock
        )
        _require_flock(self._lock, "owner-lock")
        control._same_file(directory, "lock", self._lock, private=False)
        if self._route is not None:
            _require(studio_registry._entry(directory, _ROUTE_LOCK) == self._route)
        observed = _registered(directory, self.workspace)
        _require(self._registry is None or observed == self._registry)
        self._registry = observed


class _StartupReservation(_ReservationOwner):
    """A durable obstruction with no restart or recovery authority on disk."""

    def _check(self, directory):
        self._owner(directory)
        _require(not _exists(directory, _RELEASE_PENDING))
        with _directory(directory, _SLOT) as slot:
            _require(_stamp(slot) == self._slot)
            _only_phases(slot, ())

    def check(self, *, deadline):
        with _errors(), control._workspace_directory(self.path) as directory:
            _remaining(deadline)
            self._check(directory)
            _require(control.unchanged(self.path, self.baseline))
            self._check(directory)
            _remaining(deadline)


def reserve_start(path, workspace, container, *, baseline, verify_stopped, deadline):
    """Obstruct ordinary routes durably before any possible passive start.

    An empty slot is deliberately unresolved, including for older Studio
    consumers. Only the original in-process reservation may turn it into the
    existing ARMED record, without unlinking or replacing the slot.
    """
    with _errors(), ExitStack() as stack:
        path = _path(path, workspace)
        _remaining(deadline)
        _require(
            native._match(native._HEX64, container)
            and native._match(native._HEX64, baseline)
            and callable(verify_stopped)
        )
        reservation = _StartupReservation(path, workspace, container, baseline)
        _, catalog_check = stack.enter_context(
            _registry_gate(path, deadline, exclusive=False)
        )
        directory = stack.enter_context(control._workspace_directory(path))
        catalog_check(directory)
        reservation._owner(directory)
        _require_absent(directory)
        check_gate = stack.enter_context(
            _workspace_route_gate(directory, deadline, exclusive=True)
        )
        reservation._route = check_gate(directory)
        catalog_check(directory)
        reservation._owner(directory)
        _require_absent(directory)
        marker = stack.enter_context(_directory(directory, control._DIRECTORY))
        locked = control._acquire_admission(path, _remaining(deadline))
        stack.callback(os.close, locked)

        def recheck():
            catalog_check(directory)
            check_gate(directory)
            with _directory(directory, control._DIRECTORY) as current:
                _require(_stamp(current) == _stamp(marker))
            control._same_file(marker, control._ADMISSION, locked)
            _require_flock(locked, "owner-lock")
            control._validate_locks(marker)
            _require(control._certain(control._read_marker(marker)) == baseline)
            reservation._owner(directory)
            _require_absent(directory)

        recheck()
        _require(verify_stopped(deadline) == container)
        with control._writer(marker):
            recheck()
            _remaining(deadline)
            os.mkdir(_SLOT, 0o700, dir_fd=directory)
            os.fsync(directory)
            with _directory(directory, _SLOT) as slot:
                reservation._slot = _stamp(slot)
            check_gate(directory)
            reservation._check(directory)
            catalog_check(directory)
        _remaining(deadline)
        return reservation


def _stop_binding(marker, baseline):
    control._validate_locks(marker)
    binding = (
        _stamp(marker),
        studio_registry._entry(marker, control._ADMISSION),
        studio_registry._entry(marker, control._WRITER),
        studio_registry._entry(marker, control._MARKER),
    )
    _require(
        control._certain(control._read_marker(marker)) == baseline
        and studio_registry._entry(marker, control._MARKER) == binding[-1]
    )
    return binding


class _StoppedRestoreReservation(_ReservationOwner):
    """The original lock and one attempt, never reconstructed from a receipt."""

    def __init__(self, path, target, baseline, verify_stopped):
        super().__init__(path, target.workspace_id, target.container_id, baseline)
        self._target, self._verify_stopped = target, verify_stopped
        self._original = ref(self)
        self._catalog = self._control = self._intent_stamp = self._ticket = None
        self._dispatch_attempted = self._publish_attempted = False
        self._finished = _RESTORE_FINISHED + target.correlation
        self._intent = {
            "version": 1,
            "phase": "stopped-restore-intent",
            "workspace": target.workspace_id,
            "container": target.container_id,
            "fresh_ids": target.fresh_ids,
            "correlation": target.correlation,
        }

    def _owner(self, directory):
        _require(
            self._original() is self
            and _original_lifecycle_context()
            and live_connection() is None
        )
        super()._owner(directory)

    @contextmanager
    def _gate(self, deadline):
        # Match ordinary lock order. No engine probe, writer I/O, or readback
        # of native history belongs inside this gate.
        with ExitStack() as stack:
            _require(type(deadline) in (int, float))
            _remaining(deadline)
            gate_deadline = min(deadline, monotonic() + _ROUTE_SECONDS)
            catalog, catalog_check = stack.enter_context(
                _registry_gate(self.path, gate_deadline, exclusive=False)
            )
            directory = stack.enter_context(control._workspace_directory(self.path))
            catalog_check(directory)
            self._owner(directory)
            check_route = stack.enter_context(
                _workspace_route_gate(
                    directory, gate_deadline, exclusive=True, previous=self._route
                )
            )
            self._route = check_route(directory)
            marker = stack.enter_context(_directory(directory, control._DIRECTORY))
            admission = control._acquire_admission(self.path, _remaining(gate_deadline))
            stack.callback(os.close, admission)

            def recheck():
                _remaining(deadline)
                catalog_check(directory)
                check_route(directory)
                self._owner(directory)
                with _directory(directory, control._DIRECTORY) as current:
                    _require(_stamp(current) == _stamp(marker))
                control._same_file(marker, control._ADMISSION, admission)
                _require_flock(admission, "owner-lock")
                binding = _stop_binding(marker, self.baseline)
                _require(
                    (self._catalog is None or self._catalog == _stamp(catalog))
                    and (self._control is None or self._control == binding)
                )
                self._catalog, self._control = _stamp(catalog), binding

            with control._writer(marker):
                recheck()
                yield directory, recheck

    def _unclaimed(self, directory):
        _require_absent(directory)
        _require(not _exists(directory, self._finished))

    def _readback(self, slot, *, result=None):
        _require(_stamp(slot) == self._slot)
        if result is None:
            _only_records(slot, (_RESTORE_INTENT,))
        else:
            _only_records(slot, (_RESTORE_INTENT, _RESTORE_RESULT))
            _require(_read(slot, _RESTORE_RESULT, _RESTORE_LIMIT) == result)
        _require(
            _read(slot, _RESTORE_INTENT, _RESTORE_LIMIT)
            == (_encoded(self._intent), self._intent_stamp)
        )

    def _plant(self, directory):
        _require(self._slot is None and not _exists(directory, self._finished))
        os.mkdir(_SLOT, 0o700, dir_fd=directory)
        os.fsync(directory)
        with _directory(directory, _SLOT) as slot:
            self._slot = _stamp(slot)
            with _new_synced_record(slot, _RESTORE_INTENT, self._intent) as fd:
                self._intent_stamp = _check_synced_record(
                    slot, _RESTORE_INTENT, fd, self._intent, _RESTORE_LIMIT
                )

    def _check_intent(self, directory):
        _require(not _exists(directory, self._finished))
        with _directory(directory, _SLOT) as slot:
            self._readback(slot)
            _require(studio_registry._entry(directory, _SLOT)[:2] == self._slot)

    def _active(self, directory):
        _require(not _exists(directory, _RELEASE_PENDING))
        self._check_intent(directory)

    def check_pending(self, target, *, deadline):
        """Check the original intent before dispatch, without taking admission.

        A caller may use this during read-only preflight with its own admission
        observation. Only dispatch takes the short gate and spends the intent.
        """
        with _errors():
            _remaining(deadline)
            _require(target is self._target and not self._dispatch_attempted)
            with (
                studio_registry._absolute_directory(self.path.parent.parent) as catalog,
                control._workspace_directory(self.path) as directory,
                _directory(directory, control._DIRECTORY) as marker,
            ):
                control._directory_info(catalog, private=False)
                self._owner(directory)
                _require(
                    _stamp(catalog) == self._catalog
                    and studio_registry._entry(catalog, self.workspace)[:2]
                    == _stamp(directory)
                    and _stop_binding(marker, self.baseline) == self._control
                )
                self._active(directory)
            _remaining(deadline)
            return target

    @contextmanager
    def dispatch(self, *, deadline):
        """Claim one dispatch. Only immediate launch belongs in the body.

        Send input, wait for strict output EOF/reap, and verify outside this
        context. A launch exception spends the handoff and retains the slot.
        """
        with _errors():
            _require(not self._dispatch_attempted)
            self._dispatch_attempted = True
            with self._gate(deadline) as (directory, _):
                self._active(directory)
            _require(self._verify_stopped(deadline) is self._target)
            with self._gate(deadline) as (directory, recheck):
                self._active(directory)
                ticket = StoppedRestoreDispatch(self._target)
                yield ticket
                recheck()
                self._active(directory)
            self._ticket = ticket

    def publish(self, ticket, *, verify_writer, verify_delta, deadline):
        """Require separate same-attempt native evidence before durable release.

        The fixed writer verifier returns `ticket` only for the exact writer's
        strict EOF/reap and acknowledgment of the exact ordered fresh IDs.
        The fixed delta verifier returns it only after preflight.verify_delta
        on the original stopped store returns those IDs. The original stopped
        verifier must also recheck the same engine, runtime ID and resources.
        """
        with _errors():
            _require(
                type(ticket) is StoppedRestoreDispatch
                and ticket is self._ticket
                and not self._publish_attempted
            )
            self._publish_attempted = True
            with self._gate(deadline) as (directory, _):
                self._active(directory)
            _require(verify_writer(ticket, deadline) is ticket)
            _remaining(deadline)
            _require(verify_delta(ticket, deadline) is ticket)
            _remaining(deadline)
            _require(self._verify_stopped(deadline) is self._target)
            with self._gate(deadline) as (directory, recheck):
                self._active(directory)
                final = {**self._intent, "phase": "stopped-restore-result"}
                pending = {
                    key: self._intent[key]
                    for key in ("version", "workspace", "container", "correlation")
                }
                pending["phase"] = "stopped-restore-release-pending"
                pending["slot"] = self._slot
                with (
                    _directory(directory, _SLOT) as slot,
                    _new_synced_record(directory, _RELEASE_PENDING, pending) as release,
                    _new_synced_record(slot, _RESTORE_RESULT, final) as result,
                ):
                    stamp = _check_synced_record(
                        slot, _RESTORE_RESULT, result, final, _RESTORE_LIMIT
                    )
                    readback = (_encoded(final), stamp)
                    self._readback(slot, result=readback)
                    _check_release_pending(directory, release, pending)
                    recheck()
                    _require(studio_registry._entry(directory, _SLOT)[:2] == self._slot)
                    _move_finished(directory, self._finished)
                    os.fsync(directory)
                    with _directory(directory, self._finished) as retired:
                        self._readback(retired, result=readback)
                    recheck()
                    _require(
                        studio_registry._entry(directory, self._finished)[:2]
                        == self._slot
                        and not _exists(directory, _SLOT)
                    )
                    _check_release_pending(directory, release, pending)
                    _remaining(deadline)
                    # The verified result and move are already durable. A
                    # crash that loses this unlink leaves routes obstructed.
                    os.unlink(_RELEASE_PENDING, dir_fd=directory)
            return ticket


def _validate_restore_target(target, baseline, verify_stopped):
    _require(
        type(target) is StoppedRestore
        and native._match(native._HEX32, target.workspace_id)
        and native._match(native._HEX64, target.container_id)
        and native._match(native._HEX64, target.correlation)
        and native._match(native._HEX64, baseline)
        and callable(verify_stopped)
        and type(target.fresh_ids) is tuple
        and 1 <= len(target.fresh_ids) <= _RESTORE_ID_LIMIT
        and all(
            type(ident) is str
            and len(ident) == 36
            and ident.startswith("ses_")
            and native._match(native._HEX32, ident[4:])
            for ident in target.fresh_ids
        )
        and len(set(target.fresh_ids)) == len(target.fresh_ids)
    )


def reserve_stopped_restore(path, target, *, baseline, verify_stopped, deadline):
    """Reserve one stopped restore; a torn or abandoned intent obstructs routes."""
    with _errors():
        _validate_restore_target(target, baseline, verify_stopped)
        path = _path(path, target.workspace_id)
        reserve = _StoppedRestoreReservation(path, target, baseline, verify_stopped)
        with reserve._gate(deadline) as (directory, _):
            reserve._unclaimed(directory)
        _require(verify_stopped(deadline) is target)
        with reserve._gate(deadline) as (directory, recheck):
            reserve._unclaimed(directory)
            reserve._plant(directory)
            reserve._active(directory)
            recheck()
        return reserve


class _HeldRun:
    """In-process original lock and witnesses; never reconstituted by lookup."""

    def __init__(self, path, target, baseline, current, startup=None):
        self._path, self._target, self._baseline = path, target, baseline
        self._current = current
        self._held = LIFECYCLE_LOCK.get()
        self._thread, self._pid = current_thread(), os.getpid()
        self._original = ref(self)
        _require(
            type(self._held) is tuple and len(self._held) == 2 and self._held[0] == path
        )
        self._lock = self._held[1].fileno()
        self._registry = self._slot = self._identity = self._ticket = None
        self._retirement_control = None
        self._startup = startup
        self._route = None if startup is None else startup._route
        self._blocked = False
        self._release_attempted = False
        self._row = {
            "version": 1,
            "phase": Phase.ARMED.value,
            "workspace": target.workspace_id,
            "container": target.container_id,
            "started_at": target.started_at,
            "owner": target.generation,
            "stop": baseline,
        }

    def _check_owner(self, directory):
        _require(
            LIFECYCLE_LOCK.get() is self._held
            and self._thread is current_thread()
            and self._pid == os.getpid()
            and self._held[1].fileno() == self._lock
        )
        observed = self._observe_owner(directory)
        _require(self._registry is None or observed == self._registry)
        self._registry = observed

    def _observe_owner(self, directory):
        _require_flock(self._lock, "owner-lock")
        with control._workspace_directory(self._path) as current:
            _require(_stamp(directory) == _stamp(current))
            control._same_file(current, "lock", self._lock, private=False)
            if self._route is not None:
                _require(studio_registry._entry(current, _ROUTE_LOCK) == self._route)
            return _registered(current, self._target.workspace_id)

    def _check_phase(self, directory, expected):
        self._check_owner(directory)
        self._observe_phase(directory, expected)

    def _observe_phase(self, directory, expected):
        if expected is None:
            if self._startup is not None:
                self._startup._check(directory)
            else:
                _require_absent(directory)
            return
        with _directory(directory, _SLOT) as slot:
            _require(
                _stamp(slot) == self._slot
                and _armed(slot, self._target.workspace_id) == self._row
                and _phase(slot, self._row) is expected
            )

    def check_live_borrow(self, identity, *, deadline):
        """Read-only check of the actual arm and owner's still-held kernel lock.

        A private Gateway may borrow this evidence on its registered threads.
        No ContextVar, wait custody, publication, or retirement comes with it.
        """

        def recheck(directory):
            _require(
                self._pid == os.getpid()
                and self._thread.is_alive()
                and self._held[1].fileno() == self._lock
                and identity is not None
                and identity is self._identity
                and self._ticket is None
                and not self._blocked
                and self._observe_owner(directory) == self._registry
            )
            self._observe_phase(directory, Phase.ARMED)

        with _errors(), control._workspace_directory(self._path) as directory:
            _remaining(deadline)
            recheck(directory)
            _require(control.unchanged(self._path, self._baseline))
            recheck(directory)
            _remaining(deadline)

    def _editing(self, expected, publish, deadline, witness, original):
        with _errors(), ExitStack() as stack:
            _require(not self._blocked and type(deadline) in (int, float))
            self._blocked = True  # A failed/ambiguous observation is sticky.
            catalog_check = check_gate = None
            if expected is None:
                _remaining(deadline)
                _, catalog_check = stack.enter_context(
                    _registry_gate(self._path, deadline, exclusive=False)
                )
            directory = stack.enter_context(control._workspace_directory(self._path))
            if expected is None:
                # Take the route gate before admission so an ordinary stop
                # cannot be waiting for admission while we wait for its route.
                catalog_check(directory)
                self._check_phase(directory, expected)
                _remaining(deadline)
                check_gate = stack.enter_context(
                    _workspace_route_gate(
                        directory, deadline, exclusive=True, previous=self._route
                    )
                )
                self._route = check_gate(directory)
            self._check_phase(directory, expected)
            marker = stack.enter_context(_directory(directory, control._DIRECTORY))
            locked = control._acquire_admission(self._path, _remaining(deadline))
            stack.callback(os.close, locked)

            def recheck():
                if catalog_check is not None:
                    catalog_check(directory)
                    check_gate(directory)
                with _directory(directory, control._DIRECTORY) as current:
                    _require(_stamp(current) == _stamp(marker))
                control._same_file(marker, control._ADMISSION, locked)
                _require_flock(locked, "owner-lock")
                control._validate_locks(marker)
                _require(
                    control._certain(control._read_marker(marker)) == self._baseline
                )
                self._check_phase(directory, expected)

            recheck()
            # Stop can publish while the witness is working. Do not hold the
            # marker-writer lock around external verification.
            _remaining(deadline)
            _require(witness(deadline) is original)
            with control._writer(marker):
                recheck()
                _remaining(deadline)
                if publish is Phase.RECEIPT:
                    # Preserve the control identity witnessed at reap for a
                    # possible coupled handoff; the ordinary receipt stays exact.
                    self._retirement_control = _stop_binding(marker, self._baseline)
                if publish is not None:
                    if expected is None and self._startup is None:
                        os.mkdir(_SLOT, 0o700, dir_fd=directory)
                        os.fsync(
                            directory
                        )  # Durable obstruction even if file creation tears.
                    with _directory(directory, _SLOT) as slot:
                        pin = _stamp(slot)
                        _require(self._slot is None or self._slot == pin)
                        _require(self._startup is None or self._startup._slot == pin)
                        self._slot = pin
                        _write_new(
                            slot, _phase_name(publish), _row_for(self._row, publish)
                        )
                    if catalog_check is not None:
                        catalog_check(directory)
                        check_gate(directory)
                    self._check_phase(directory, publish)
                _remaining(deadline)
        self._blocked = False

    def review_active(self, identity, *, deadline):
        """Only the live original proof can contribute a transient ACTIVE observation."""
        with _errors():
            _require(
                self._ticket is None
                and type(identity) is GuestOwnerIdentity
                and identity.version == _VERSION
                and (self._identity is None or identity is self._identity)
                and RunningGuest(
                    identity.workspace_id,
                    identity.container_id,
                    identity.started_at,
                    identity.generation,
                )
                == self._target
            )
            self._editing(Phase.ARMED, None, deadline, self._current, identity)
            self._identity = identity
            return Observation(Status.ACTIVE, Phase.ARMED, False)

    def begin_retirement(self, *, deadline):
        """Record a pending retirement before effects, not permission for EOF."""
        _require(self._identity is not None and self._ticket is None)
        self._editing(
            Phase.ARMED, Phase.RETIRING, deadline, self._current, self._identity
        )
        self._ticket = object()
        return self._ticket

    def check_exec_custody(self, *, deadline, identity=None, ticket=None):
        """Check the held phase without invoking a live witness or taking a wait."""
        with _errors():
            _remaining(deadline)
            _require(not self._blocked)
            if ticket is None:
                _require(
                    self._ticket is None and self._identity is None and identity is None
                )
                expected = Phase.ARMED
            else:
                _require(
                    self._ticket is ticket
                    and self._identity is identity
                    and identity is not None
                )
                expected = Phase.RETIRING
            with control._workspace_directory(self._path) as directory:
                self._check_phase(directory, expected)
                _require(control.unchanged(self._path, self._baseline))
                self._check_phase(directory, expected)
            _remaining(deadline)

    def record_retirement(self, ticket, *, verify, deadline):
        """Record externally checked original receipt; never clear the fence.

        A trusted verifier returns this exact in-memory ticket only after
        checking the original exec, receipt, strict EOF and exact reap. A
        worker's write or an on-disk row is not that verifier.
        """
        _require(ticket is not None and ticket is self._ticket and callable(verify))
        self._editing(Phase.RETIRING, Phase.RECEIPT, deadline, verify, ticket)

    def check_retirement_record(self, ticket, *, deadline):
        """Check the held receipt phase, not the native reap or engine state."""
        with _errors():
            _remaining(deadline)
            _require(
                not self._blocked and ticket is not None and ticket is self._ticket
            )
            with control._workspace_directory(self._path) as directory:
                self._check_phase(directory, Phase.RECEIPT)
                _require(control.unchanged(self._path, self._baseline))
                self._check_phase(directory, Phase.RECEIPT)
            _remaining(deadline)

    @contextmanager
    def _stop_authority(self, ticket, *, deadline, release=False):
        """Admission and the short stop-intent writer gate for this exact receipt."""
        with _errors(), ExitStack() as stack:
            _require(
                not self._blocked and ticket is not None and ticket is self._ticket
            )
            catalog_check = check_gate = None
            if release:
                _, catalog_check = stack.enter_context(
                    _registry_gate(self._path, deadline, exclusive=False)
                )
            directory = stack.enter_context(control._workspace_directory(self._path))
            if release:
                catalog_check(directory)
                self._check_phase(directory, Phase.RECEIPT)
                # Serialize the transition between the two blocking names
                # with cooperating ordinary routes.
                check_gate = stack.enter_context(
                    _workspace_route_gate(
                        directory, deadline, exclusive=True, previous=self._route
                    )
                )
            self._check_phase(directory, Phase.RECEIPT)
            marker = stack.enter_context(_directory(directory, control._DIRECTORY))
            admission = control._acquire_admission(self._path, _remaining(deadline))
            stack.callback(os.close, admission)

            def recheck_binding():
                _remaining(deadline)
                if catalog_check is not None:
                    catalog_check(directory)
                    check_gate(directory)
                with _directory(directory, control._DIRECTORY) as current:
                    _require(_stamp(current) == _stamp(marker))
                control._same_file(marker, control._ADMISSION, admission)
                _require_flock(admission, "owner-lock")
                control._validate_locks(marker)
                _require(
                    control._certain(control._read_marker(marker)) == self._baseline
                )
                self._check_owner(directory)

            def recheck():
                recheck_binding()
                self._observe_phase(directory, Phase.RECEIPT)

            @contextmanager
            def publication():
                with control._writer(marker):
                    recheck()
                    yield (directory, recheck_binding) if release else directory

            recheck()
            yield publication

    def _finalize_stop(
        self,
        ticket,
        *,
        checkpoint=None,
        workspace_history=None,
        check_workspace_store=None,
        verify,
        guard,
        deadline,
    ):
        """Publish and retain final evidence; authorize release only on success.

        The fixed stop pass supplies independent engine proof and a recheck of
        the selected history disposition. No disk receipt can invoke this.
        """
        with _errors():
            _require(
                ticket is not None
                and ticket is self._ticket
                and self._original() is self
                and not self._release_attempted
            )
            history = _history_fields(checkpoint, workspace_history)
            _require(
                check_workspace_store is None
                if workspace_history is None
                else callable(check_workspace_store)
            )
            self._release_attempted = True
            with self._stop_authority(
                ticket, deadline=deadline, release=True
            ) as commit:
                _require(verify(deadline) is self._target)
                with commit() as (directory, recheck):
                    guard(deadline)
                    self._publish_stopped(
                        directory,
                        recheck,
                        history,
                        deadline,
                        check_workspace_store=check_workspace_store,
                    )
            return self._target

    def _finalize_stop_for_restore(
        self,
        ticket,
        target,
        *,
        workspace_history,
        verify,
        verify_history,
        verify_stopped,
        deadline,
    ):
        """Transfer this exact reaped lifetime to one already approved restore.

        The fixed stop verifier returns the original RunningGuest after the
        exact reap and stop checks. The fixed verify_history(digest, deadline)
        returns target only for the original workspace-history disposition and
        its still-matching store. verify_stopped(deadline) rechecks the same
        original engine and stopped resources and returns the identical target;
        it must also work after the old stop receipt moves.
        """
        with _errors():
            _require(
                ticket is not None
                and ticket is self._ticket
                and self._original() is self
                and not self._blocked
                and not self._release_attempted
            )
            self._release_attempted = True
            history = _history_fields(None, workspace_history)
            _validate_restore_target(target, self._baseline, verify_stopped)
            _require(
                target.workspace_id == self._target.workspace_id
                and target.container_id == self._target.container_id
                and self._retirement_control is not None
            )
            reserve = _StoppedRestoreReservation(
                self._path, target, self._baseline, verify_stopped
            )
            _require(reserve._held is self._held and reserve._lock == self._lock)
            reserve._registry, reserve._route = self._registry, self._route
            reserve._control = self._retirement_control
            with reserve._gate(deadline) as (directory, _):
                self._check_phase(directory, Phase.RECEIPT)
                _require(
                    not _exists(directory, _RELEASE_PENDING)
                    and not _exists(directory, reserve._finished)
                )
            _require(verify(deadline) is self._target)
            _remaining(deadline)
            _require(verify_history(workspace_history, deadline) is target)
            _remaining(deadline)
            _require(verify_stopped(deadline) is target)
            with reserve._gate(deadline) as (directory, recheck):
                self._publish_stopped(
                    directory, recheck, history, deadline, restore=reserve
                )
            return reserve

    def _read_stopped(self, retired, final):
        _require(_stamp(retired) == self._slot)
        _only_phases(retired, Phase)
        stopped, stamp = _read(retired, _phase_name(Phase.STOPPED), _LIMIT)
        _require(
            _armed(retired, self._target.workspace_id) == self._row
            and _phase(retired, self._row) is Phase.STOPPED
            and stopped == _encoded(final)
        )
        return stamp

    def _publish_stopped(
        self,
        directory,
        recheck,
        history,
        deadline,
        *,
        check_workspace_store=None,
        restore=None,
    ):
        recheck()
        self._observe_phase(directory, Phase.RECEIPT)
        _remaining(deadline)
        final = {**_row_for(self._row, Phase.STOPPED), **history}
        name = _FINISHED + self._target.generation
        _require(not _exists(directory, name))
        pending = {**final, "phase": "release-pending", "slot": self._slot}
        self._blocked = True
        with (
            _directory(directory, _SLOT) as slot,
            _new_synced_record(directory, _RELEASE_PENDING, pending) as fd,
        ):
            _require(_stamp(slot) == self._slot)
            _only_phases(slot, (Phase.ARMED, Phase.RETIRING, Phase.RECEIPT))
            _write_new(slot, _phase_name(Phase.STOPPED), final)
            _only_phases(slot, Phase)
            self._check_phase(directory, Phase.STOPPED)
            _check_release_pending(directory, fd, pending)
            _remaining(deadline)
            _move_finished(directory, name)
            os.fsync(directory)
            with _directory(directory, name) as retired:
                stopped = self._read_stopped(retired, final)
                recheck()
                _require(
                    studio_registry._entry(directory, name)[:2] == self._slot
                    and not _exists(directory, _SLOT)
                )
                if check_workspace_store is not None:
                    check_workspace_store(deadline)
                if restore is not None:
                    # The original release obstruction must cover the entire
                    # gap, including an empty or torn replacement slot.
                    _check_release_pending(directory, fd, pending)
                    restore._plant(directory)
                    recheck()
                    _require(
                        restore._slot != self._slot
                        and studio_registry._entry(directory, name)[:2] == self._slot
                        and self._read_stopped(retired, final) == stopped
                    )
                    restore._check_intent(directory)
                _check_release_pending(directory, fd, pending)
                _remaining(deadline)
                # The move and evidence are already durable. A lost unlink
                # leaves the exact original obstruction in place.
                os.unlink(_RELEASE_PENDING, dir_fd=directory)


def arm(path, target, *, baseline, verify_running, current, deadline, startup=None):
    """Arm before managed work on an already-verified running generation only.

    `verify_running(until)` must return the original exact target after an
    independent, bounded inspection. `current(until)` later returns the
    original guest owner identity. Neither is provided by persistent state.
    No API here creates, starts, or removes a container.
    """
    with _errors():
        _run_valid(target)
        _require(
            native._match(native._HEX64, baseline)
            and callable(verify_running)
            and callable(current)
        )
        path = _path(path, target.workspace_id)
        if startup is not None:
            _require(
                type(startup) is _StartupReservation
                and startup.path == path
                and startup.workspace == target.workspace_id
                and startup.container == target.container_id
                and startup.baseline == baseline
            )
        held = _HeldRun(path, target, baseline, current, startup)
        held._editing(None, Phase.ARMED, deadline, verify_running, target)
        return held

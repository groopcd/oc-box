"""Manager read dispatch over one exact locally approved owner."""

from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
from enum import Enum
import json
import os
from pathlib import Path
import re
import subprocess
from threading import Lock
from time import monotonic
from urllib.parse import urlsplit
from weakref import WeakKeyDictionary

if __package__:
    from . import (
        history_recovery,
        status_report,
        tui_storage,
        web_history,
        web_manager_access,
        web_manager_data,
        web_manager_owner as owners,
        web_named_protocol,
        web_named_headers,
    )
    from .web_studio_guest_resident_producer import HeldResidentOwner
else:
    import history_recovery
    import status_report
    import tui_storage
    import web_history
    import web_manager_access
    import web_manager_data
    import web_manager_owner as owners
    import web_named_protocol
    import web_named_headers
    from web_studio_guest_resident_producer import HeldResidentOwner


class ReadKind(Enum):
    STATUS = "status"
    SESSIONS = "sessions"
    LOGS = "logs"
    STORAGE = "storage"
    MEASURE = "measure"


_CAPABILITY = {
    ReadKind.STATUS: web_manager_access.Capability.STATUS,
    ReadKind.SESSIONS: web_manager_access.Capability.SESSIONS,
    ReadKind.LOGS: web_manager_access.Capability.LOGS,
    ReadKind.STORAGE: web_manager_access.Capability.STORAGE,
    ReadKind.MEASURE: web_manager_access.Capability.STORAGE_MEASURE,
}
_READ_PREFIX = "/auth/oc-box-manager/"
_LOG_QUERY = re.compile(
    r"logs\?source=(activity|preparation)&level=(debug|info|warn|error)"
)
_INSPECT_LIMIT = 1024 * 1024
_SIZE_OUTPUT_LIMIT = 64


class ManagerReadBusy(ValueError):
    def __init__(self):
        super().__init__("Another manager snapshot is in progress.")


@dataclass(frozen=True, slots=True)
class ReadQuery:
    kind: ReadKind
    source: str | None = None
    level: str | None = None
    session_step: str | None = None

    def __post_init__(self):
        if type(self.kind) is not ReadKind or (
            self.session_step is not None
            and (
                self.kind is not ReadKind.SESSIONS
                or type(self.session_step) is not str
                or self.session_step not in ("older", "newer")
            )
        ):
            raise web_manager_data.ManagerDataError()
        if self.kind is ReadKind.LOGS:
            if (
                type(self.source) is not str
                or self.source not in ("activity", "preparation")
                or type(self.level) is not str
                or self.level not in ("debug", "info", "warn", "error")
            ):
                raise web_manager_data.ManagerDataError()
        elif self.source is not None or self.level is not None:
            raise web_manager_data.ManagerDataError()


def parse_read(scope, *, actual_origin, method, target, headers, body):
    """Translate fixed request fields from a trusted isolated listener.

    The private HTTP parser must already have consumed exactly one framed
    request. This check is not browser authentication, host approval, or a
    substitute for the original listener's identity check. Never expose this
    adapter on the native origin.
    """
    if (
        type(scope) is not web_manager_access.ManagerScope
        or type(actual_origin) is not str
        or actual_origin != scope.manager_origin
        or type(method) is not str
        or method not in ("GET", "POST")
        or type(target) is not str
        or len(target) > 128
        or not target.startswith(_READ_PREFIX)
        or type(body) is not bytes
        or body
    ):
        raise web_manager_data.ManagerDataError()
    try:
        fields = web_named_headers._fields(
            headers, scope.manager_origin.removeprefix("http://")
        )
        referer = fields.get("referer")
        if referer is not None:
            parsed = urlsplit(referer)
            if parsed.scheme + "://" + parsed.netloc != scope.manager_origin:
                raise web_manager_data.ManagerDataError()
    except ValueError:
        raise web_manager_data.ManagerDataError() from None
    origin = fields.get("origin")
    if (
        origin not in (None, scope.manager_origin)
        or (method == "POST" and origin is None)
        or fields.get("sec-fetch-site") != "same-origin"
        or fields.get("sec-fetch-dest") != "empty"
        or fields.get("sec-fetch-mode") not in ("cors", "same-origin")
        or fields.get("accept") != "application/json"
        or fields.get("content-length", "0") != "0"
        or {"transfer-encoding", "upgrade", "cookie", "expect", "trailer"}
        & fields.keys()
        or any(
            part.strip().lower() == "upgrade"
            for part in fields.get("connection", "").split(",")
        )
    ):
        raise web_manager_data.ManagerDataError()
    route = target.removeprefix(_READ_PREFIX)
    if method == "POST" and route == "measure":
        return ReadQuery(ReadKind.MEASURE)
    if method == "GET":
        if route == "status":
            return ReadQuery(ReadKind.STATUS)
        if route == "storage":
            return ReadQuery(ReadKind.STORAGE)
        match = _LOG_QUERY.fullmatch(route)
        if match is not None:
            return ReadQuery(ReadKind.LOGS, *match.groups())
    raise web_manager_data.ManagerDataError()


_OWNER_CPU_SAMPLERS_LOCK = Lock()
_OWNER_CPU_SAMPLERS = WeakKeyDictionary()


def _owner_cpu_sampler(owner):
    """Return a per-owner ContainerCpuSampler for live interval CPU deltas."""
    # HeldResidentOwner is slotted without __weakref__ (Python 3.10+ compat),
    # while its 1:1 ResidentOwnerProducer is weakrefable and identity-bound.
    key = (
        owner._producer
        if type(owner) is HeldResidentOwner
        and getattr(owner, "_producer", None) is not None
        else owner
    )
    try:
        with _OWNER_CPU_SAMPLERS_LOCK:
            sampler = _OWNER_CPU_SAMPLERS.get(key)
            if sampler is None:
                sampler = status_report.ContainerCpuSampler(max_entries=4)
                _OWNER_CPU_SAMPLERS[key] = sampler
            return sampler
    except TypeError:
        return status_report.ContainerCpuSampler(max_entries=4)


class WorkspaceReportCollector:
    """Use one pinned host registration and the existing status collector.

    Construct only from the host's scope and its verified record. This does
    not establish that the workspace owner or the browser is still current;
    ``ManagerReads`` performs those independent checks around every use.
    Raw reports are private until projected.
    """

    def __init__(self, box, scope, record, *, cpu_sampler=None):
        if (
            type(scope) is not web_manager_data.WorkspaceScope
            or type(record) is not tui_storage.WorkspaceActionRecord
            or type(record.row) is not tui_storage.StorageRecord
            or record.row.workspace_id != scope.workspace_id
            or record.project_condition != "present"
        ):
            raise web_manager_data.ManagerDataError()
        self._box = box
        self._scope = scope
        self._record = record
        self._cpu_sampler = cpu_sampler

    def _current(self):
        if os.environ.get("OC_BOX_CONTAINER") == "1":
            raise web_manager_data.ManagerDataError()
        try:
            found = tui_storage.read_workspace_action(
                self._box, self._scope.workspace_id
            )
        except Exception:  # noqa: BLE001 - no raw registry diagnostics escape.
            raise web_manager_data.ManagerDataError() from None
        saved = self._record
        if (
            type(found) is not tui_storage.WorkspaceActionRecord
            or found.row != saved.row
            or found.identity != saved.identity
            or found.registry_identity != saved.registry_identity
            or found.fingerprint != saved.fingerprint
            or found.project_condition != saved.project_condition
            or type(found.data) is not dict
            or {
                name: found.data.get(name)
                for name in ("id", "project", "container", "home_volume")
            }
            != {
                "id": saved.row.workspace_id,
                "project": saved.row.project,
                "container": saved.row.container,
                "home_volume": saved.row.home_volume,
            }
        ):
            raise web_manager_data.ManagerDataError()
        return found

    def __call__(self, scope, *, scan_storage):
        def podman(*args, **kwargs):
            return self._box.podman(
                *args, env=self._box.maintenance_host_env(), private=True, **kwargs
            )

        return self._report(scope, podman, scan_storage=scan_storage)

    def _report(self, scope, podman, *, scan_storage, **options):
        web_manager_data.require_current(self._scope, scope)
        if type(scan_storage) is not bool:
            raise web_manager_data.ManagerDataError()
        found = self._current()
        # Do not let a reused container name substitute another engine resource.
        registration = {**found.data, "container": scope.container_id}

        extra = (
            {"cpu_sampler": self._cpu_sampler}
            if self._cpu_sampler is not None and "cpu_sampler" not in options
            else {}
        )
        report = status_report.collect_reports(
            [(found.row.record_path, registration)],
            podman=podman,
            # Status and sizes need no retained host-session metadata.
            session_state=lambda _path: {},
            scan_storage=scan_storage,
            **extra,
            **options,
        )
        self._current()
        return report


@contextmanager
def _pinned_directory(path):
    """Pin the selected scan root without traversing symlinks."""
    if not path.is_absolute() or path.anchor != "/" or ".." in path.parts:
        raise web_manager_data.ManagerDataError()
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags)
    try:
        for component in path.parts[1:]:
            next_fd = os.open(component, flags, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        yield fd
    finally:
        os.close(fd)


def _owner_engine_env(owner):
    if type(owner) is HeldResidentOwner:
        if not owner._same_custody():
            raise web_manager_data.ManagerDataError()
        return owner._producer._proof._engine_env
    return owner._engine_env


def original_workspace_read(owner, identity, query, *, deadline, current):
    """Use only the original owner/registration and the closed document query."""
    resident = type(owner) is HeldResidentOwner

    def require_current():
        current_identity = owner.identity if resident else owner._identity
        if (
            current_identity is not identity
            or (resident and not owner._same_custody())
            or monotonic() >= deadline
            or not current()
        ):
            raise web_manager_data.ManagerDataError()

    if type(query) is not ReadQuery or query.session_step is not None:
        raise web_manager_data.ManagerDataError()
    require_current()
    engine_env = _owner_engine_env(owner)
    scope = web_manager_data.WorkspaceScope(
        identity.workspace_id, identity.container_id
    )
    box = owner.owner.box
    record = tui_storage.read_workspace_action(box, scope.workspace_id)
    if owners._is_attached(owner):
        if record.row.record_path != owner.owner.path or any(
            record.data.get(key) != owner.data.get(key)
            for key in ("id", "container", "home_volume", "project", "home", "version")
        ):
            raise web_manager_data.ManagerDataError()
    elif record.row.record_path != owner.owner.path or record.data != owner.data:
        raise web_manager_data.ManagerDataError()
    collector = WorkspaceReportCollector(
        box,
        scope,
        record,
        cpu_sampler=_owner_cpu_sampler(owner)
        if query.kind is ReadKind.STATUS
        else None,
    )

    if query.kind is ReadKind.SESSIONS:

        def current_catalog():
            require_current()
            return True

        result = web_history.original_catalog(
            owner, identity, deadline=deadline, current=current_catalog
        )
    elif query.kind is ReadKind.LOGS:
        require_current()
        result = web_manager_data.read_logs(
            scope,
            live_scope=scope,
            source=query.source,
            level=query.level,
            root=record.row.state_root,
        )
    else:
        result = _original_report(
            owner,
            identity,
            collector,
            query,
            deadline=deadline,
            require_current=require_current,
            engine_env=engine_env,
        )
    collector._current()
    require_current()
    return result


def _original_report(
    owner, identity, collector, query, *, deadline, require_current, engine_env=None
):
    if engine_env is None:
        engine_env = _owner_engine_env(owner)
    box, scope, record = collector._box, collector._scope, collector._record
    status = query.kind is ReadKind.STATUS
    measure = query.kind is ReadKind.MEASURE
    inspect = ("container", "inspect", scope.container_id)
    size_inspect = ("container", "inspect", "--size", scope.container_id)
    volume = ("volume", "inspect", record.row.home_volume)
    volume_exists = ("volume", "exists", record.row.home_volume)
    stats = (
        "stats",
        "--no-stream",
        "--no-reset",
        "--no-trunc",
        "--format",
        "{{json .ContainerStats}}",
        scope.container_id,
    )
    allowed = (inspect, stats) if status else (inspect, volume, volume_exists)
    if measure:
        allowed += (size_inspect,)
    home_mount = None
    measured_home = None

    def podman(*args, capture, timeout, check=True):
        nonlocal home_mount, measured_home
        if (
            args not in allowed
            or capture is not True
            or (args in (volume, volume_exists) and home_mount is None)
        ):
            raise web_manager_data.ManagerDataError()
        require_current()
        with box.captured_output(private=True) as output:
            remaining = min(timeout, deadline - monotonic())
            if remaining <= 0:
                raise web_manager_data.ManagerDataError()
            result = box.podman(
                *args,
                check=False,
                private=True,
                timeout=remaining,
                env=engine_env,
                stdin=subprocess.DEVNULL,
                stdout=output,
                stderr=subprocess.DEVNULL,
            )
            if args == volume_exists or (
                result.returncode
                and (
                    args in (size_inspect, volume)
                    or (args == stats and owners._is_attached(owner))
                )
            ):
                return subprocess.CompletedProcess(args, result.returncode, stdout="")
            if result.returncode:
                raise web_manager_data.ManagerDataError()
            output.seek(0)
            raw = output.read(_INSPECT_LIMIT + 1)
        if not 0 < len(raw) <= _INSPECT_LIMIT:
            if args == stats and owners._is_attached(owner):
                return subprocess.CompletedProcess(args, 0, stdout="")
            raise web_manager_data.ManagerDataError()
        try:
            decoded = json.loads(raw, object_pairs_hook=web_named_protocol._unique)
        except (UnicodeDecodeError, ValueError):
            if args == stats and owners._is_attached(owner):
                return subprocess.CompletedProcess(args, 0, stdout="")
            raise web_manager_data.ManagerDataError() from None
        if args in (inspect, size_inspect):
            # A different returned ID must never become a stats selector;
            # a different start stamp is not the inspected owner generation.
            if (
                type(decoded) is not list
                or len(decoded) != 1
                or type(row := decoded[0]) is not dict
                or row.get("Id") != scope.container_id
                or type(state := row.get("State")) is not dict
                or state.get("StartedAt") != identity.started_at
                or state.get("Status") != "running"
            ):
                raise web_manager_data.ManagerDataError()
            if not status:
                # The volume selector alone is mutable. Accept its source only
                # from the matching destination on the pinned running container.
                mounts = row.get("Mounts")
                homes = [
                    mount
                    for mount in (mounts if type(mounts) is list else ())
                    if type(mount) is dict
                    and mount.get("Destination") == record.data["home"]
                ]
                if (
                    len(homes) == 1
                    and homes[0].get("Type") == "volume"
                    and homes[0].get("Name") == record.row.home_volume
                    and tui_storage._absolute_path(source := homes[0].get("Source"))
                    and Path(source).parts[-2:] == (record.row.home_volume, "_data")
                ):
                    home_mount = source
        elif args == volume:
            if (
                type(decoded) is not list
                or len(decoded) != 1
                or type(row := decoded[0]) is not dict
                or row.get("Name") != record.row.home_volume
                or row.get("Mountpoint") != home_mount
                or row.get("Driver") != "local"
                or row.get("Options") not in (None, {})
            ):
                raise web_manager_data.ManagerDataError()
            measured_home = home_mount
        elif (
            type(decoded) is not dict
            or decoded.get("ContainerID") != scope.container_id
        ):
            if args == stats and owners._is_attached(owner):
                return subprocess.CompletedProcess(args, 0, stdout="")
            raise web_manager_data.ManagerDataError()
        return subprocess.CompletedProcess(args, 0, stdout=raw.decode("utf-8"))

    def measure_directory(path, *, private=False):
        require_current()
        collector._current()
        expected = measured_home if private else record.row.project
        if not measure or expected is None or str(path) != expected:
            raise web_manager_data.ManagerDataError()

        def run(command, *, timeout, **_):
            with (
                _pinned_directory(Path(expected)) as fd,
                box.captured_output(private=True) as output,
            ):
                require_current()
                collector._current()
                pinned = os.fstat(fd)
                if not os.path.samestat(
                    pinned, os.stat(expected, follow_symlinks=False)
                ):
                    raise web_manager_data.ManagerDataError()
                remaining = min(timeout, deadline - monotonic())
                if remaining <= 0:
                    raise web_manager_data.ManagerDataError()
                # Run du relative to the still-pinned directory, not a path
                # which could be replaced between validation and execution.
                result = history_recovery.run_admitted(
                    [*command[:-1], "."],
                    nullcontext,
                    cwd=f"/proc/self/fd/{fd}",
                    pass_fds=(fd,),
                    timeout=remaining,
                    env=engine_env,
                    stdin=subprocess.DEVNULL,
                    stdout=output,
                    stderr=subprocess.DEVNULL,
                )
                if not os.path.samestat(
                    pinned, os.stat(expected, follow_symlinks=False)
                ):
                    raise web_manager_data.ManagerDataError()
                output.seek(0)
                raw = output.read(_SIZE_OUTPUT_LIMIT + 1)
            if result.returncode or re.fullmatch(rb"[0-9]{1,16}\t\.\n", raw) is None:
                return subprocess.CompletedProcess(command, 1, stdout="")
            return subprocess.CompletedProcess(command, 0, stdout=raw.decode("ascii"))

        return status_report.directory_bytes(path, private=private, run=run)

    report = collector._report(
        scope,
        podman,
        scan_storage=measure,
        include_storage=not status,
        include_filesystems=False,
        measure_directory=measure_directory,
        sample_metrics=status,
    )
    project = (
        web_manager_data.project_status if status else web_manager_data.project_storage
    )
    return project(report, scope, live_scope=scope)


class ManagerReads:
    """Run one bounded read at a time; recheck before returning any result.

    ``collect(scope, *, scan_storage)`` is a trusted host adapter on the
    original verified registration. It must use one validated workspace with
    bounded existing report/engine helpers. The browser never supplies a
    registration, path, command, credential or alternate source. The transport
    still owns authentication, request framing, and exact worker retirement.
    """

    def __init__(self, access, *, collect):
        if type(access) is not web_manager_access.ManagerAccess or not callable(
            collect
        ):
            raise web_manager_data.ManagerDataError()
        self._access = access
        self._collect = collect
        self._running = Lock()

    def read(self, grant, *, browser, origin, query):
        # This older adapter has no original native owner/catalog evidence.
        if type(query) is not ReadQuery or query.kind is ReadKind.SESSIONS:
            raise web_manager_data.ManagerDataError()
        arguments = {
            "browser": browser,
            "origin": origin,
            "capability": _CAPABILITY[query.kind],
        }
        if not self._running.acquire(blocking=False):
            raise ManagerReadBusy()
        try:
            source = self._access.require(grant, **arguments)
            scope = web_manager_data.WorkspaceScope(
                source.workspace_id, source.container_id
            )
            if query.kind is ReadKind.LOGS:
                result = web_manager_data.read_logs(
                    scope, live_scope=scope, source=query.source, level=query.level
                )
            else:
                try:
                    report = self._collect(
                        scope, scan_storage=query.kind is ReadKind.MEASURE
                    )
                except Exception:  # noqa: BLE001 - no raw engine or path errors.
                    raise web_manager_data.ManagerDataError() from None
                project = (
                    web_manager_data.project_status
                    if query.kind is ReadKind.STATUS
                    else web_manager_data.project_storage
                )
                result = project(report, scope, live_scope=scope)
            if self._access.require(grant, **arguments) is not source:
                raise web_manager_data.ManagerDataError()
            return result
        finally:
            self._running.release()

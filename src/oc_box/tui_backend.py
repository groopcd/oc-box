"""Framework-independent dashboard queries and explicit host-side actions."""

from __future__ import annotations

import contextvars
from dataclasses import dataclass, field, replace
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import threading
import time

if __package__:
    from . import session_terminal, status_report, workspace_service
else:
    import session_terminal
    import status_report
    import workspace_service


class _LeaseHolder:
    """Bind a cross-thread workspace_service.attach lease to its own Context.

    Dashboard workers enter the lease on a background thread while the UI
    closes it later on the main thread (or after the final in-flight request).
    Running __enter__ and __exit__ inside one dedicated contextvars.Context
    keeps workspace_service's ContextVar resets valid across threads without
    leaking _ATTACH_STREAM or _DEVICE_LEASE onto ambient worker contexts.
    """

    def __init__(self, lease):
        self._lease = lease
        self._context = contextvars.copy_context()
        self._lock = threading.Lock()
        self._entered = False
        self._closed = False

    def enter(self):
        with self._lock:
            if self._entered or self._closed:
                raise RuntimeError("Lease context cannot be re-entered.")
            connection = self._context.run(self._lease.__enter__)
            self._entered = True
            return connection

    def run(self, func, *args, **kwargs):
        with self._lock:
            if not self._entered or self._closed:
                raise RuntimeError("Lease context is not active.")
            context = self._context.copy()
        return context.run(func, *args, **kwargs)

    def close(self):
        with self._lock:
            if not self._entered or self._closed:
                return
            self._closed = True
            self._context.run(self._lease.__exit__, None, None, None)


class DashboardError(ValueError):
    """Fixed, non-private diagnostic suitable for presentation."""


TERMINAL_REFUSALS = {
    "trusted-path-exposure": "The project contains trusted launcher or state files. For oc-box's own checkout, run an isolated non-editable package instead of --with-editable; do not disable the exposure guard.",
    "workspace-missing": "The selected workspace is no longer registered. Refresh and select it again.",
    "unsupported-version": "Live session terminals require an existing OpenCode V2 workspace.",
    "workspace-not-running": "The selected workspace container is stopped or paused. Select the running workspace; no start was attempted.",
    "workspace-identity": "Workspace identity or project-marker validation failed. Inspect oc-box status; no repair was attempted.",
    "workspace-mount": "The container project mount does not match the host registration.",
    "workspace-ownership": "Container ownership validation failed; the resource was not used.",
    "owner-unavailable": "The private workspace owner service is unavailable or not ready. An already-running owner is required; no new owner was started.",
    "owner-mismatch": "The private owner does not match the workspace, native version or advertised session.",
    "workspace-validation": "Workspace or private-service validation failed. Compare with 'oc-box terminal' for this same workspace.",
    "invalid-session": "The requested session ID is invalid.",
    "session-unavailable": "The private service could not return the requested session. For an old owner-selected session, choose an existing live workspace source instead.",
    "session-scope": "The requested session does not belong to this workspace's internal project directory.",
    "invalid-mode": "The terminal attachment mode is invalid.",
    "client-build": "The native terminal helper could not be prepared. Check that the dashboard checkout/installation is complete.",
    "client-launch": "The local native terminal client could not start. No maintenance shell or owning launch was attempted.",
}
_ATTACH_REASONS = {
    "Workspace is not running; start it before attaching a client.": "workspace-not-running",
    "Workspace identity changed; refusing live session access.": "workspace-identity",
    "Container workspace mount does not match the host registry.": "workspace-mount",
    "Container ownership label mismatch; refusing to manage it.": "workspace-ownership",
    "Container ownership label mismatch; resource not measured.": "workspace-ownership",
    "No ready live OpenCode 2.x workspace service. Start oc-box or 'oc-box web' first; no credentials were refreshed.": "owner-unavailable",
    "Workspace service is not ready; retry after startup.": "owner-unavailable",
    "Live service does not match this workspace/version/session.": "owner-mismatch",
}
_FIX_REVIEW_SECONDS = 60
_FIX_REVIEWS_PER_STREAM = 64
_FIX_WORKSPACE_STREAMS = 8192


@dataclass(frozen=True)
class _FixApproval:
    review: object
    epoch: tuple = field(repr=False)
    expires: float | None


@dataclass
class _FixObservations:
    latest: float = 0
    approvals: dict = field(default_factory=dict)
    retry_after: int | None = None


class TerminalAttachmentError(DashboardError):
    """Never exposes native errors, control responses, env, or command output."""

    def __init__(self, reason):
        self.reason = reason if reason in TERMINAL_REFUSALS else "workspace-validation"
        super().__init__(
            f"Terminal attachment refused ({self.reason}): {TERMINAL_REFUSALS[self.reason]}"
        )


def plain(value, limit=4096):
    """Render metadata literally, without terminal controls or markup execution."""
    return "".join(c if c.isprintable() else " " for c in str(value))[:limit]


def _private_prefix(path, limit):
    """Bounded private metadata read; never stage an archive/transcript copy."""
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory)
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("Untrusted archive directory")
        fd = os.open(
            path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory
        )
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_nlink != 1
            ):
                raise ValueError("Untrusted archive metadata")
            return stream.read(limit)
    finally:
        os.close(directory)


def _archive_info(path):
    # atomic_json writes info first. Decode that one bounded object, not the
    # messages array; unsupported old layouts remain visible but unassociated.
    prefix = _private_prefix(path, 65536).decode("utf-8", errors="replace")
    match = re.match(r'\s*\{\s*"info"\s*:\s*', prefix)
    if not match:
        return None
    info, _ = json.JSONDecoder().raw_decode(prefix, match.end())
    return info if isinstance(info, dict) else None


class HostSampler:
    def __init__(self, proc=Path("/proc")):
        self.proc = Path(proc)
        self.previous = None

    def sample(self):
        result = {
            "cpu_percent": None,
            "memory_bytes": None,
            "memory_total_bytes": None,
            "swap_bytes": None,
            "swap_total_bytes": None,
            "sampled_at": time.time(),
        }
        try:
            fields = (self.proc / "stat").read_text().splitlines()[0].split()
            if fields[0] != "cpu" or len(fields) < 5:
                raise ValueError("Invalid CPU sample")
            # guest/guest_nice are already included in user/nice.
            values = [int(value) for value in fields[1:9]]
            if any(value < 0 for value in values):
                raise ValueError("Invalid CPU sample")
            total, idle = sum(values), values[3] + (values[4] if len(values) > 4 else 0)
            if self.previous:
                delta, waiting = total - self.previous[0], idle - self.previous[1]
                if delta > 0 and 0 <= waiting <= delta:
                    result["cpu_percent"] = 100 * (delta - waiting) / delta
            self.previous = total, idle
        except (OSError, ValueError, IndexError):
            self.previous = None
        try:
            memory = {}
            for line in (self.proc / "meminfo").read_text().splitlines():
                key, value = line.split(":", 1)
                memory[key] = int(value.split()[0]) * 1024
            total, available = memory["MemTotal"], memory["MemAvailable"]
            if 0 <= available <= total:
                result.update(memory_bytes=total - available, memory_total_bytes=total)
            total, free = memory["SwapTotal"], memory["SwapFree"]
            if 0 <= free <= total:
                result.update(swap_bytes=total - free, swap_total_bytes=total)
        except (OSError, ValueError, IndexError, KeyError):
            pass
        return result


@dataclass
class TerminalHandle:
    command: list
    environment: dict = field(repr=False)
    close: object = field(repr=False)
    session_id: str = ""
    existing_only: bool = False
    spawn_guard: object = field(default=None, repr=False)
    _pass_fds: tuple[int, ...] = field(default=(), init=False, repr=False)


@dataclass
class SessionConnection:
    origin: str
    store: str
    request: object = field(repr=False)
    ownership: object = field(repr=False)
    close: object = field(repr=False)


class _PrivateQueries:
    """Existing client orchestration with bounded, memory-only inspection."""

    def __init__(self, box):
        self._box = box

    def __getattr__(self, name):
        return getattr(self._box, name)

    def inspect_owned(self, data, *, env=None):
        def query(*args, **kwargs):
            return self._box.podman(*args, env=env, private=True, **kwargs)

        return status_report.inspect_resource(
            query,
            "container",
            data["container"],
            data["id"],
            [],
        )


class DashboardBackend:
    def __init__(self, box):
        self.box = box
        self._queries = _PrivateQueries(box)
        self.sampler = HostSampler()
        self._fix_reviews = {}
        self._fix_lock = threading.Lock()
        self._fix_collection = 0

    def inventory(self):
        result = []
        skipped = 0
        for path in self.box.workspace_paths():
            try:
                data = self.box.read_json(path)
                if (
                    isinstance(data, dict)
                    and re.fullmatch(r"[0-9a-f]{32}", data.get("id", ""))
                    and all(
                        isinstance(data.get(key), str) and data[key]
                        for key in (
                            "project",
                            "distro",
                            "container",
                            "home_volume",
                            "image",
                            "home",
                        )
                    )
                ):
                    result.append((path, data))
                else:
                    skipped += 1
            except (self.box.BoxError, OSError, ValueError, TypeError):
                skipped += 1
                continue
        self.inventory_skipped = skipped
        return result

    def selected(self, workspace):
        for path, data in self.inventory():
            if data["id"] == workspace:
                return path, data
        raise DashboardError("Workspace is no longer registered; refresh the list.")

    def associations(self, host_store):
        """Verified private provenance for display and conservative copy guards."""
        if __package__:
            from .tui_sessions import archive_associations
        else:
            from tui_sessions import archive_associations
        result = []
        for path, data in self.inventory():
            for name, native in (("sessions-v2.json", True), ("sessions.json", False)):
                try:
                    state = json.loads(
                        _private_prefix(path.parent / name, 2 * 1024 * 1024)
                    )
                    if not isinstance(state, dict):
                        continue
                    mapping = state.get("host_sessions", {})
                    if not isinstance(mapping, dict) or len(mapping) > 10000:
                        continue
                    provenance = {}
                    for ident in mapping.values():
                        if not self.box.valid_session_id(ident):
                            continue
                        try:
                            info = _archive_info(
                                path.parent / "history" / (ident + ".json")
                            )
                            if info:
                                provenance[ident] = info
                        except (OSError, ValueError, UnicodeError):
                            continue
                    relationships = archive_associations(
                        data,
                        state,
                        provenance,
                        source_origin="workspace" if native else "workspace-v1",
                        source_store=data["id"],
                        host_store=host_store,
                        native=native,
                    )
                    for relationship in relationships:
                        relationship["native_directory"] = str(
                            path.parent / "controller"
                        )
                    result.extend(relationships)
                except (OSError, ValueError, UnicodeError, RuntimeError, TypeError):
                    continue
        return result

    def _podman(self, *args, **kwargs):
        try:
            return self.box.podman(
                *args, env=self.box.maintenance_host_env(), private=True, **kwargs
            )
        except (self.box.BoxError, OSError, subprocess.SubprocessError):
            raise RuntimeError("Podman query unavailable.") from None

    def scan_storage(self, workspace):
        report = status_report.collect_reports(
            [self.selected(workspace)],
            podman=self._podman,
            session_state=self.box.session_state,
            scan_storage=True,
        )
        item = report["workspaces"][0]
        return {key: item[key] for key in ("workspace_id", "container_id", "storage")}

    def apply_live_limits(self, draft, *, read_only, demo):
        if __package__:
            from . import tui_limit_apply
        else:
            import tui_limit_apply

        tui_limit_apply.apply(self.box, draft, read_only=read_only, demo=demo)

    def prepare_saved_limits(self, selection, limits, *, read_only, demo):
        if __package__:
            from . import tui_resource_fix
        else:
            import tui_resource_fix

        return tui_resource_fix.prepare_saved(
            self.box, selection, limits, read_only=read_only, demo=demo
        )

    def apply_saved_limits(self, review, *, read_only, demo):
        if __package__:
            from . import tui_resource_fix
        else:
            import tui_resource_fix

        tui_resource_fix.apply_saved(self.box, review, read_only=read_only, demo=demo)

    def apply_fix(self, review, proposal, *, read_only, demo):
        if __package__:
            from . import resource_fix
        else:
            import resource_fix

        if read_only is not False or demo is not False:
            raise resource_fix.FixError("readonly")
        if not resource_fix.valid_choice(review, proposal):
            raise resource_fix.FixError("unavailable")
        if type(review.observed_at) not in (int, float):
            raise resource_fix.FixError("stale")
        key = (review.workspace_id, review.state == "running")
        with self._fix_lock:
            stream = self._fix_reviews.get(key)
            approval = stream.approvals.get(review.observed_at) if stream else None
            if (
                approval is None
                or approval.review != review
                or approval.expires is not None
                and approval.expires < time.monotonic()
            ):
                raise resource_fix.FixError("stale")
            del stream.approvals[review.observed_at]
        if __package__:
            from . import tui_resource_fix
        else:
            import tui_resource_fix

        try:
            tui_resource_fix.apply(self.box, review, proposal, epoch=approval.epoch)
        except tui_resource_fix.StoppedRefusal:
            with self._fix_lock:
                if review.state != "running" and stream.latest == review.observed_at:
                    # A collection already underway may have sampled before
                    # the refusal. Only a later collection can issue anew.
                    stream.retry_after = self._fix_collection
            raise

    def _issue_fix_approvals(self, reviews, collection, epoch_key):
        now = time.monotonic()
        with self._fix_lock:
            for item, review, epoch in reviews:
                live = review.state == "running"
                key = (review.workspace_id, live)
                stream = self._fix_reviews.get(key)
                if stream is None:
                    if len(self._fix_reviews) >= _FIX_WORKSPACE_STREAMS:
                        continue
                    stream = self._fix_reviews[key] = _FixObservations()
                if review.observed_at < stream.latest:
                    continue
                if review.observed_at == stream.latest:
                    prior = stream.approvals.get(review.observed_at)
                    if prior is not None:
                        issued = prior.review.collection_epoch
                        if (
                            (not live or epoch == prior.epoch)
                            and replace(review, collection_epoch=issued) == prior.review
                            and (prior.expires is None or prior.expires >= now)
                        ):
                            item[epoch_key] = issued
                        continue
                    if stream.retry_after is None or collection <= stream.retry_after:
                        continue
                else:
                    stream.latest = review.observed_at
                    stream.retry_after = None
                if live:
                    stream.approvals = {
                        observed: approval
                        for observed, approval in stream.approvals.items()
                        if approval.expires >= now
                    }
                else:
                    stream.approvals.clear()
                if (
                    epoch is not None
                    and len(stream.approvals) < _FIX_REVIEWS_PER_STREAM
                ):
                    stream.retry_after = None
                    item[epoch_key] = collection
                    stream.approvals[review.observed_at] = _FixApproval(
                        replace(review, collection_epoch=collection),
                        epoch,
                        now + _FIX_REVIEW_SECONDS if live else None,
                    )

    def collect(self, *, scan_storage=False):
        if __package__:
            from . import resource_fix, resource_monitor, tui_resource_fix
        else:
            import resource_fix
            import resource_monitor
            import tui_resource_fix

        with self._fix_lock:
            self._fix_collection += 1
            collection = self._fix_collection
        workspaces = self.inventory()
        registrations = {data["id"]: (path, data) for path, data in workspaces}
        before = {
            ident: tui_resource_fix.observe_stop_epoch(path, data)
            for ident, (path, data) in registrations.items()
        }

        report = status_report.collect_reports(
            workspaces,
            podman=self._podman,
            session_state=self.box.session_state,
            scan_storage=scan_storage,
        )
        # Native status has historical raw-option/error fields. They are never
        # a dashboard data source: create arguments can contain private values.
        for item in report["workspaces"]:
            item.pop("podman_args", None)
            item.pop(resource_fix._REVIEW_EPOCH, None)
            item["notes"] = [plain(note) for note in item.get("notes", [])]
        report["host"] = self.sampler.sample()
        report["inventory_skipped"] = getattr(self, "inventory_skipped", 0)
        report["host"]["filesystem"] = status_report.filesystem_usage(Path.home())
        reviews = []
        for item in report["workspaces"]:
            review = resource_fix.plan(item)
            if review is None or not any(
                choice.available for choice in review.proposals
            ):
                continue
            ident = review.workspace_id
            epoch = before.get(ident)
            if (
                epoch is not None
                and review.state == "running"
                and not resource_monitor.owner_stop_matches(
                    epoch[0],
                    review.container_id,
                    review.started_at,
                    review.observed_at,
                    epoch[1],
                )
            ):
                epoch = None
            if epoch is not None and epoch != tui_resource_fix.observe_stop_epoch(
                *registrations[ident]
            ):
                epoch = None
            reviews.append((item, review, epoch))
        self._issue_fix_approvals(reviews, collection, resource_fix._REVIEW_EPOCH)
        return report

    def host_request(self, method, target, value=None):
        """Explicit host connection; native CLI may start its normal host service.

        Never use this for a workspace source. Keep authentication in native
        discovery rather than copying service credentials into TUI preferences.
        """
        env = self.box.maintenance_host_env()
        env["OPENCODE_DISABLE_AUTOUPDATE"] = "1"
        command = ["opencode", "api", method.lower(), target]
        if value is not None:
            command.extend(["--data", json.dumps(value)])
        try:
            result = self.box.run(
                command, env=env, capture=True, private=True, timeout=30
            )
            return json.loads(result.stdout) if result.stdout.strip() else None
        except (self.box.BoxError, OSError, ValueError, subprocess.SubprocessError):
            raise DashboardError(
                "Host OpenCode API unavailable or unsupported."
            ) from None

    def session_connection(self, workspace=None):
        """Explicit browsing connection; only workspace sources hold a client lease."""
        lease = None
        if workspace:
            path, data = self.selected(workspace)
            if not str(data.get("opencode_version", "")).startswith("2."):
                raise DashboardError("Live workspace browsing requires OpenCode V2.")
            lease = _LeaseHolder(workspace_service.attach(self._queries, path, data))
            connection = lease.enter()

            def request(method, target, value=None):
                return lease.run(
                    self._workspace_connection_request,
                    data,
                    connection,
                    method,
                    target,
                    value,
                )

            origin, store = "workspace", workspace
        else:
            request = self.host_request
            try:
                result = self.box.run(
                    ["opencode", "debug", "paths", "db"],
                    env=self.box.maintenance_host_env(),
                    capture=True,
                    private=True,
                    timeout=10,
                )
                candidate = result.stdout.strip()
                if (
                    not candidate.startswith("/")
                    or "\n" in candidate
                    or len(candidate) > 4096
                ):
                    raise ValueError("Invalid native store path")
                origin, store = "host", str(Path(candidate).resolve())
            except (self.box.BoxError, OSError, ValueError, subprocess.SubprocessError):
                raise DashboardError(
                    "Cannot identify the selected host OpenCode store."
                ) from None
        lock, closed, inflight, released = threading.RLock(), False, 0, False

        def release_when_ready():
            nonlocal released
            with lock:
                ready = closed and not inflight and not released
                if ready:
                    released = True
            if ready and lease:
                lease.close()

        def close():
            nonlocal closed
            with lock:
                if not closed:
                    closed = True
            # Never block the UI behind a native request. An in-flight request
            # retains its owner lease and releases it in its own finally block.
            release_when_ready()

        def checked(method, target, value=None):
            nonlocal inflight
            with lock:
                if closed:
                    raise DashboardError("Session source has been disconnected.")
                inflight += 1
            try:
                return request(method, target, value)
            finally:
                with lock:
                    inflight -= 1
                release_when_ready()

        try:
            response = checked("GET", "/api/info")
            info = response.get("data", response) if isinstance(response, dict) else {}
            pid = info.get("pid")
            if (
                type(pid) is not int
                or pid <= 0
                or not str(info.get("version", "")).lstrip("v").startswith("2.")
            ):
                raise DashboardError(
                    "Session browsing requires a verified native V2 service."
                )
        except BaseException:
            close()
            raise

        def ownership(candidate_origin, candidate_store, ids):
            if (candidate_origin, candidate_store) != (origin, store):
                return None
            response = checked("GET", "/api/info")
            current = (
                response.get("data", response) if isinstance(response, dict) else {}
            )
            return "process-local" if current.get("pid") == pid else None

        return SessionConnection(origin, store, checked, ownership, close)

    def _workspace_connection_request(
        self, data, connection, method, target, value=None
    ):
        """Existing owner transport; subclasses may specialize supported imports."""
        return workspace_service.api(
            self.box, data, connection, method, target, value, timeout=30
        )

    def workspace_request(self, workspace, method, target, value=None):
        """A short explicit client lease; never creates/refreshes a workspace."""
        path, data = self.selected(workspace)
        if not str(data.get("opencode_version", "")).startswith("2."):
            raise DashboardError("Live workspace browsing requires OpenCode V2.")
        try:
            with workspace_service.attach(self._queries, path, data) as connection:
                return workspace_service.api(
                    self.box,
                    data,
                    connection,
                    method,
                    target,
                    value,
                    timeout=30,
                )
        except (self.box.BoxError, OSError, ValueError, subprocess.SubprocessError):
            raise DashboardError(
                "Live workspace API unavailable; no workspace was started."
            ) from None

    def terminal(self, workspace, session=None, *, existing_only: bool = False):
        """Explicit takeover. Existing-only requires an exact supplied session.

        The caller owns and must close the lease. A handle describes how to
        launch the client, not native terminal/controller readiness.
        """
        if type(existing_only) is not bool:
            raise TerminalAttachmentError("invalid-mode")
        if existing_only and (
            not isinstance(session, str)
            or len(session) > 203
            or not self.box.valid_session_id(session)
        ):
            raise TerminalAttachmentError("invalid-session")
        try:
            path, data = self.selected(workspace)
        except DashboardError:
            raise TerminalAttachmentError("workspace-missing") from None
        if not str(data.get("opencode_version", "")).startswith("2."):
            raise TerminalAttachmentError("unsupported-version")
        lease = _LeaseHolder(workspace_service.attach(self._queries, path, data))
        stage = "attach"
        try:
            connection = lease.enter()
            target = session if session is not None else connection["session"]
            if not self.box.valid_session_id(target):
                raise TerminalAttachmentError("invalid-session")
            stage = "session"
            response = lease.run(
                workspace_service.api,
                self.box,
                data,
                connection,
                "GET",
                "/api/session/" + target,
            )
            info = response.get("data", response) if isinstance(response, dict) else {}
            if info.get("id") != target or info.get("location", {}).get(
                "directory"
            ) != self.box.container_project(data):
                raise TerminalAttachmentError("session-scope")
            stage = "client"
            arguments = [
                "python3",
                "-c",
                (self.box.PACKAGE / "session_terminal.py").read_text(),
                connection["url"],
                target,
                self.box.container_project(data),
            ]
            if existing_only:
                arguments.append(session_terminal.EXISTING_ONLY_ARGUMENT)
            command = lease.run(
                workspace_service.client_command,
                self.box,
                data,
                connection,
                arguments,
                force_tty=True,
            )
            return TerminalHandle(
                command,
                command.environment,
                lease.close,
                target,
                existing_only=existing_only,
            )
        except BaseException as error:
            try:
                lease.close()
            except Exception:
                pass
            if isinstance(error, TerminalAttachmentError) or not isinstance(
                error, Exception
            ):
                raise
            if stage == "attach":
                # Only exact known static refusals are categorized. Arbitrary
                # exception text/control replies are never presented or logged.
                message = str(error)
                reason = (
                    "trusted-path-exposure"
                    if message.startswith(
                        "Project would expose trusted application/state files:"
                    )
                    else _ATTACH_REASONS.get(message, "workspace-validation")
                )
            else:
                reason = "session-unavailable" if stage == "session" else "client-build"
            raise TerminalAttachmentError(reason) from None

    def logs(self, workspace=None):
        if __package__:
            from .tui_logs import activity_entries
        else:
            from tui_logs import activity_entries
        # Let the journal validate the raw state path, including every ancestor.
        result = list(activity_entries())
        if workspace:
            result.extend(self.podman_logs(workspace))
        return result

    def private_logs(self):
        if __package__:
            from .tui_logs import activity_snapshot
        else:
            from tui_logs import activity_snapshot
        return activity_snapshot()

    def podman_logs(self, workspace):
        """Independently refresh a consented, currently registered target."""
        if __package__:
            from .tui_logs import PODMAN_UNAVAILABLE, podman_entries
        else:
            from tui_logs import PODMAN_UNAVAILABLE, podman_entries
        try:
            _, data = self.selected(workspace)
            if isinstance(data, dict) and data.get("id") == workspace:
                return podman_entries(self._queries, data)
        except (
            DashboardError,
            self.box.BoxError,
            OSError,
            ValueError,
            subprocess.SubprocessError,
        ):
            pass
        return [PODMAN_UNAVAILABLE]

    def journal_mirror_logs(self):
        if __package__:
            from .tui_logs import journal_entries
        else:
            from tui_logs import journal_entries

        # This source is never included in the private/Podman refresh path.
        return journal_entries()

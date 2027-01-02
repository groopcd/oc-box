"""One fenced persisted-history pass after a verified whole-container stop.

This never settles native jobs, resumes execution, creates resources, refreshes
configuration or authorizes a live export. Automatic recovery requires the
original owner to have refused and closed. Explicit persisted sync requires
an already-stopped source. A verified container stop is the old-producer boundary.
"""

import contextlib
import contextvars
from dataclasses import dataclass, replace
import json
import math
import re
import os
import selectors
import signal
import subprocess
import sys
import threading
import time

if __package__:
    from . import (
        history_reader,
        lifecycle_output,
        native_runtime_guard,
        opencode_v2_io,
        runtime_slot,
        startup_output,
        workspace_control,
        workspace_service,
    )
else:
    import history_reader
    import lifecycle_output
    import native_runtime_guard
    import opencode_v2_io
    import runtime_slot
    import startup_output
    import workspace_control
    import workspace_service


DEADLINE = contextvars.ContextVar("oc_box_history_recovery_deadline", default=None)
FENCE = contextvars.ContextVar("oc_box_history_snapshot_commands", default=None)
ADMITTED = contextvars.ContextVar("oc_box_history_snapshot_admitted", default=None)
REPORT = contextvars.ContextVar("oc_box_history_report", default=None)
PASSIVE_ENTRYPOINT = "/bin/sh"
PASSIVE_COMMAND = "exec /bin/sleep infinity"
TRANSITION_BUDGET = 35
SNAPSHOT_BUDGET = 180
CLEANUP_BUDGET = 30
COMMAND_LIMIT = 20
CAPTURE_REFUSALS = frozenset(
    (
        "control-unavailable",
        "unsupported-version",
        "workspace-not-ready",
        "incomplete-restore",
        "custom-podman-options",
        "guarded-devices",
        "invalid-container",
        "ownership",
        "nonpassive-container",
        "startup-path-unverified",
        "automatic-container-work",
        "shared-pid-namespace",
        "mounts",
        "runtime-executable-unverified",
    )
)
SKIP_REFUSALS = CAPTURE_REFUSALS | frozenset(
    (
        "control-state",
        "control-uncertain",
        "source-unavailable",
        "readiness-unverified",
        "insufficient-shell-observations",
        "insufficient-job-observations",
        "foreground-active",
        "non-shell-jobs",
        "jobs-empty",
        "invalid-active-response",
        "invalid-jobs-response",
        "activity-api-failed",
        "clients-not-detached",
        "owner-close-unverified",
    )
)
COMPATIBILITY_REFUSALS = frozenset(
    (
        "unsupported-version",
        "database-schema",
        "schedule-schema",
        "job-schema",
        "job-metadata",
        "job-kind",
        "legacy-jobs",
        "machine-schema",
        "inbox-schema",
        "space-schema",
        "blob-schema",
        "invalid-active-response",
        "invalid-jobs-response",
        "active-response",
    )
)


@dataclass
class Report:
    """Reporting only: never used to authorize retries or change an exit status."""

    attempted: bool = False
    recovery_attempted: bool = False
    populated: bool | None = None
    verified: bool = False
    interrupted: bool = False
    omitted_interrupted_assistants: bool = False
    reason: str | None = None
    manual: bool = False
    pending_sessions: int = 0
    pending_reasons: dict[str, int] | None = None
    review_interrupted: bool = False
    orphaned_jobs_cleared: int = 0
    orphaned_jobs_checked: bool = False
    updated_sessions: int = 0
    unchanged_sessions: int = 0
    phase: str | None = None
    # Conversations held back to protect their host copy, named to the user.
    kept_host_copies: tuple[str, ...] = ()
    unchecked_host_copies: tuple[str, ...] = ()
    children_host_copies: tuple[str, ...] = ()
    legacy_host_copies: bool = False


def announce_saved():
    with contextlib.suppress(OSError, ValueError):
        startup_output.line(
            "oc-box: Checked persisted history snapshots were synchronized after stopping the workspace. "
            "Execution was interrupted; completion notices or final results may be missing. "
            "Background work is not declared complete.",
            file=sys.stderr,
        )


def compatibility_category(reason):
    if isinstance(reason, str) and reason in COMPATIBILITY_REFUSALS:
        return "unsupported-version" if reason == "unsupported-version" else "schema"
    return None


def report_compatibility_refusal(reason):
    """Actionable fixed-category guidance, never native errors or store content."""
    category = compatibility_category(reason)
    if category is None:
        return
    lifecycle_output.record(
        "history.recovery",
        level="debug",
        stage="history-recovery",
        reason=category,
        outcome="refused",
    )
    message = (
        "Automatic post-stop history recovery is unavailable: "
        f"the OpenCode compatibility contract was not recognized ({reason}). "
        "Check for an oc-box update first; upgrade OpenCode too if it is older "
        "than a supported release. If both are current, report this compatibility "
        "refusal. Keep workspace/history intact; do not reset or downgrade state "
        "to bypass the check. If shutdown history remains pending, retry with "
        "'oc-box sync'."
    )
    if lifecycle_output.concise():
        lifecycle_output.fixed_detail("warn", message)
    else:
        startup_output.line(f"oc-box: {message}", file=sys.stderr)


class RecoveryError(ValueError):
    """Fixed refusal category, with no native error or resource identifiers."""

    def __init__(self, reason):
        self.reason = reason
        super().__init__(f"History recovery refused ({reason}).")


@contextlib.contextmanager
def budget(seconds):
    if (
        not isinstance(seconds, (int, float))
        or not math.isfinite(seconds)
        or seconds <= 0
    ):
        raise RecoveryError("invalid-budget")
    previous = DEADLINE.get()
    deadline = time.monotonic() + seconds
    token = DEADLINE.set(min(previous, deadline) if previous is not None else deadline)
    try:
        yield
    finally:
        DEADLINE.reset(token)


@contextlib.contextmanager
def fresh_budget(seconds):
    """Start a deadline that an enclosing budget does not shorten.

    Only for a start behind the uncertainty fence, and for verifying it. Time
    spent on earlier checks must not cut off either one, which would leave the
    fence set although the engine did what was asked.
    """
    token = DEADLINE.set(None)
    try:
        with budget(seconds):
            yield
    finally:
        DEADLINE.reset(token)


def remaining():
    deadline = DEADLINE.get()
    if deadline is None:
        return None
    value = deadline - time.monotonic()
    if value <= 0:
        raise RecoveryError("deadline")
    return value


@contextlib.contextmanager
def commands(path, source):
    if DEADLINE.get() is None or FENCE.get() is not None:
        raise RecoveryError("invalid-command-scope")
    token = FENCE.set((path, source))
    try:
        yield
    finally:
        FENCE.reset(token)


@contextlib.contextmanager
def admit():
    fence = FENCE.get()
    if fence is None:
        yield
        return
    path, source = fence
    tag = (threading.get_ident(), id(fence))
    if ADMITTED.get() == tag:
        # Forwarding observers may inspect metadata while Popen is being
        # admitted. Keep the existing lock, but still honor newly published intent.
        _unchanged(path, source)
        yield
        return
    budget_left = remaining()
    if budget_left is None:
        raise RecoveryError("invalid-command-scope")
    with workspace_control.admission(path, timeout=min(5, budget_left)):
        _unchanged(path, source)
        token = ADMITTED.set(tag)
        try:
            yield
        finally:
            ADMITTED.reset(token)


def _bounded_exchange(child, data, timeout, limits, *, reap=None):
    """Drain bounded pipes through EOF, optionally requiring exact child reap."""
    deadline = time.monotonic() + timeout
    buffers = [bytearray(), bytearray()]
    sent = 0

    def left():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RecoveryError("deadline")
        return remaining

    with selectors.DefaultSelector() as channels:
        for stream, event, channel in (
            (child.stdin, selectors.EVENT_WRITE, -1),
            (child.stdout, selectors.EVENT_READ, 0),
            (child.stderr, selectors.EVENT_READ, 1),
        ):
            os.set_blocking(stream.fileno(), False)
            channels.register(stream, event, channel)

        def finish(stream):
            channels.unregister(stream)
            stream.close()

        while channels.get_map():
            for key, _ in channels.select(left()):
                index = key.data
                try:
                    if index < 0:
                        if sent < len(data):
                            sent += os.write(key.fd, data[sent : sent + 65536])
                        if sent == len(data):
                            finish(key.fileobj)
                    else:
                        output = buffers[index]
                        room = limits[index] - len(output)
                        chunk = os.read(key.fd, min(65536, room + 1))
                        if len(chunk) > room:
                            raise RecoveryError("output-limit")
                        if chunk:
                            output.extend(chunk)
                        else:
                            finish(key.fileobj)
                except BlockingIOError:
                    continue
                except BrokenPipeError:
                    if index >= 0:
                        raise
                    finish(key.fileobj)
    if reap is None:
        child.wait(timeout=left())
    else:
        left()
        if reap(deadline) is not True:
            raise RecoveryError("local-cleanup-unverified")
        left()
    if child.returncode == 0 and sent != len(data):
        raise RecoveryError("input-incomplete")
    return tuple(bytes(value) for value in buffers)


def run_admitted(command, gate, *, action_deadline=None, output_limits=None, **options):
    """Admit only process creation; an already admitted command may finish.

    Stop intent is published before its caller waits for admission. Holding the
    stable mutex through Popen prevents a later process from starting after an
    ordered stop, without holding stop behind an entire large-history command.
    """
    if action_deadline is not None and (
        type(action_deadline) not in (int, float) or not math.isfinite(action_deadline)
    ):
        raise RecoveryError("invalid-budget")

    @contextlib.contextmanager
    def defer_sigint():
        # A Python SIGINT can land after fork but before Popen returns its
        # handle. Defer that handler briefly without changing the child's
        # inherited signal mask or a caller's SIG_IGN disposition.
        handler = signal.getsignal(signal.SIGINT)
        pending = []

        def remember(number, frame):
            if not pending:
                pending.append((number, frame))

        def deliver():
            if pending:
                handler(*pending.pop())

        if threading.current_thread() is threading.main_thread() and callable(handler):
            signal.signal(signal.SIGINT, remember)
            try:
                yield deliver
            finally:
                signal.signal(signal.SIGINT, handler)
        else:
            yield deliver

    def retire_local(child):
        clean = False
        try:
            # Do not let a second Ctrl-C skip the bounded local cleanup or
            # replace the refusal/interrupt that made it necessary.
            with defer_sigint():
                try:
                    deadline = time.monotonic() + 5
                    pid, status = os.waitpid(child.pid, os.WNOHANG)
                    if pid == 0 and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL:
                        # The unreaped direct child still owns this new
                        # session's PID. Never signal after losing the wait.
                        with contextlib.suppress(OSError):
                            os.killpg(child.pid, signal.SIGKILL)
                    while pid == 0:
                        left = deadline - time.monotonic()
                        if left <= 0:
                            break
                        time.sleep(min(left, 0.025))
                        pid, status = os.waitpid(child.pid, os.WNOHANG)
                    if pid == child.pid and (
                        os.WIFEXITED(status) or os.WIFSIGNALED(status)
                    ):
                        child.returncode = os.waitstatus_to_exitcode(status)
                        clean = True
                finally:
                    # Do not wait for EOF from an inherited pipe. Only Popen's
                    # own pipe handles appear here, never caller-owned files.
                    for stream in (child.stdin, child.stdout, child.stderr):
                        if stream is not None:
                            try:
                                stream.close()
                            except BaseException:
                                clean = False
        except BaseException:
            # In particular, Popen.wait/poll can synthesize exit zero on
            # ECHILD. Only an observed terminal waitpid status is proof here.
            return False
        return clean

    timeout = options.pop("timeout", None)

    def command_timeout():
        if action_deadline is None:
            return timeout
        remaining = action_deadline - time.monotonic()
        if remaining <= 0:
            raise RecoveryError("deadline")
        return remaining if timeout is None else min(timeout, remaining)

    data = options.pop("input", None)
    if output_limits is not None:
        if (
            type(output_limits) is not tuple
            or len(output_limits) != 2
            or not all(type(value) is int and value > 0 for value in output_limits)
            or type(data) is not bytes
            or type(timeout) not in (int, float)
            or not math.isfinite(timeout)
            or timeout <= 0
            or set(options).intersection(
                ("stdout", "stderr", "encoding", "errors", "text", "universal_newlines")
            )
        ):
            raise RecoveryError("invalid-output-limits")
        options.update(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if data is not None:
        if options.get("stdin") is not None:
            raise ValueError("stdin and input cannot be combined")
        options["stdin"] = subprocess.PIPE
    options["start_new_session"] = True
    child = None
    spawning = False
    try:
        with gate():
            with defer_sigint() as pending:
                command_timeout()
                spawning = True
                child = subprocess.Popen(command, **options)
                spawning = False
            pending()
        if output_limits is None:
            output, errors = child.communicate(input=data, timeout=command_timeout())
        else:
            output, errors = _bounded_exchange(
                child, data, command_timeout(), output_limits
            )
    except BaseException as original:
        if (child is not None and not retire_local(child)) or (
            spawning and isinstance(original, (KeyboardInterrupt, SystemExit))
        ):
            with contextlib.suppress(BaseException):
                original.history_local_cleanup_failed = True
            with contextlib.suppress(BaseException):
                startup_output.line(
                    "oc-box: Local command cleanup could not be verified; "
                    "this does not establish remote cleanup.",
                    file=sys.stderr,
                )
        if action_deadline is not None and isinstance(
            original, subprocess.TimeoutExpired
        ):
            failure = RecoveryError("deadline")
            if getattr(original, "history_local_cleanup_failed", False):
                failure.history_local_cleanup_failed = True
            raise failure from None
        raise
    return subprocess.CompletedProcess(command, child.returncode, output, errors)


def run_fenced(command, **options):
    return run_admitted(command, admit, **options)


@dataclass(frozen=True)
class Source:
    container_id: str
    stop_token: str
    mount_signature: tuple
    runtime_digest: str | None = None
    strict_resources: bool = False
    engine_env: dict | None = None
    runtime_layout: str = native_runtime_guard.LEGACY_LAYOUT


@dataclass
class FinalStop:
    """Carry the exact recovery engine through the launcher's final check."""

    source: Source | None = None
    stopped: bool = False

    def finish(self, box, path, data):
        if self.source is None:
            box.stop_container(data)
            return
        info = _inspect(
            box, path, data, self.source, running=False if self.stopped else None
        )
        if info["State"]["Running"]:
            _stop(box, path, data, self.source)


def _signature(box, data, info, *, attach_only=False, migration_source=False):
    """Validate the passive entrypoint and bind/volume signature without I/O."""
    if not isinstance(info, dict):
        raise RecoveryError("invalid-container")
    config = info.get("Config")
    labels = config.get("Labels") if isinstance(config, dict) else None
    if (
        not isinstance(config, dict)
        or not isinstance(labels, dict)
        or labels.get(box.LABEL) != data["id"]
    ):
        raise RecoveryError("ownership")
    entrypoint = config.get("Entrypoint")
    if isinstance(entrypoint, str):
        entrypoint = [entrypoint]
    command = config.get("Cmd")
    legacy = entrypoint == [PASSIVE_ENTRYPOINT] and command == [
        "-c",
        "exec sleep infinity",
    ]
    if migration_source and not legacy:
        raise RecoveryError("nonpassive-container")
    if legacy:
        # Podman start cannot override the stored argv. In a legacy rootfs
        # the runtime prefix is searched first and can shadow this command
        # before any executable verification or Reader helper runs.
        state = info.get("State")
        if not migration_source and not (
            attach_only is True
            and isinstance(state, dict)
            and state.get("Running") is True
            and state.get("Status") == "running"
        ):
            raise RecoveryError("startup-path-unverified")
        # A read-only binding to the existing owner never asks Podman to
        # start this argv. All remaining identity and mount checks still apply.
    elif entrypoint != [PASSIVE_ENTRYPOINT] or command != ["-c", PASSIVE_COMMAND]:
        raise RecoveryError("nonpassive-container")
    environment = config.get("Env")
    if not isinstance(environment, list) or not all(
        isinstance(item, str) for item in environment
    ):
        raise RecoveryError("nonpassive-container")
    startup_hooks = {"BASH_ENV", "ENV", "SHELLOPTS", "BASHOPTS"}
    if any(
        item.split("=", 1)[0] in startup_hooks or item.startswith(("LD_", "BASH_FUNC_"))
        for item in environment
    ) or [item for item in environment if item.startswith("PATH=")] != [
        "PATH=" + history_reader.PATH
    ]:
        raise RecoveryError("automatic-container-work")
    health = config.get("Healthcheck")
    if health not in (None, {}) and (
        not isinstance(health, dict) or health.get("Test") != ["NONE"]
    ):
        raise RecoveryError("automatic-container-work")
    host = info.get("HostConfig")
    if not isinstance(host, dict):
        raise RecoveryError("invalid-container")
    if host.get("PidMode") not in ("", "private") or info.get("Pod"):
        raise RecoveryError("shared-pid-namespace")
    restart = host.get("RestartPolicy") or {}
    if not isinstance(restart, dict) or restart.get("Name", "no") not in ("", "no"):
        raise RecoveryError("automatic-container-work")
    mounts = info.get("Mounts")
    if not isinstance(mounts, list) or not all(
        isinstance(item, dict) for item in mounts
    ):
        raise RecoveryError("mounts")
    slot_name = data.get("slot_volume")
    if slot_name:
        if migration_source:
            raise RecoveryError("mounts")
        try:
            expected_slot = runtime_slot.slot_volume_name(data["id"])
        except runtime_slot.SlotError:
            raise RecoveryError("mounts") from None
        if slot_name != expected_slot or len(mounts) != 3:
            raise RecoveryError("mounts")
    elif len(mounts) != 2:
        raise RecoveryError("mounts")
    container_project = box.container_project(data)
    if container_project == data["home"]:
        raise RecoveryError("mounts")
    project = [item for item in mounts if item.get("Destination") == container_project]
    home = [item for item in mounts if item.get("Destination") == data["home"]]
    if (
        len(project) != 1
        or project[0].get("Source") != data["project"]
        or project[0].get("Type") != "bind"
        or len(home) != 1
        or home[0].get("Type") != "volume"
        or home[0].get("Name") != data["home_volume"]
        or not isinstance(home[0].get("Source"), str)
        or not home[0]["Source"].startswith("/")
    ):
        raise RecoveryError("mounts")
    if slot_name:
        if runtime_slot.SLOT_ROOT in (container_project, data["home"]):
            raise RecoveryError("mounts")
        slot = [
            item for item in mounts if item.get("Destination") == runtime_slot.SLOT_ROOT
        ]
        if len(slot) != 1 or not runtime_slot.is_valid_slot_mount(slot[0], slot_name):
            raise RecoveryError("mounts")
        return (
            project[0]["Source"],
            project[0]["Destination"],
            home[0]["Source"],
            home[0]["Destination"],
            slot[0]["Source"],
            runtime_slot.SLOT_ROOT,
        )
    return (
        project[0]["Source"],
        project[0]["Destination"],
        home[0]["Source"],
        home[0]["Destination"],
    )


def passive_workspace_mounts(box, data, info):
    return _signature(box, data, info)


def live_attachment_mounts(box, data, info):
    """Observe the original running attachment only; never authorize a start."""
    return _signature(box, data, info, attach_only=True)


def legacy_migration_mounts(box, data, info):
    """Inspect exact legacy metadata for replacement, never for start or recovery."""
    state = info.get("State") if isinstance(info, dict) else None
    if not (
        isinstance(state, dict)
        and state.get("Running") is False
        and state.get("Status") in ("exited", "stopped")
    ):
        raise RecoveryError("startup-path-unverified")
    return _signature(box, data, info, migration_source=True)


def capture(
    box,
    data,
    info,
    token,
    *,
    refusal=None,
    runtime_digest=None,
    runtime_layout=None,
):
    """Use startup's existing inspection; never probe or start a healthy owner."""

    def reject(reason):
        if refusal is not None:
            refusal(reason if reason in CAPTURE_REFUSALS else "invalid-container")
        return None

    if not isinstance(token, str):
        return reject("control-unavailable")
    if runtime_digest is not None and (
        type(runtime_digest) is not str
        or re.fullmatch(r"[a-f0-9]{64}", runtime_digest) is None
    ):
        return reject("runtime-executable-unverified")
    if runtime_layout is None:
        runtime_layout = (
            native_runtime_guard.SLOT_LAYOUT
            if data.get("slot_volume")
            else native_runtime_guard.LEGACY_LAYOUT
        )
    if runtime_layout not in (
        native_runtime_guard.LEGACY_LAYOUT,
        native_runtime_guard.SLOT_LAYOUT,
    ):
        return reject("runtime-executable-unverified")
    if bool(data.get("slot_volume")) != (
        runtime_layout == native_runtime_guard.SLOT_LAYOUT
    ):
        return reject("mounts")
    if history_reader.snapshot_profile(data.get("opencode_version")) is None:
        return reject("unsupported-version")
    if data.get("ready") is not True:
        return reject("workspace-not-ready")
    if data.get("restore_incomplete"):
        return reject("incomplete-restore")
    if data.get("podman_args"):
        return reject("custom-podman-options")
    if runtime_digest is not None and data.get("devices"):
        return reject("guarded-devices")
    if (
        not isinstance(info, dict)
        or not isinstance(info.get("Id"), str)
        or not re.fullmatch(r"[a-f0-9]{64}", info["Id"])
    ):
        return reject("invalid-container")
    try:
        signature = passive_workspace_mounts(box, data, info)
    except RecoveryError as exc:
        return reject(exc.reason)
    except (KeyError, TypeError):
        return reject("invalid-container")
    return Source(
        info["Id"], token, signature, runtime_digest, runtime_layout=runtime_layout
    )


def local_cleanup_unverified(error):
    """Keep local wait uncertainty across the launcher's fixed exception wrapper."""
    return bool(
        getattr(error, "history_local_cleanup_failed", False)
        or getattr(
            getattr(error, "__cause__", None), "history_local_cleanup_failed", False
        )
    )


def _stopped_by_budget(error):
    """True when box.run marked a command that the time budget stopped."""
    seen = set()
    while error is not None and id(error) not in seen:
        if getattr(error, "history_budget_expired", False) is True:
            return True
        seen.add(id(error))
        error = error.__cause__ or error.__context__
    return False


def journal_reason(reason):
    """Keep detailed console reasons compatible with older journal writers."""
    if reason == "snapshot-timeout":
        return "timeout"
    if reason == "session-size":
        return "sync-failed"
    if reason in (
        "destination-unverified",
        "engine-unverified",
        "migration-state",
        "project-state",
        "push-state",
        "space-state",
        "workspace-state",
    ):
        return "verification"
    return reason


def exit_retry_eligible(box, data, failure):
    """Route one archival attempt, never authorize live reads or normal startup.

    Recovery of a 2.4+ live read failure requires an audited disconnect release.
    An outer command timeout cannot establish which operation or cleanup failed.
    """
    if local_cleanup_unverified(failure) or (
        getattr(failure, "history_destination_cleanup_failed", False)
        or getattr(failure, "history_write_intent_unresolved", False)
    ):
        return False
    release = data.get("opencode_version")
    profile = history_reader.snapshot_profile(release)
    if profile in history_reader.SNAPSHOT_24_PLUS and (
        getattr(failure, "history_compatibility_category", None) is not None
        or getattr(failure, "history_reader_category", None) is not None
        or getattr(failure, "history_contract_refusal", False)
        or getattr(failure, "history_source_cleanup_failed", False)
    ):
        return False
    if isinstance(failure, box.HistoryWaitTimeout):
        return failure.recovery_eligible
    if profile in history_reader.SNAPSHOT_24_PLUS:
        return isinstance(failure, box.HistoryPending) or (
            isinstance(failure, box.BoxError)
            and history_reader.audited_disconnect(release) is not None
            and getattr(failure, "history_source_read_failed", False) is True
            and getattr(failure, "history_audited_disconnect", False) is True
        )
    return (
        isinstance(failure, box.BoxError)
        and (
            isinstance(failure, box.HistoryPending)
            or getattr(failure, "history_retryable", False) is True
            or getattr(failure, "history_source_read_failed", False) is True
            or isinstance(failure.__cause__, subprocess.TimeoutExpired)
        )
        and profile == "2.3"
        and getattr(failure, "history_compatibility_category", None) is None
        and getattr(failure, "history_reader_category", None) is None
        and not getattr(failure, "history_contract_refusal", False)
        and not getattr(failure, "history_source_cleanup_failed", False)
    )


def skip_reasons(owner, timeout, *, closed=False):
    """Explain routing only; these labels never authorize or relax recovery."""
    reasons = []
    if not timeout.recovery_eligible:
        reasons.append(getattr(timeout, "recovery_reason", "readiness-unverified"))
    if getattr(owner, "_history_source", None) is None:
        reasons.append(getattr(owner, "_history_source_refusal", "source-unavailable"))
    if closed:
        clients = getattr(owner, "clients", None)
        if type(clients) is not int or clients != 0:
            reasons.append("clients-not-detached")
        result = getattr(getattr(owner, "child", None), "returncode", None)
        if type(result) is not int or result != 0:
            reasons.append("owner-close-unverified")
    return reasons


def report_skipped(reasons):
    """Print only fixed categories, never exception/metadata/job contents."""
    safe = list(
        dict.fromkeys(
            reason
            if isinstance(reason, str) and reason in SKIP_REFUSALS
            else "unavailable"
            for reason in reasons
        )
    )
    reason = (
        "cleanup-unverified"
        if {"clients-not-detached", "owner-close-unverified"}.intersection(safe)
        else next(filter(None, map(compatibility_category, safe)), "source-unavailable")
    )
    lifecycle_output.record(
        "history.recovery",
        level="debug",
        stage="history-recovery",
        reason=reason,
        outcome="unavailable",
    )
    message = (
        "Automatic persisted-history snapshot not attempted ("
        + ", ".join(safe or ["unavailable"])
        + ")."
    )
    if lifecycle_output.concise():
        lifecycle_output.fixed_detail("debug", message)
    else:
        startup_output.line(f"oc-box: {message}", file=sys.stderr)


def _command(box, arguments, *, engine_env=None, local=False):
    return box.run(
        [
            "podman",
            *(("--remote=false",) if local else ()),
            *arguments,
        ],
        env=box.maintenance_host_env() if engine_env is None else engine_env,
        capture=True,
        private=True,
        timeout=min(COMMAND_LIMIT, remaining()),
    )


def _source_command(box, source, arguments):
    return _command(
        box,
        arguments,
        engine_env=source.engine_env,
        local=source.engine_env is not None,
    )


def _inspect(box, path, data, source, *, running):
    project = box.validate_project(data["project"])
    selected, _ = box.find_workspace(project)
    if selected != path or not box.workspace_identity.same_project(data, project):
        raise RecoveryError("project-identity")
    response = json.loads(
        _source_command(
            box, source, ["container", "inspect", source.container_id]
        ).stdout
    )
    if not isinstance(response, list) or len(response) != 1:
        raise RecoveryError("invalid-container")
    info = response[0]
    if (
        not isinstance(info, dict)
        or info.get("Id") != source.container_id
        or passive_workspace_mounts(box, data, info) != source.mount_signature
    ):
        raise RecoveryError("container-changed")
    if running is None:
        running = not verified_container_state(info, running=False)
    if not verified_container_state(info, running=running):
        raise RecoveryError("unexpected-container-state")
    expected_mounts = 3 if data.get("slot_volume") else 2
    if source.strict_resources and (
        len(info["Mounts"]) != expected_mounts
        or info["HostConfig"].get("Devices") not in (None, [])
    ):
        raise RecoveryError("mounts")
    return info


def verified_container_state(info, *, running):
    """Use positive process/state evidence, not just a false Running value."""
    state = info.get("State") if isinstance(info, dict) else None
    return (
        isinstance(state, dict)
        and state.get("Running") is running
        and state.get("Paused", False) is False
        and state.get("Restarting", False) is False
        and type(state.get("Pid")) is int
        and (state["Pid"] > 0 if running else state["Pid"] == 0)
        and state.get("Status") in (("running",) if running else ("exited", "stopped"))
        and (running or state.get("ConmonPid", 0) == 0)
    )


def _unchanged(path, source):
    if not workspace_control.unchanged(path, source.stop_token):
        raise RecoveryError("stop-requested")


def _stop(box, path, data, source):
    _source_command(box, source, ["stop", "--time", "10", source.container_id])
    _inspect(box, path, data, source, running=False)


def stopped_source(box, path, data, version, *, guarded=None):
    """Capture a stopped source without running ordinary preparation or startup."""
    if (
        version != data.get("opencode_version")
        or history_reader.snapshot_profile(version) is None
    ):
        raise box.BoxError(
            "Persisted history requires matching, supported host and workspace OpenCode "
            "versions. No workspace was started; do not reset or downgrade to bypass this check."
        )
    if data.get("devices"):
        raise box.BoxError(
            "Persisted history requires standard resources without custom devices. "
            "No workspace was started."
        )
    try:
        # Admission never creates missing control files. Capture can initialize
        # a legitimately absent state, but refuses established uncertainty.
        token = guarded.stop_token if guarded else workspace_control.capture(path)
        with workspace_control.admission(path, timeout=5), budget(TRANSITION_BUDGET):
            response = json.loads(
                _command(box, ["container", "inspect", data["container"]]).stdout
            )
            if not isinstance(response, list) or len(response) != 1:
                raise RecoveryError("invalid-container")
            refusals = []
            source = capture(
                box,
                data,
                response[0],
                token,
                refusal=refusals.append,
                runtime_digest=guarded.record.digest if guarded else None,
                runtime_layout=getattr(
                    guarded.record, "layout", native_runtime_guard.LEGACY_LAYOUT
                )
                if guarded
                else None,
            )
            if source is None:
                raise RecoveryError(refusals[0] if refusals else "source-unavailable")
            if guarded and (
                source.container_id != guarded.record.container
                or data.get("home_volume") != guarded.record.volume
                or version != guarded.record.version
                or not guarded.record.ready
                or (source.container_id, source.mount_signature) != guarded.resources
                or (
                    getattr(
                        guarded.record, "layout", native_runtime_guard.LEGACY_LAYOUT
                    )
                    == native_runtime_guard.SLOT_LAYOUT
                    and data.get("slot_volume")
                    != getattr(guarded.record, "slot_volume", "")
                )
            ):
                raise RecoveryError("container-changed")
            source = replace(source, strict_resources=True)
            _unchanged(path, source)
            _inspect(box, path, data, source, running=False)
            return source
    except RecoveryError as error:
        raise box.BoxError(
            f"Persisted history preflight refused ({error.reason}). "
            "No workspace was started; preserve the container and private home."
        ) from None
    except (
        box.BoxError,
        OSError,
        ValueError,
        KeyError,
        RecursionError,
        subprocess.SubprocessError,
    ):
        raise box.BoxError(
            "Persisted history could not verify the existing stopped container and "
            "control state. No workspace was started; preserve the container and private home."
        ) from None


def recover(
    box,
    path,
    data,
    source,
    *,
    already_stopped=False,
    audited_disconnect=False,
    final_stop=None,
):
    """Return whether checked persisted history and recovery cleanup completed.

    Caller keeps the lifecycle lock and original client result. All mutations
    use the captured immutable ID, and no new container or volume is created.
    Cleanup has its own budget even if the snapshot budget has expired.
    """
    with contextlib.ExitStack() as runtime:
        return _recover(
            box,
            path,
            data,
            source,
            runtime,
            already_stopped,
            audited_disconnect,
            final_stop,
        )


def _recover(
    box, path, data, source, runtime, already_stopped, audited_disconnect, final_stop
):
    category, saved, transitioned = "unavailable", False, False
    compatibility_reason = None
    transition_verified = False
    snapshot_started = False
    pinned = {**data, "container": source.container_id}
    started = time.monotonic()
    report = REPORT.get()
    if report is not None:
        # A previous live pass must not supply the Reader's population result.
        report.populated = None
    try:
        if already_stopped and not source.strict_resources:
            raise RecoveryError("invalid-container")
        if workspace_service.live_connection() is not None:
            raise RecoveryError("old-connection")
        box._require_resolved_history_write(path, data)
        # box.run keeps the transition and cleanup on this local engine when
        # pinned. Pass the same binding to the Reader's direct subprocesses.
        guarded = box.runtime_safeguard.current()
        engine_env = guarded.engine_env if guarded is not None else None
        audited_host = None
        if audited_disconnect:
            lock = workspace_service.LIFECYCLE_LOCK.get()
            if lock is None or lock[0] != path:
                raise RecoveryError("control-state")
            audited = history_reader.audited_disconnect(data.get("opencode_version"))
            if (
                already_stopped
                or guarded is not None
                or audited is None
                or data.get("devices")
                or any(
                    name.startswith(
                        ("CONTAINER_", "CONTAINERS_", "PODMAN_", "STORAGE_")
                    )
                    or name == "DOCKER_HOST"
                    for name in os.environ
                )
            ):
                raise RecoveryError("unsupported-version")
            try:
                audited_host = runtime.enter_context(
                    box.runtime_safeguard.pinned_host(box)
                )
            except box.BoxError:
                raise RecoveryError("runtime-executable-unverified") from None
            if audited_host.digest != audited[0]:
                raise RecoveryError("runtime-executable-unverified")
            with budget(TRANSITION_BUDGET):
                # Verify the same implicit route used by the ordinary owner
                # before explicitly selecting local mode for every retry command.
                engine_env = box.maintenance_host_env()
                try:
                    result = _command(
                        box, ["info", "--format=json"], engine_env=engine_env
                    )
                    host = json.loads(result.stdout)["host"]
                    if (
                        host["serviceIsRemote"] is not False
                        or host["security"]["rootless"] is not True
                    ):
                        raise ValueError
                except (
                    box.BoxError,
                    OSError,
                    ValueError,
                    KeyError,
                    TypeError,
                    RecursionError,
                ):
                    raise RecoveryError("engine-unverified") from None
            source = replace(source, strict_resources=True, engine_env=engine_env)
            if final_stop is not None:
                final_stop.source = source
            with budget(TRANSITION_BUDGET), commands(path, source):
                history_reader.assert_host_safe(
                    box,
                    path,
                    data,
                    box.host_cli_env(path),
                    remaining,
                    audited_host=audited_host,
                )
        with workspace_control.admission(path, timeout=5), budget(TRANSITION_BUDGET):
            _unchanged(path, source)
            _inspect(box, path, data, source, running=not already_stopped)
            volumes = json.loads(
                _source_command(
                    box, source, ["volume", "inspect", data["home_volume"]]
                ).stdout
            )
            if (
                not isinstance(volumes, list)
                or len(volumes) != 1
                or not isinstance(volumes[0], dict)
                or not isinstance(volumes[0].get("Labels"), dict)
                or volumes[0]["Labels"].get(box.LABEL) != data["id"]
                or volumes[0].get("Mountpoint") != source.mount_signature[2]
                or (
                    source.strict_resources
                    and (
                        volumes[0].get("Name") != data["home_volume"]
                        or volumes[0].get("Driver") != "local"
                        or volumes[0].get("Options") not in (None, {})
                    )
                )
            ):
                raise RecoveryError("home-ownership")
            slot_name = data.get("slot_volume")
            if slot_name:
                slot_volumes = json.loads(
                    _source_command(
                        box, source, ["volume", "inspect", slot_name]
                    ).stdout
                )
                if (
                    not isinstance(slot_volumes, list)
                    or len(slot_volumes) != 1
                    or len(source.mount_signature) != 6
                    or not runtime_slot.is_valid_slot_volume_info(
                        slot_volumes[0],
                        box,
                        data["id"],
                        slot_name,
                        mountpoint=source.mount_signature[4],
                    )
                ):
                    raise RecoveryError("mounts")
            if not already_stopped and not lifecycle_output.concise():
                startup_output.line(
                    "oc-box: Stopping the workspace before one persisted-history snapshot retry.",
                    file=sys.stderr,
                )
            if not already_stopped:
                _stop(box, path, data, source)
                if final_stop is not None:
                    final_stop.stopped = True
                if report is not None:
                    report.interrupted = True
            # A failed/timed-out start has an indeterminate engine outcome. Fence
            # future recovery and successful explicit-stop claims before releasing
            # admission; a reaped host CLI is not proof that startup cannot finish.
            with workspace_control.finish_despite_interrupt():
                if not workspace_control.mark_uncertain_if_current(path, source.stop_token):
                    raise RecoveryError("stop-requested")
                transitioned = True
                if final_stop is not None:
                    final_stop.stopped = False
                with fresh_budget(COMMAND_LIMIT):
                    _source_command(box, source, ["start", source.container_id])
                with fresh_budget(COMMAND_LIMIT):
                    _inspect(box, path, data, source, running=True)
                workspace_control.finish_transition(path)
                transition_verified = True
            _unchanged(path, source)
        snapshot_budget = (
            opencode_v2_io.HISTORY_WORKER_TIMEOUT
            if not already_stopped
            and guarded is None
            and history_reader.snapshot_profile(data.get("opencode_version"))
            in history_reader.SNAPSHOT_24_PLUS
            else SNAPSHOT_BUDGET
        )
        with (
            budget(snapshot_budget),
            commands(path, source),
            box.loading_stage(
                "Checking persisted history after workspace stop",
                stage="history-recovery",
            ),
        ):
            snapshot_started = True
            _unchanged(path, source)
            with history_reader.Reader(
                box,
                pinned,
                remaining=remaining,
                runtime_digest=source.runtime_digest,
                **(
                    {"runtime_layout": source.runtime_layout}
                    if source.runtime_layout != native_runtime_guard.LEGACY_LAYOUT
                    else {}
                ),
                engine_env=engine_env,
                **({"audited_host": audited_host} if audited_host is not None else {}),
            ) as reader:
                reader.assert_idle()
                _unchanged(path, source)
                if audited_host is not None:
                    history_reader.assert_host_safe(
                        box,
                        path,
                        pinned,
                        box.host_cli_env(path),
                        remaining,
                        audited_host=audited_host,
                    )
                box.sync_sessions(path, pinned, announce=False)
                reader.assert_idle()
                _unchanged(path, source)
            _unchanged(path, source)
            saved = True
    except (
        box.BoxError,
        OSError,
        ValueError,
        RecursionError,
        subprocess.SubprocessError,
    ) as exc:
        reader_reason = getattr(exc, "history_reader_category", None)
        if isinstance(reader_reason, str) and reader_reason in COMPATIBILITY_REFUSALS:
            compatibility_reason = reader_reason
        if (
            getattr(exc, "history_source_cleanup_failed", False)
            or getattr(exc, "history_destination_cleanup_failed", False)
            or local_cleanup_unverified(exc)
            or (report is not None and report.reason == "cleanup-unverified")
        ):
            category = "cleanup-unverified"
        elif isinstance(exc, RecoveryError):
            category = exc.reason
        elif getattr(exc, "history_write_intent_unresolved", False):
            category = "write-unresolved"
        elif isinstance(exc, workspace_control.ControlError):
            category = "control-state"
        elif isinstance(exc, box.HistoryPending):
            category = "snapshot-incomplete"
        elif getattr(exc, "history_session_oversized", False):
            category = "session-size"
        elif _stopped_by_budget(exc) and reader_reason in (
            None,
            "active-query",
            "host-database-probe",
            "startup-failed",
        ):
            category = "deadline"
        elif (
            isinstance(reader_reason, str)
            and reader_reason in history_reader.CATEGORIES
        ):
            category = "reader-" + reader_reason
        elif (
            isinstance(exc.__cause__, RecoveryError)
            and exc.__cause__.reason == "deadline"
        ):
            category = "deadline"
        else:
            category = "snapshot-failed"
    finally:
        if transitioned:
            try:
                with budget(CLEANUP_BUDGET):
                    _stop(box, path, data, source)
                if final_stop is not None:
                    final_stop.stopped = True
            except (
                box.BoxError,
                OSError,
                ValueError,
                RecursionError,
                subprocess.SubprocessError,
            ):
                saved, category = False, "cleanup-unverified"
                if report is not None:
                    report.reason = "cleanup-unverified"
            except BaseException:
                if report is not None:
                    report.reason = "cleanup-unverified"
                raise
            if not transition_verified:
                # Seeing a stopped container now does not resolve a possibly
                # still-pending engine start. Its persistent fence stays set.
                saved, category = False, "cleanup-unverified"
                if report is not None:
                    report.reason = "cleanup-unverified"

    reason = None
    if not saved:
        reason = {
            "cleanup-unverified": "cleanup-unverified",
            "reader-cleanup-failed": "cleanup-unverified",
            "reader-history-cleanup": "cleanup-unverified",
            "snapshot-incomplete": "pending",
            "session-size": "session-size",
            "stop-requested": "stop-requested",
            "deadline": "snapshot-timeout" if snapshot_started else "timeout",
            "reader-deadline": "snapshot-timeout" if snapshot_started else "timeout",
            "write-unresolved": "destination-unverified",
            "reader-video-state": "video-state",
            "reader-machine-state": "machine-state",
            "reader-blob-state": "blob-state",
            "reader-host-service-state": "host-service-state",
            "reader-runtime-executable-unverified": "verification",
            "runtime-executable-unverified": "verification",
            "engine-unverified": "engine-unverified",
            "reader-migration-state": "migration-state",
            "reader-project-state": "project-state",
            "reader-push-state": "push-state",
            "reader-space-state": "space-state",
            "reader-workspace-state": "workspace-state",
        }.get(category, compatibility_category(compatibility_reason) or "sync-failed")
    if report is not None:
        report.reason = reason
    lifecycle_output.record(
        "history.recovery",
        level="debug",
        stage="history-recovery",
        reason=journal_reason(reason),
        outcome="success" if saved else "failure",
        duration_ms=int(max(0, min(time.monotonic() - started, 9999)) * 1000),
    )
    # The selected category comes from internal fixed refusals, never str(exc).
    failure_message = (
        f"Automatic persisted-history snapshot unavailable ({category}). "
        "Container data retained; retry with 'oc-box sync'."
        if not already_stopped
        else f"Persisted history snapshot unavailable ({category}). "
        "Container data retained; ordinary startup was not attempted."
    )
    if category == "cleanup-unverified":
        failure_message = (
            "Persisted-history cleanup could not be verified. Container data "
            "retained; inspect the workspace on the host before any retry."
        )
    elif category == "write-unresolved":
        failure_message = (
            "Persisted-history snapshot refused: a host archive write is unresolved. "
            "Independently verify the destination before any retry."
        )
    elif category == "session-size":
        failure_message = (
            "Sessions larger than oc-box's size limit were not copied; the other "
            "sessions were synchronized. Container data retained."
        )
    if lifecycle_output.concise():
        if not saved:
            lifecycle_output.fixed_detail("warn", failure_message)
        return saved
    if saved:
        if report is None:  # A launcher will announce only after its own final stop.
            announce_saved()
    else:
        if category == "snapshot-incomplete":
            interruption = (
                "Earlier interrupted work is not declared complete."
                if already_stopped
                else "Execution was interrupted; background work is not declared complete."
            )
            startup_output.line(
                "oc-box: Some persisted sessions remain unsettled. "
                "Verified progress and prior archives for pending sessions are retained. "
                + interruption,
                file=sys.stderr,
            )
        startup_output.line(f"oc-box: {failure_message}", file=sys.stderr)
        report_compatibility_refusal(compatibility_reason)
    return saved
